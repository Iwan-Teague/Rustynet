# Codebase Efficiency And Modularity Review — 2026-11-27

**Status:** REVIEW (docs-only; no source, test, build, or release change in this pass).

**Scope:** `projects/rustynet` on branch `development` at `90b4fa481ecc`
(2026-11-15). The older checkout used for the first pass was 627 commits
behind; every number below was re-measured in a sparse worktree checked out
at `development` with `projects/rustynet` as its cone.

**Question:** Are functions and codebase size efficient? Can the tree be more
modular? Can code be reused across areas to reduce lines of code without
hurting runtime performance, security, efficiency, or other runtime metrics?

**Short answer:** Yes, but the waste is concentrated and mostly outside the
production dataplane. The tree is large because it carries a very large
lab/test harness inside the CLI crate, not because the shipped runtime is
full of duplicated logic. The free wins are real but modest in total LOC
(roughly 0.4–0.5% of the tree); the larger prize is isolation and build-time,
not shaving the dataplane.

## Headline findings

1. **837,072 Rust lines** under `crates/`, of which **286,087 (34.2%) are
   `#[cfg(test)]`** and **550,985 are production**. The test share is a
   strength, not bloat. Do not reduce it to improve a line count.
2. **About 95% of `rustynet-cli` production lines are lab tooling.** `vm_lab`
   (172,494 prod), `src/bin` (58,042 prod), `ops_*.rs` (40,598 prod), and
   `main.rs` (24,196 prod) total 295,330 of the CLI's 311,610 production
   lines. The shipped product binary is already feature-gated (`vm-lab`
   default-off) and `release.yml` builds only `--bin rustynet-cli` with no
   features, so this size is mostly a developer/CI cost.
3. **81 of 93 `rustynet-cli` bin targets build with default features.**
   Only 12 have `required-features` (11 `vm-lab`, 1 `chaos-forger`). The
   other 80 non-shipped bin targets compile on every default
   `cargo build -p rustynet-cli` and on `cargo clippy --all-targets`.
4. **Two god files dominate the largest-file list:** `vm_lab/mod.rs` is
   63,584 lines (1,845 functions, 836 tests, 172 raw strings, 15
   `include_str!`/`include_bytes!`); `rustynetd/src/daemon.rs` is 43,950;
   `rustynetd/src/phase10.rs` is 27,956.
5. **The duplicate-body scan found 648 groups and roughly 16.2k redundant
   lines**, but most of that is test/bin boilerplate (`status_code` 54
   copies, `repo_root` 54 copies). The verified production cross-crate
   duplicates are much smaller: `ProtocolError` + `write_frame` between
   `rustynet-llm-gateway` and `rustynet-nas`, the ARP helpers between the CLI
   and MCP, and the macOS userspace runtime fork.
6. **Modularity is mid, not poor:** rmap scores 810/1000, with 14
   communities and 111 standalone files. The weak seam is not the stage
   model; it is the crate boundary between the CLI and the daemon, and the
   amount of lab code living in the product crate.
7. **`rustynetd/src/lib.rs` exposes 96 `pub mod` out of 100 modules.** The
   CLI has a production dependency on `rustynetd`, so CLI code can reach
   daemon internals directly. That is a deliberate escape hatch today, but
   it is also why the public surface is hard to shrink.
8. **Dependency duplication is already governed.** `deny.toml` denies
   `multiple-versions` and carries a documented skip list. The resolved
   graph (266 packages, 18 names with more than one version, 1,513 edges)
   is not a new finding; do not grow the skip list to make a refactor fit.

## What is healthy and should not be “optimized”

- **Tests are a third of the tree.** 836 tests in `vm_lab/mod.rs`, 466 in
  `daemon.rs`, 343 in `phase10.rs`, 281 in `main.rs`. Removing or collapsing
  them would reduce the line count and reduce the safety net. The right
  target is test *helpers* that are byte-identical copies, not test coverage.
- **The high-fan-in functions are ordinary utilities, not god objects.**
  rmap's top hubs are `BackendError::internal` (101 callers), `run_remote`
  (81), `BackendError::invalid_input` (70), `timeout_or_default` (67),
  `tool_error` (51), `ValidatedArg::cli_token` (50),
  `capture_remote_shell_command_for_target` (48), `ensure_no_control_chars`
  (48), `append_stage_evidence_line` (48), `load_inventory` (47). High
  fan-in is expected for an error constructor and an SSH adapter.
- **The lab is already feature-gated.** `vm-lab` is default-off and the
  release workflow does not enable it. The remaining problem is that the
  gate is not applied to most bin targets, not that the gate is missing.
- **`deny.toml` already treats duplicate dependency versions as a
  supply-chain issue.** Keep that posture; a new crate must fit it.

## Method and confidence

- **Size and test split:** a Rust-aware sanitizer (comments, strings, chars)
  plus brace matching over 589 `.rs` files. The `#[cfg(test)]` share is a
  heuristic; it is accurate enough for a ratio, not for accounting.
- **Duplicate bodies:** the same sanitizer plus a brace matcher, normalizing
  whitespace and comparing function bodies of at least 8 lines. The scan is
  token-based, not semantic: it can miss moved code and can flag generated
  or intentionally similar code. Every cross-crate duplicate named below was
  read and verified by hand.
- **Call graph and modularity:** `rmap 0.6.0` scoped report over
  `projects/rustynet/crates`. “No seen caller” is a lead, never proof:
  macros, derives, function pointers, and trait objects are invisible to it.
- **Targets and features:** `cargo metadata --no-deps` and
  `cargo metadata --offline`, plus the actual `Cargo.toml`, `justfile`, and
  CI workflow files.
- **Not measured:** wall-clock build times on this machine, binary size,
  runtime profiles, or allocation behavior. No runtime claim below is based
  on a benchmark; the review deliberately avoids recommending hot-path
  changes.

## Size map

| Area | Total | Test | Production |
|---|---:|---:|---:|
| `rustynet-cli` | 461,002 | 149,392 | 311,610 |
| `rustynetd` | 189,406 | 62,909 | 126,497 |
| `rustynet-control` | 37,795 | 19,487 | 18,308 |
| `rustynet-backend-wireguard` | 34,124 | 18,184 | 15,940 |
| `rustynet-mcp` | 30,779 | 5,760 | 25,019 |
| `rustynet-relay` | 18,159 | 5,909 | 12,250 |
| `rustynet-sysinfo` | 12,286 | 3,395 | 8,891 |
| `rustynet-crypto` | 9,310 | 4,623 | 4,687 |
| all others | 44,211 | 16,428 | 27,783 |
| **total** | **837,072** | **286,087** | **550,985** |

`rustynet-lab-monitor` (16,905 lines) is excluded from the workspace but is
included in the raw `crates/` scan and therefore in the totals above; it is
not part of the product build.

CLI subtrees:

| Subtree | Total | Test | Production | Files |
|---|---:|---:|---:|---:|
| `src/vm_lab` | 260,806 | 88,312 | 172,494 | 186 |
| `src/vm_lab/orchestrator` | 169,732 | 75,883 | 93,849 | 166 |
| `src/bin` | 76,697 | 18,655 | 58,042 | 98 |
| `src/ops_*.rs` | 61,981 | 21,383 | 40,598 | 24 |
| `src/main.rs` | 34,501 | 10,305 | 24,196 | 1 |

Largest files:

| File | Lines |
|---|---:|
| `rustynet-cli/src/vm_lab/mod.rs` | 63,584 |
| `rustynetd/src/daemon.rs` | 43,950 |
| `rustynet-cli/src/main.rs` | 34,500 |
| `rustynetd/src/phase10.rs` | 27,956 |
| `rustynet-mcp/src/bin/ai_agent.rs` | 12,686 |
| `rustynet-mcp/src/bin/lab_state.rs` | 12,409 |
| `rustynet-cli/src/ops_e2e.rs` | 11,964 |
| `rustynet-sysinfo/src/lib.rs` | 9,671 |
| `exit_egress_leak_witness.rs` | 9,658 |
| `rustynet-cli/src/ops_live_lab_orchestrator.rs` | 9,598 |
| `rustynet-control/src/lib.rs` | 9,406 |
| `rustynetd/src/privileged_helper.rs` | 9,265 |
| `rustynet-control/src/membership.rs` | 8,559 |
| `rustynet-crypto/src/lib.rs` | 8,462 |
| `rustynet-cli/src/live_lab_run_matrix.rs` | 8,030 |

## Modularity findings

### M1. The lab is in the product crate (structural, not runtime)

The CLI crate contains the product binary, the product library, the lab
orchestrator, the VM control plane, the live-lab stage engine, and about 93
bin targets. `vm-lab` gates the lab modules, but most bin targets are not
gated. This has three costs:

- **Developer build time:** `cargo build -p rustynet-cli` builds 81 bins by
  default. `cargo check -p rustynet-cli` and default-feature clippy pay for
  code the developer did not ask for.
- **Boundary erosion:** the CLI library and the CLI binary declare 18
  modules in both `main.rs` and `lib.rs` (`vm_lab`, `ops_e2e`,
  `live_lab_*`, `release_manifest`, `secret_material`, `workspace_root`,
  and others). `rustynet-cli/src/lib.rs` carries 18
  `#[allow(dead_code)]`; that is a symptom of two module trees, not a
  feature.
- **Product attack surface review:** the release binary is gated, but the
  crate still compiles and tests the lab path in CI. Isolation makes the
  “what ships” question answerable from the crate graph, not from a feature
  matrix.

### M2. `rustynetd` is almost entirely public

96 of 100 modules are `pub`. The CLI uses that to reach
`resolve_enrollment_secret_platform`, `remove_file_if_present`, key-material
helpers, and daemon internals. The dependency is not automatically wrong,
but it means the daemon has no enforceable API boundary. A narrow facade
would make future refactors cheaper and reduce the chance that a product
path accidentally depends on a lab-only or test-only helper.

### M3. The macOS userspace runtime is a fork, not a shared implementation

`userspace_shared` and `userspace_shared_macos` are separate trees:

| File | shared | macOS fork |
|---|---:|---:|
| `mod.rs` | 4,243 | 2,744 |
| `runtime.rs` | 2,240 | 2,503 |
| `socket.rs` | 916 | 391 |
| `tun.rs` | 1,892 | 2,735 |

The runtime diff is roughly +678/−415 lines, and `handle_request` is a
121-line body duplicated across the two `runtime.rs` files. This is a real
divergence risk, but it is a platform-specific fork with real behavioral
differences. Do not “deduplicate” it mechanically. Audit the differences
first; the likely end state is a shared core plus a thin platform trait, not
one file with `cfg` sprinkled through it.

### M4. rmap shape

- 559 files, 13,657 non-test functions/methods, 23 packages.
- Modularity 810/1000; 14 communities; 111 files in a community of their own.
- Largest function counts: CLI 7,839; daemon 2,628; wireguard 664; control
  590; MCP 417; sysinfo 393; lab-monitor 302; relay 220; crypto 141.

The 111 standalone files are not automatically bad; many are bins or
one-purpose stage modules. They are a reading list for S2/S5, not a defect
count.

## Duplication findings

### D1. Verified exact cross-crate duplicates

| Item | Copies | Size | Notes |
|---|---|---:|---|
| `strip_non_code` | `rustynet-control/src/lib.rs:9174`, `rustynet-crypto/src/lib.rs:3564` | 118 lines | Test-only source scanner; first 118 lines byte-identical. |
| `ProtocolError` + `Display`/`Error` | `rustynet-llm-gateway/src/protocol.rs:58`, `rustynet-nas/src/protocol.rs:49` | 23-line verified block | Identical type and impls; wire behavior must stay byte-identical. |
| `write_frame` | `rustynet-llm-gateway/src/main.rs:881`, `rustynet-nas/src/main.rs:459` | 369-char normalized body | Identical body; framing code should not drift between services. |
| `normalize_mac_address`, `extract_ip_for_mac_from_arp_output` | CLI `vm_lab/mod.rs:34225/34267`, MCP `lab_state.rs:3702/3726` | 444 + 485-char normalized bodies | Identical bodies; ARP parsing is a security-adjacent helper. |
| `handle_request` | wireguard `userspace_shared/runtime.rs:1376`, `userspace_shared_macos/runtime.rs:1505` | 121 lines | Duplicated inside a larger platform fork; see M3. |

### D2. Duplicate-body scan (approximate)

- 29,282 function definitions; 648 duplicate groups of at least 8 lines.
- 7,977 redundant lines in groups with at least 3 copies.
- 8,265 redundant lines in 2-copy groups.
- **About 16.2k redundant lines total.** This is a lower-bound/approximate
  number and includes test helpers and bin boilerplate.

Top groups:

| Function | Copies | Lines each | Redundant |
|---|---:|---:|---:|
| `status_code` | 54 | 19 | 1,007 |
| `repo_root` | 54 | 13 | 689 |
| `run_ops_with_passthrough` | 10 | 34 | 306 |
| `reported_skips_json_bytes` | 17 | 15 | 240 |
| `classify_live_lab_error` | 8 | 34 | 238 |
| `outcome_for` | 14 | 12 | 156 |
| `empty_ctx` | 5 | 30 | 120 |
| `strip_non_code` | 2 | 118 | 118 |
| `mutate` (sysinfo test helper) | 2 | 107 | 107 |
| `run` | 4 | 35 | 105 |

The first six are bin/test boilerplate. `status_code` and `repo_root` alone
account for about 1,700 redundant lines across the bin targets. That is the
cheapest large-line-count win, and it is runtime-free.

### D3. Scattered helpers

- `unix_now`: 27 definitions, plus 11 `now_unix`/`unix_now_secs` variants.
- `sha256_hex`: 12 definitions (daemon key rotation, resilience, Linux
  blind-exit dataplane, CLI release manifest, ops, vm-lab, live-lab bins).
- `hex_encode`: 14 definitions.
- `print_usage`: 25 definitions.
- `run_command_capture`: 3 definitions.

Not all of these should be one function. Some are deliberately local to keep
a bin self-contained, and some have different error behavior. The safe
subset is the byte-identical time and hash helpers; centralize those only
after confirming the implementations are identical.

### D4. What is not duplication

- `android.rs` / `ios.rs` repeated method names are trait impls, not copies.
- `live_linux_lan_toggle_test.rs` and `live_linux_anchor_test.rs` have a
  similarity of 0.021; they are different tests.
- The high-fan-in hubs in M4 are shared utilities working as intended.

## Free wins (runtime-free, ready to schedule)

These are ordered by expected value per unit of risk. None changes a hot
path, a cryptographic primitive, a wire format, or a shipped feature gate.
Each still needs the normal gates; “free” means no runtime trade-off, not
“no review.”

### F1. Stop building lab/gate/collect bins by default (highest leverage)

**Change:** set `autobins = false` in `rustynet-cli/Cargo.toml`, declare the
shipped `rustynet-cli` bin explicitly, and move the lab/gate/collect bin
targets behind `required-features = ["vm-lab"]` (or a new `lab-tools`
feature if some gate bins should stay default). The 12 targets that already
have `required-features` stay as they are.

**Why:** 81 of 93 bin targets currently build on every default
`cargo build -p rustynet-cli` and default-feature `cargo check`/clippy.
Only the shipped bin is needed for the product. CI's
`--all-targets --all-features` still builds everything, so coverage is not
lost.

**Expected:** default package build drops from 81 bins to 1; developer
iteration and default-feature checks get faster. Release build is unchanged
(it already targets one bin). No runtime change.

**Risk:** low, but the target audit is mandatory. Tests that use
`CARGO_BIN_EXE_<bin>` must be run with the same feature; some CI scripts may
invoke a gate bin without `--features vm-lab`. Search the workflows and
`tests/` before landing.

**Verify:** `cargo build -p rustynet-cli` (no features) builds only the
shipped bin; `cargo clippy --workspace --all-targets --all-features` still
builds all 93; `cargo test --all-targets --all-features` is unchanged;
`release.yml`'s no-feature `--bin rustynet-cli` still succeeds.

### F2. Deduplicate bin/test boilerplate into the existing support module

**Change:** move the byte-identical helpers (`status_code`, `repo_root`,
`run_ops_with_passthrough`, `reported_skips_json_bytes`,
`classify_live_lab_error`, `outcome_for`, and the small `main` wrappers)
into `src/bin/live_lab_bin_support` or a new `src/bin/bin_support` module
and import them. `live_lab_bin_support` already exists and is used by 13
bins.

**Why:** about 2,600 redundant lines in the top groups alone; the full
boilerplate class is larger. This is mechanical and test-covered.

**Expected:** roughly 2.5–3k lines removed, no runtime change, less
copy-paste drift in exit codes and JSON output.

**Risk:** low-medium because the diff is broad. Only deduplicate bodies the
scan says are identical; do not unify helpers that merely look similar.
Some bins are intentionally self-contained; leave those alone if importing
the support module would pull in `vm-lab`-gated code.

**Verify:** targeted `cargo test -p rustynet-cli --all-targets --all-features`
plus the full gates. Spot-check one bin per category (live, check, collect).

### F3. Centralize byte-identical time/hash/hex helpers

**Change:** put the canonical `unix_now` in `rustynet-sysinfo` (or a small
`rustynet-util` if a dependency direction argues for it), and the canonical
`sha256_hex`/`hex_encode` in `rustynet-crypto`. Replace only the
byte-identical copies; keep local variants that have different error
behavior.

**Why:** 27 `unix_now` definitions and 12 `sha256_hex` definitions are an
audit-surface problem. One implementation is easier to review than a dozen.
The line saving is secondary (roughly 0.5–1k lines).

**Expected:** fewer crypto/time helpers, no runtime change if the
implementations are identical.

**Risk:** low for time; low-medium for crypto. Do not change the digest
crate, encoding, or error handling. Add a known-vector test for the
canonical `sha256_hex` and compare outputs before deleting the copies.

**Verify:** `cargo test -p rustynet-crypto -p rustynet-sysinfo` plus the
crates that lose a local helper. Any `sha256_hex` that uses a different
backend is out of scope.

### F4. Consolidate the verified cross-crate copies

**Change, in order of safety:**

1. **`strip_non_code`:** move to a test-support crate used as a
   dev-dependency by `rustynet-control` and `rustynet-crypto`. Test-only;
   no runtime path.
2. **ARP helpers:** move to a shared net helper (for example
   `rustynet-sysinfo` or a small `rustynet-net-util`) used by the CLI and
   MCP. Add table-driven tests for malformed ARP output before moving.
3. **`ProtocolError` + `write_frame`:** move to a small
   `rustynet-service-protocol` crate used by `rustynet-llm-gateway` and
   `rustynet-nas`. Add a golden-frame test that pins the exact bytes and
   the error display strings; the two services must remain wire-compatible.

**Why:** removes about 300 lines and, more importantly, removes the
possibility that two services drift on framing or error semantics. The ARP
helpers are security-adjacent parsing code; one copy is easier to audit.

**Expected:** small LOC win, real divergence-risk win.

**Risk:** low for (1); low-medium for (2); medium for (3) because a new
crate and wire tests are involved. Do not change the frame layout while
moving it.

**Verify:** `cargo test -p rustynet-control -p rustynet-crypto` for (1);
CLI and MCP tests for (2); golden-frame and protocol tests for (3); full
gates and `cargo deny check bans licenses sources advisories`.

## Structural refactors (not free wins; plan and gate them)

### S1. Extract the lab tooling into a lab crate

Move `vm_lab`, `ops_*`, `live_lab_*`, `secret_material`, `workspace_root`,
and the lab bins into one or two crates (`rustynet-lab-support` for pure
helpers, `rustynet-lab` for the orchestrator and stage engine). Keep the
product CLI crate for the shipped binary and the product API.

**Why:** makes the “what ships” boundary explicit, lets cargo compile the
lab and the product in parallel, and stops product code from importing lab
modules through the CLI library.

**Cost:** medium-high. The lab code depends on `rustynetd`,
`rustynet-relay`, `env_file`, `append_lock`, `release_manifest`, and
`workspace_root`; those dependencies must be untangled first. `include_str!`
paths, `CARGO_BIN_EXE_*` references, CI scripts, and the 18 dual-declared
modules all move.

**Sequence:** (a) pure support modules with no daemon dependency; (b)
`vm_lab`/orchestrator; (c) bins; (d) delete the duplicate declarations from
`rustynet-cli/src/lib.rs`. Gate after each step. This is the right long-term
shape, but it is not a same-day change.

### S2. Split `vm_lab/mod.rs` by stage domain

The file is 63,584 lines with 1,845 functions and 836 tests. It already has
submodules; the remaining monolith should be split by stage family or
responsibility (plan, runner, evidence, remote shell, platform adapter,
scenario), with inline tests moved next to the code they test or into a
`tests/` submodule. This is mostly navigability and review cost, not LOC.
Large diff; low semantic risk if moves are mechanical.

### S3. Narrow the `rustynetd` public surface

Introduce a `rustynet-core` facade (or a small set of `pub` re-exports) for
the operations the CLI legitimately needs, and make the rest `pub(crate)`.
This is a security/architecture win: it reduces accidental coupling and
makes the daemon’s contract reviewable. It is also the prerequisite for
deleting a meaningful amount of dead or test-only public API. Medium risk;
map every CLI use first.

### S4. Unify the macOS userspace runtime fork

See M3. The fork is real and platform-specific. The correct path is a
shared core plus a thin platform trait, with a behavioral diff audit and
live-lab proof on both platforms. High risk; do not treat it as a
deduplication chore.

### S5. Split `daemon.rs` and `phase10.rs`

43,950 and 27,956 lines respectively. Same pattern as S2: extract cohesive
modules (trust state, key material, DNS posture, controller, platform
apply) without changing behavior. Medium risk; do it incrementally with
tests after each move.

## Rejected or deferred

- **`strip = "symbols"` in the release profile:** would reduce binary size,
  but it is not free. Crash backtraces and symbolized field reports are
  worth more than the size win unless the owner explicitly chooses
  otherwise. If wanted, make it an opt-in release profile, not the default.
- **Merging `rustynetd` and `rustynet-cli`:** would reduce crate count and
  may speed a full build, but it would erase the product/daemon boundary
  and make the security review harder. Reject.
- **A single `util` crate for every helper:** creates a dependency magnet
  and makes the graph worse. Prefer two narrow homes (time/sysinfo,
  crypto/encoding) and keep bin-local helpers local.
- **Deleting `#[allow(dead_code)]` items wholesale:** the counts (sysinfo
  42, relay 18, CLI lib 18, crypto 17, CLI main 10) include
  platform-conditional code. Triage after S1/S3, not before.
- **Deduplicating crypto implementations by similarity:** only byte-identical
  behavior is in scope. Do not replace a primitive or change a digest to
  save lines.

## Recommended sequence

1. **F1** — target gating. Highest build-time leverage, no runtime change.
2. **F2** — bin/test boilerplate. Largest mechanical LOC win, test-covered.
3. **F4(1)** — test-only `strip_non_code`. Proves the test-support crate
   pattern with near-zero risk.
4. **F4(2)** — ARP helpers. Security-adjacent parsing; add malformed-input
   tests first.
5. **F3** — time/hash helpers. Do the time helpers first; crypto only after
   byte-identity is proven.
6. **S1a/S1b** — lab-support and lab crate. Start after F1 so the bin
   target map is already explicit.
7. **S3** — daemon facade. Needs a use-map and a security review.
8. **S4** — macOS runtime fork. Only with a platform behavioral audit and
   live-lab proof.

## Acceptance criteria for any follow-up

- `just gates` is green: `cargo fmt --all -- --check`, `cargo clippy
  --workspace --all-targets --all-features -- -D warnings`, `cargo test
  --workspace --all-targets --all-features`.
- `cargo deny check bans licenses sources advisories` is green; the
  `multiple-versions` skip list did not grow.
- `release.yml`'s no-feature `cargo build --release -p rustynet-cli --bin
  rustynet-cli` still succeeds, and the shipped binary's feature set is
  unchanged.
- For every deduplicated production helper: a test that pins the behavior
  at both call sites, plus a golden test where the helper is wire- or
  security-adjacent (framing, ARP parsing, hashing).
- No test deleted to reduce LOC. No hot-path change without a benchmark and
  a security review.

## Appendix: commands used

```sh
# size and test split (Rust-aware sanitizer + brace matcher)
python3 - <<'PY'
# see the review method: comments/strings/chars stripped, then #[cfg(test)]
# blocks measured by brace matching over 589 files
PY

# duplicate bodies (>= 8 lines, whitespace-normalized)
# same sanitizer + brace matcher; 648 groups, ~16.2k redundant lines

# call graph / modularity
rmap report --in projects/rustynet/crates
rmap hubs --in projects/rustynet/crates
rmap search --in projects/rustynet/crates ...

# targets and features
cargo metadata --no-deps --format-version 1
cargo metadata --offline --format-version 1

# exact duplicate checks
# diff the cited line ranges and compare normalized bodies for:
#   strip_non_code, ProtocolError, write_frame,
#   normalize_mac_address, extract_ip_for_mac_from_arp_output, handle_request
```

**Limitations:** the duplicate scan is approximate and includes tests; the
`#[cfg(test)]` split is heuristic; rmap “no caller” is not proof of dead
code; no build-time, binary-size, or runtime benchmark was run. The free
wins are safe in runtime terms, but each still needs the full gates before
merge.
