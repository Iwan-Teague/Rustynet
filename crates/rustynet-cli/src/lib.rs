#![forbid(unsafe_code)]

//! Library surface for the `rustynet-cli` package.
//!
//! `src/main.rs` remains the primary Unix-oriented `rustynet` operator
//! binary. This crate exists so sibling binaries under `src/bin/` —
//! notably the Windows daemon-control CLI
//! (`src/bin/rustynet-windows-trust-cli.rs`) — can reuse the pure,
//! platform-neutral role-transition planner instead of forking a second
//! copy of it (CLAUDE.md §3: one hardened execution path per
//! security-sensitive workflow).

#[path = "role_cli.rs"]
pub mod role_cli;

// ── vm-lab (RNQ-17) ─────────────────────────────────────────────────────────
//
// Under the default-off `vm-lab` feature the library also compiles the lab
// orchestrator tree so integration tests (RNQ-09) can drive the state-machine
// runner without going through the shipped binary. The binary keeps its own
// independent `mod vm_lab;` — this block is additive and changes nothing in
// the default-feature library surface.
//
// The support modules below are the `crate::`-closure the vm_lab tree needs
// (`vm_lab` → `anchor_init`/`env_file`/`live_lab_*`/`ops_e2e`/
// `ops_live_lab_orchestrator`; `ops_e2e` → `secret_material`/`role_cli`).
// They are private and `allow(dead_code)`: the full ops command surface that
// makes every item live exists only in the binary; the library compiles them
// solely so the orchestrator re-exports resolve.

#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod anchor_init;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod append_lock;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod env_file;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod live_lab_results;
// Un-gated: pure JSON-field / managed-dns-expected-ip parsers shared by the
// vm-lab ops commands AND the always-built live_* test binaries (see the module
// docs). Re-exported below so `rustynet_cli::execute_ops_*` resolves without the
// `vm-lab` feature.
mod live_lab_extract;
pub use crate::live_lab_extract::{
    ExtractManagedDnsExpectedIpConfig, ReadJsonFieldConfig,
    execute_ops_extract_managed_dns_expected_ip, execute_ops_read_json_field,
};
// The §4.8 independent evidence verifier (increment A2). `pub` because the
// `live_lab_evidence_verifier` binary under `src/bin/` is its CLI shell — a
// separate crate that can only reach the library's public surface.
#[cfg(feature = "vm-lab")]
pub mod live_lab_evidence_verifier;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod live_lab_run_matrix;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod live_lab_stage_manifest;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod live_lab_stage_recorder;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod live_lab_stage_registry;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod live_lab_stage_triage;
/// Cross-network report generation and reading. Declared here as well as in
/// `main.rs` (the established pattern in this crate) so the orchestrator's
/// CN-3 scenario functions can read a sibling validator's evidence IN-PROCESS
/// rather than shelling out to `cargo run … ops read-cross-network-report-fields`
/// — a subprocess built without the `vm-lab` feature lacks that verb, which
/// silently turned passing assertions into a FAIL.
/// The NAT enforcement witness judge, which the report validator below calls.
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod ops_cross_network_nat_witness;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod ops_cross_network_reports;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod ops_e2e;
// Signed release manifest + its ops producer/verifier. Declared here as
// well as in `main.rs` (the established pattern in this crate) so the
// vm-lab macOS manifest seam can sign + verify manifests IN-PROCESS
// instead of shelling out to a `rustynet ops create-release-manifest`
// subprocess. Still `vm-lab`-gated: the default-feature binary and library
// carry none of it (RNQ-17), enforced by
// scripts/ci/vm_lab_seam_release_hygiene_gate.sh.
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod ops_release_manifest;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod release_manifest;
// `pub` so the standalone `live_*` stage binaries can call the report writers
// IN-PROCESS. They used to shell out via `cargo run -p rustynet-cli -- ops …`,
// which silently built a DEFAULT-feature binary in which these very
// subcommands do not exist (they are `vm-lab`-gated in `main.rs`), so every
// such stage failed with `unknown ops subcommand` *after* its real assertions
// had already passed — a false RED. Calling them directly makes that mismatch
// impossible by construction. Still `vm-lab`-gated, so the shipped
// default-feature binary carries none of it (RNQ-17).
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
pub mod ops_live_lab_orchestrator;
// CS4: OPT-IN expected-listener-set control-surface check (owner approval required
// before it replaces the shipped definition). Pure evaluator; same feature gate.
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
pub mod ops_control_surface_expected_set;
#[cfg(feature = "vm-lab")]
#[allow(dead_code)]
mod secret_material;
// `unused_imports` additionally allowed: the tree's convenience `pub use`
// re-exports are consumed by the binary's ops dispatch, which this library
// compile does not include. The binary target keeps full lint strength.
#[cfg(feature = "vm-lab")]
#[allow(dead_code, unused_imports)]
mod vm_lab;
// QH-74: the ONE runtime workspace-root derivation (inventory ancestors →
// cwd → validated compiled-in fallback). Declared here as well as in
// `main.rs` (the established pattern for this crate) so both crate roots —
// the binary compiles its own module tree — share a single definition.
#[cfg(feature = "vm-lab")]
pub mod workspace_root;

/// Orchestrator surface for integration tests (RNQ-09). Everything here is
/// already `pub` inside the vm_lab tree; this only makes it reachable from
/// a `tests/` target when the crate is built with `--features vm-lab`.
///
/// `OrchestrationStage` + `StageFanout` are included alongside `StageId` so a
/// `tests/` target or `src/bin/` harness can define its OWN synthetic stages
/// (e.g. the RNQ-09 real-subprocess signal-cleanup harness) and hand them to
/// `StateMachineRunner::new` without reimplementing the trait or reaching
/// into a private module path.
#[cfg(feature = "vm-lab")]
pub mod orchestrator_test_surface {
    pub use crate::vm_lab::orchestrator::context::OrchestrationContext;
    pub use crate::vm_lab::orchestrator::diagnostics::{
        register_shutdown_handlers, register_shutdown_handlers_with,
    };
    pub use crate::vm_lab::orchestrator::error::StageOutcome;
    pub use crate::vm_lab::orchestrator::role::NodeRole;
    pub use crate::vm_lab::orchestrator::runner::{StageObserver, StateMachineRunner};
    pub use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};
}
