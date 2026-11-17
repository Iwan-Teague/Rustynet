#![allow(dead_code)]
pub mod nat_witness;
pub mod netns;
pub mod scenario;
pub mod slirp;
pub mod substrate;

use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_PROFILE: &str = "baseline_lan";
const DEFAULT_IMPAIRMENT_PROFILE: &str = "none";

/// The default NAT profile as the validated type. `DEFAULT_PROFILE` is one of
/// `KNOWN_NAT_PROFILES`, which the
/// [`default_nat_profile_is_in_the_closed_vocabulary`] test pins, so this
/// cannot become an unrepresentable default without a failing test.
fn default_nat_profile() -> substrate::NatProfileId {
    substrate::NatProfileId::parse(DEFAULT_PROFILE)
        .unwrap_or_else(|err| unreachable!("the default NAT profile must be known: {err}"))
}
// The netns NAT gates used to be three bash scripts scp'd to the exit guest
// and run under `sudo -n bash`. They are now the typed in-process
// `netns::run_nat_gates` (CN-2), so nothing is copied to the guest but the
// `rustynet-netns-probe` binary the gate builds there. The evidence file this
// stage writes.
const NAT_GATE_REPORT_FILE: &str = "cross_network_nat_gates.txt";

/// QH-83 pass-witness artifacts: the relative paths (against the report dir)
/// whose existence the runner enforces once a stage's catalog row declares
/// `StageEvidence::File`. Each is written on EVERY `Passed` path of its stage.
const PREFLIGHT_REPORT_RELATIVE: &str =
    "cross_network_preflight/cross_network_preflight_report.json";
const NAT_CLASSIFICATION_REPORT_RELATIVE: &str =
    "cross_network_nat_classification/cross_network_nat_gates.txt";
const NAT_MATRIX_REPORT_RELATIVE: &str = "cross_network_nat_matrix_validation.md";

/// QH-83: verify a declared file witness is a present, non-empty regular file
/// before a stage may record `Passed`. Fail closed, naming the artifact.
fn verify_report_artifact(report_dir: &Path, relative: &str) -> Result<(), String> {
    let path = report_dir.join(relative);
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => Ok(()),
        Ok(_) => Err(format!(
            "witness artifact {relative} is not a non-empty regular file"
        )),
        Err(err) => Err(format!(
            "witness artifact {relative} missing or unreadable: {err}"
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossNetworkOptions {
    pub enable_suite: bool,
    /// The requested NAT profiles, as validated [`substrate::NatProfileId`]s.
    ///
    /// CN-4 tightened these from free strings onto the closed §D5.1 vocabulary
    /// (owner-approved, `OwnerDecisionDigest_2026-08-27.md` §16): an unknown
    /// name is now a parse-time error naming the five valid profiles, instead
    /// of a shape-validated string that reached a substrate which could only
    /// answer "I do not know that profile" much later, on a guest.
    pub nat_profiles: Vec<substrate::NatProfileId>,
    pub required_nat_profiles: Vec<substrate::NatProfileId>,
    /// NOT a NAT profile: the netem impairment name, whose vocabulary lives in
    /// [`netns::NetnsImpairment`]. It keeps shape-only validation here because
    /// the impairment is applied by a substrate that may not be netns.
    pub impairment_profile: String,
    pub substrate: CrossNetworkSubstrate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossNetworkSubstrate {
    Netns,
    Vxlan,
    Slirp,
}

impl CrossNetworkSubstrate {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "netns" => Ok(Self::Netns),
            "vxlan" => Ok(Self::Vxlan),
            "slirp" => Ok(Self::Slirp),
            other => Err(format!(
                "invalid --cross-network-substrate {other:?}; expected netns|vxlan|slirp"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Netns => "netns",
            Self::Vxlan => "vxlan",
            Self::Slirp => "slirp",
        }
    }
}

impl CrossNetworkOptions {
    pub fn disabled() -> Self {
        Self {
            enable_suite: false,
            ..Self::default()
        }
    }

    pub fn from_cli(
        enable_suite: bool,
        nat_profiles: Option<&str>,
        required_nat_profiles: Option<&str>,
        impairment_profile: Option<&str>,
        substrate: Option<&str>,
    ) -> Result<Self, String> {
        let nat_profiles = match nat_profiles {
            Some(value) => parse_profile_csv(value, "--cross-network-nat-profiles")?,
            None => vec![default_nat_profile()],
        };
        let required_nat_profiles = match required_nat_profiles {
            Some(value) => parse_profile_csv(value, "--cross-network-required-nat-profiles")?,
            None if nat_profiles.len() == 1 && nat_profiles[0] == default_nat_profile() => {
                vec![default_nat_profile()]
            }
            None => nat_profiles.clone(),
        };
        let impairment_profile = match impairment_profile {
            Some(value) => parse_profile_value(value, "--cross-network-impairment-profile")?,
            None => DEFAULT_IMPAIRMENT_PROFILE.to_owned(),
        };
        let substrate = match substrate {
            Some(value) => CrossNetworkSubstrate::parse(value)?,
            None => CrossNetworkSubstrate::Netns,
        };
        let options = Self {
            enable_suite,
            nat_profiles,
            required_nat_profiles,
            impairment_profile,
            substrate,
        };
        validate_cross_network_options(&options)?;
        Ok(options)
    }
}

impl Default for CrossNetworkOptions {
    fn default() -> Self {
        Self {
            enable_suite: true,
            nat_profiles: vec![default_nat_profile()],
            required_nat_profiles: vec![default_nat_profile()],
            impairment_profile: DEFAULT_IMPAIRMENT_PROFILE.to_owned(),
            substrate: CrossNetworkSubstrate::Netns,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum CrossNetworkStageKind {
    Preflight,
    DirectRemoteExit,
    NodeNetworkSwitch,
    RelayRemoteExit,
    FailbackRoaming,
    ControllerSwitch,
    TraversalAdversarial,
    RemoteExitDns,
    RemoteExitSoak,
    NatClassification,
    NatMatrix,
}

struct CrossNetworkStageSpec {
    id: StageId,
    name: &'static str,
    kind: CrossNetworkStageKind,
}

macro_rules! cross_network_stage {
    ($type_name:ident, $id:ident, $name:literal, $kind:ident) => {
        pub struct $type_name {
            options: CrossNetworkOptions,
        }

        impl $type_name {
            pub fn new(options: CrossNetworkOptions) -> Self {
                Self { options }
            }

            const SPEC: CrossNetworkStageSpec = CrossNetworkStageSpec {
                id: StageId::$id,
                name: $name,
                kind: CrossNetworkStageKind::$kind,
            };
        }

        impl OrchestrationStage for $type_name {
            fn id(&self) -> StageId {
                Self::SPEC.id.clone()
            }

            fn name(&self) -> &str {
                Self::SPEC.name
            }

            fn dependencies(&self) -> &[StageId] {
                &[StageId::LiveMixedTopologyValidation]
            }

            fn applies_to_roles(&self) -> &[NodeRole] {
                &[]
            }

            fn fanout(&self) -> StageFanout {
                StageFanout::Once
            }

            fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
                run_cross_network_stage(ctx, &self.options, &Self::SPEC)
            }
        }
    };
}

cross_network_stage!(
    CrossNetworkPreflightStage,
    CrossNetworkPreflight,
    "cross_network_preflight",
    Preflight
);
cross_network_stage!(
    CrossNetworkDirectRemoteExitStage,
    CrossNetworkDirectRemoteExit,
    "cross_network_direct_remote_exit",
    DirectRemoteExit
);
cross_network_stage!(
    CrossNetworkNodeNetworkSwitchStage,
    CrossNetworkNodeNetworkSwitch,
    "cross_network_node_network_switch",
    NodeNetworkSwitch
);
cross_network_stage!(
    CrossNetworkRelayRemoteExitStage,
    CrossNetworkRelayRemoteExit,
    "cross_network_relay_remote_exit",
    RelayRemoteExit
);
cross_network_stage!(
    CrossNetworkFailbackRoamingStage,
    CrossNetworkFailbackRoaming,
    "cross_network_failback_roaming",
    FailbackRoaming
);
cross_network_stage!(
    CrossNetworkControllerSwitchStage,
    CrossNetworkControllerSwitch,
    "cross_network_controller_switch",
    ControllerSwitch
);
cross_network_stage!(
    CrossNetworkTraversalAdversarialStage,
    CrossNetworkTraversalAdversarial,
    "cross_network_traversal_adversarial",
    TraversalAdversarial
);
cross_network_stage!(
    CrossNetworkRemoteExitDnsStage,
    CrossNetworkRemoteExitDns,
    "cross_network_remote_exit_dns",
    RemoteExitDns
);
cross_network_stage!(
    CrossNetworkRemoteExitSoakStage,
    CrossNetworkRemoteExitSoak,
    "cross_network_remote_exit_soak",
    RemoteExitSoak
);
cross_network_stage!(
    CrossNetworkNatClassificationStage,
    CrossNetworkNatClassification,
    "cross_network_nat_classification",
    NatClassification
);
cross_network_stage!(
    CrossNetworkNatMatrixStage,
    CrossNetworkNatMatrix,
    "cross_network_nat_matrix",
    NatMatrix
);

fn run_cross_network_stage(
    ctx: &OrchestrationContext,
    options: &CrossNetworkOptions,
    spec: &CrossNetworkStageSpec,
) -> StageOutcome {
    if !options.enable_suite {
        return StageOutcome::Skipped(
            "the cross-network suite is not enabled for this run".to_owned(),
        );
    }
    if options.nat_profiles.is_empty() || options.required_nat_profiles.is_empty() {
        return StageOutcome::Failed(
            "cross-network NAT profile lists must not be empty".to_owned(),
        );
    }
    if let Err(err) = validate_cross_network_options(options) {
        return StageOutcome::Failed(err);
    }

    match spec.kind {
        CrossNetworkStageKind::Preflight => run_preflight(ctx, spec.name),
        CrossNetworkStageKind::NatClassification => run_nat_classification(ctx, options),
        CrossNetworkStageKind::NatMatrix => run_nat_matrix(ctx, options),
        // CN-3 is complete: all eight scenario validators are Rust functions
        // this stage calls directly. There is no `cargo run --bin` fan left.
        CrossNetworkStageKind::DirectRemoteExit
        | CrossNetworkStageKind::RelayRemoteExit
        | CrossNetworkStageKind::TraversalAdversarial
        | CrossNetworkStageKind::NodeNetworkSwitch
        | CrossNetworkStageKind::FailbackRoaming
        | CrossNetworkStageKind::ControllerSwitch
        | CrossNetworkStageKind::RemoteExitDns
        | CrossNetworkStageKind::RemoteExitSoak => run_ported_scenario_stage(ctx, options, spec),
    }
}

fn run_preflight(ctx: &OrchestrationContext, stage_name: &str) -> StageOutcome {
    let stage_dir = ctx.report_dir.join(stage_name);
    if let Err(err) = fs::create_dir_all(stage_dir.as_path()) {
        return StageOutcome::Failed(format!("create {stage_name} dir failed: {err}"));
    }
    let nodes_tsv = stage_dir.join("nodes.tsv");
    if let Err(err) = write_nodes_tsv(ctx, nodes_tsv.as_path()) {
        return StageOutcome::Failed(err);
    }
    let reference_unix = unix_now().to_string();
    let output = stage_dir.join("cross_network_preflight_report.json");
    let mut cmd = match cargo_ops_command("write-cross-network-preflight-report") {
        Ok(cmd) => cmd,
        Err(err) => return StageOutcome::Failed(err),
    };
    cmd.arg("--nodes-tsv")
        .arg(&nodes_tsv)
        .arg("--stage-dir")
        .arg(&stage_dir)
        .arg("--output")
        .arg(&output)
        .arg("--reference-unix")
        .arg(reference_unix)
        .arg("--max-clock-skew-secs")
        .arg("300")
        .arg("--discovery-max-age-secs")
        .arg("86400")
        .arg("--signed-artifact-max-age-secs")
        .arg("86400");
    // QH-83: the child's exit status gates the run, and the declared File
    // witness is the report it writes — verify it landed before recording
    // the pass.
    match run_command(cmd, "write-cross-network-preflight-report") {
        StageOutcome::Passed => {
            match verify_report_artifact(&ctx.report_dir, PREFLIGHT_REPORT_RELATIVE) {
                Ok(()) => StageOutcome::Passed,
                Err(err) => StageOutcome::Failed(err),
            }
        }
        other => other,
    }
}

fn run_nat_classification(
    ctx: &OrchestrationContext,
    options: &CrossNetworkOptions,
) -> StageOutcome {
    if options.substrate != CrossNetworkSubstrate::Netns {
        return StageOutcome::Skipped(
            "this stage requires the netns cross-network substrate".to_owned(),
        );
    }
    let (alias, host) = match alias_and_remote_host_for_role(ctx, "exit") {
        Ok(pair) => pair,
        Err(err) => return StageOutcome::Failed(err),
    };
    let stage_dir = ctx.report_dir.join("cross_network_nat_classification");
    if let Err(err) = fs::create_dir_all(stage_dir.as_path()) {
        return StageOutcome::Failed(format!(
            "create cross_network_nat_classification dir failed: {err}"
        ));
    }
    let log_path = stage_dir.join("cross_network_nat_classification.log");

    // No python3 requirement any more — the netns probes are the Rust
    // `rustynet-netns-probe` binary. `nft` and `ip` do the topology work and
    // `systemd-run` runs the STUN responders as transient units, so all three
    // are hard prerequisites. A bare exit code says only "something is
    // missing"; each check instead prints a `missing_<thing>=true` marker
    // into the stage log so the operator knows exactly which package or
    // setting to fix.
    //
    // Two halves, matched to the two execution contexts this stage uses:
    // the probe build runs as the SSH user (source tree + cargo must be on
    // the USER's PATH), while the topology itself is built by root (nft/ip/
    // systemd-run). The veth probe is a create-then-delete around loopback —
    // zero residue on success — and proves the guest kernel can actually
    // build netns topology, which no `--version` check can see.
    let root_dependency_check = concat!(
        "sudo -n bash -lc 'm=0; ",
        "nft --version >/dev/null 2>&1 || { echo missing_nft=true; m=1; }; ",
        "ip -V >/dev/null 2>&1 || { echo missing_ip=true; m=1; }; ",
        "systemd-run --version >/dev/null 2>&1 || { echo missing_systemd_run=true; m=1; }; ",
        "if ip link add rnsim-probe0 type veth peer name rnsim-probe1 >/dev/null 2>&1; then ",
        "ip link del rnsim-probe0 >/dev/null 2>&1 || true; ",
        "else echo missing_veth_kernel_support=true; m=1; fi; ",
        "exit $m'",
    );
    if let Some(outcome) = run_ssh_checked(
        &host,
        root_dependency_check,
        &log_path,
        "netns root dependency check (nft/ip/systemd-run, veth probe)",
    ) {
        return outcome;
    }

    // Stage the Rust netns probe at the path the gate invokes. A prebuilt,
    // hash-pinned probe from the run's prebuilt directory is shipped when there
    // is one; otherwise it is built on the guest strictly OFFLINE. Guests have
    // no crates.io access, and an online build blocks on index timeouts and
    // fails on any workspace dependency the guest never cached
    // (lenovo-lab-1003: `failed to get zip as a dependency`).
    if let Some(outcome) = stage_netns_probe(ctx, &alias, &host, &log_path) {
        return outcome;
    }

    // The simulator is built entirely inside the guest, so the guest's own
    // address is evidence only — but it must be a literal, because a handle
    // that cannot name the host it provisioned cannot report where residue is.
    let host_ip: Ipv4Addr = match host.host.parse() {
        Ok(ip) => ip,
        Err(_) => {
            return StageOutcome::Failed(format!(
                "cross_network_nat_classification: exit node '{alias}' management host {:?} is \
                 not an IPv4 literal",
                host.host
            ));
        }
    };
    let runner = substrate::RemoteShellRunner::new(host, log_path.clone(), alias.clone());
    let sleep = |duration: std::time::Duration| std::thread::sleep(duration);
    let gate_ctx = netns::NatGateContext {
        host_alias: alias.as_str(),
        host_ip,
        sleep: &sleep,
    };
    match netns::run_nat_gates(&runner, &gate_ctx) {
        // Err = the gate could not RUN (topology would not build, guest
        // unreachable). That is a stage failure, and it is deliberately NOT
        // the same thing as a NAT that misbehaved.
        Err(err) => {
            if let Err(write_err) = write_nat_gate_report(&stage_dir, &[], Some(err.as_str())) {
                return StageOutcome::Failed(write_err);
            }
            StageOutcome::Failed(format!("netns NAT gate could not run: {err}"))
        }
        Ok(checks) => {
            if let Err(write_err) = write_nat_gate_report(&stage_dir, &checks, None) {
                return StageOutcome::Failed(write_err);
            }
            let failed: Vec<String> = checks
                .iter()
                .filter(|check| !check.passed)
                .map(|check| {
                    format!(
                        "{}/{}/{} expected={} observed={}",
                        check.gate, check.profile, check.scenario, check.expected, check.observed
                    )
                })
                .collect();
            if failed.is_empty() {
                // QH-83: the declared File witness is the gate report this
                // stage itself just wrote; re-verify it stands before the pass.
                match verify_report_artifact(&ctx.report_dir, NAT_CLASSIFICATION_REPORT_RELATIVE) {
                    Ok(()) => StageOutcome::Passed,
                    Err(err) => StageOutcome::Failed(err),
                }
            } else {
                StageOutcome::Failed(format!(
                    "{} of {} netns NAT checks misbehaved: {}",
                    failed.len(),
                    checks.len(),
                    failed.join("; ")
                ))
            }
        }
    }
}

/// Write every gate row, pass or fail, so the evidence says WHICH profile
/// misbehaved rather than only that one did. QH-83: this file is the stage's
/// declared pass witness, so a write failure is FATAL — the stage fails and
/// names the file rather than recording a pass it cannot evidence.
fn write_nat_gate_report(
    stage_dir: &Path,
    checks: &[netns::GateCheck],
    error: Option<&str>,
) -> Result<(), String> {
    let mut body = String::from("== netns NAT mapping + filtering gates ==\n");
    for check in checks {
        body.push_str(&check.render());
        body.push('\n');
    }
    if let Some(error) = error {
        body.push_str(&format!("GATE COULD NOT RUN: {error}\n"));
    }
    fs::write(stage_dir.join(NAT_GATE_REPORT_FILE), body)
        .map_err(|err| format!("writing {NAT_GATE_REPORT_FILE} failed: {err}"))
}

/// The NAT-matrix gate: it grades the matrix evidence the six scenario suites
/// write, so it runs the SAME dispatchability guards those suites run.
///
/// CN-PROOF-D1 (`LiveValidation_2026-08-28.md` §12.4): this gate used to check
/// only that the substrate was vxlan and then demand matrix evidence
/// unconditionally. On a topology that could not dispatch a single scenario,
/// the six suites skipped, wrote nothing, and this stage turned their honest
/// skip into `overall_result=fail` while its eight siblings graded `skip`.
///
/// The fail-closed instinct is right and is preserved exactly: when the
/// topology CAN dispatch the suites, missing evidence is still a hard failure —
/// the validator below is what enforces that, and nothing here weakens it. Only
/// the case where the preconditions were never satisfiable now skips, with the
/// same declared reason the siblings report.
fn run_nat_matrix(ctx: &OrchestrationContext, options: &CrossNetworkOptions) -> StageOutcome {
    if let Err(outcome) = resolve_dispatchable_topology(ctx, options) {
        return outcome;
    }
    let mut cmd = match cargo_ops_command("validate-cross-network-nat-matrix") {
        Ok(cmd) => cmd,
        Err(err) => return StageOutcome::Failed(err),
    };
    cmd.arg("--artifact-dir")
        .arg(&ctx.report_dir)
        .arg("--required-nat-profiles")
        .arg(
            options
                .required_nat_profiles
                .iter()
                .map(substrate::NatProfileId::as_str)
                .collect::<Vec<_>>()
                .join(","),
        )
        .arg("--require-pass-status")
        .arg("--output")
        .arg(
            ctx.report_dir
                .join("cross_network_nat_matrix_validation.md"),
        );
    if let Ok(commit) = git_head_commit() {
        cmd.arg("--expected-git-commit").arg(commit);
    }
    // QH-83: the validator writes the declared File witness on its success
    // path; its exit status gates the run, and the artifact is re-verified
    // before the pass is recorded.
    match run_command(cmd, "validate-cross-network-nat-matrix") {
        StageOutcome::Passed => {
            match verify_report_artifact(&ctx.report_dir, NAT_MATRIX_REPORT_RELATIVE) {
                Ok(()) => StageOutcome::Passed,
                Err(err) => StageOutcome::Failed(err),
            }
        }
        other => other,
    }
}

/// Whether this topology can dispatch the cross-network scenario suites at all,
/// and the resolved topology when it can.
///
/// This is the ONE place those preconditions live. Every scenario stage reaches
/// it through [`prepare_scenario_stage`], and [`run_nat_matrix`] — which grades
/// the evidence those scenarios write — calls it directly, so the gate cannot
/// drift from the suites it grades. CN-PROOF-D1 was exactly that drift.
///
/// The substrate HANDLE is deliberately not consulted here. A vxlan handle
/// records `provisioned: false` precisely when the participants share a single
/// underlay /24 (`substrate::plan_overlay` returns `None` below two groups),
/// which the distinct-prefix guard below already refuses — so reading the handle
/// would add no coverage while risking a gate stricter than the suites it must
/// mirror.
fn resolve_dispatchable_topology(
    ctx: &OrchestrationContext,
    options: &CrossNetworkOptions,
) -> Result<CrossNetworkTopology, StageOutcome> {
    if options.substrate != CrossNetworkSubstrate::Vxlan {
        return Err(StageOutcome::Skipped(
            "this stage requires the vxlan cross-network substrate".to_owned(),
        ));
    }
    let topology = match CrossNetworkTopology::resolve(ctx) {
        Ok(topology) => topology,
        Err(TopologyError::MissingRole(())) => {
            return Err(StageOutcome::Skipped(
                "cross-network topology requires a role that no node in this topology is assigned"
                    .to_owned(),
            ));
        }
        Err(TopologyError::Message(err)) => return Err(StageOutcome::Failed(err)),
    };
    if !topology.distinct_underlay_prefixes() {
        return Err(StageOutcome::Skipped(
            "cross-network requires the nodes to sit on distinct underlay prefixes; this \
             topology puts them on one"
                .to_owned(),
        ));
    }
    Ok(topology)
}

/// The topology guards and stage directory every cross-network scenario stage
/// needs, resolved once. It stayed a separate function through CN-3 so the
/// ported and unported dispatch paths could not drift on which topologies they
/// refuse to run against; with the unported path gone it adds the stage
/// directory on top of the shared [`resolve_dispatchable_topology`] guards.
fn prepare_scenario_stage(
    ctx: &OrchestrationContext,
    options: &CrossNetworkOptions,
    spec: &CrossNetworkStageSpec,
) -> Result<(CrossNetworkTopology, PathBuf), StageOutcome> {
    let topology = resolve_dispatchable_topology(ctx, options)?;

    let stage_dir = ctx.report_dir.join(spec.name);
    if let Err(err) = fs::create_dir_all(stage_dir.as_path()) {
        return Err(StageOutcome::Failed(format!(
            "create {} dir failed: {err}",
            spec.name
        )));
    }
    Ok((topology, stage_dir))
}

/// The one Linux daemon backend that hosts the authoritative shared transport
/// the cross-network proofs are defined on. The kernel backend
/// (`linux-wireguard`) declares a `transport_socket_identity_blocker`
/// (`blocked_backend_opaque_socket`): its UDP socket belongs to the OS, so the
/// daemon cannot do the STUN and relay round trips on the tunnel's own
/// transport.
const AUTHORITATIVE_TRANSPORT_LINUX_BACKEND: &str = "linux-wireguard-userspace-shared";

/// Typed "not provable on this backend".
///
/// Every cross-network pass report must carry
/// `transport_socket_identity_state=authoritative_backend_shared_transport`
/// (`ops_cross_network_reports`), which a kernel-backend node can never
/// report. A run whose Linux nodes are PINNED to another backend therefore
/// cannot pass any of these proofs; it used to spend the whole scenario and
/// then fail on that one report field, which reads like a product failure.
/// It is not: the claim was not provable on the backend that was selected.
/// That is `NotProven { RequiredCapabilityAbsent }`: a blocking non-pass, never
/// a pass and never a skip (the suite was enabled, so the run claims it).
///
/// Only an EXPLICIT pin decides. With no `--linux-backend` the installer keeps
/// whatever backend the guest already had, so the orchestrator does not know
/// it and the scenario runs and is judged by its report as before. A run with
/// no Linux node is not judged here either.
fn cross_network_unprovable_on_pinned_backend(
    linux_backend_pin: Option<&str>,
    has_linux_node: bool,
    stage_name: &str,
) -> Option<StageOutcome> {
    let pinned = linux_backend_pin?;
    if !has_linux_node || pinned == AUTHORITATIVE_TRANSPORT_LINUX_BACKEND {
        return None;
    }
    Some(StageOutcome::NotProven {
        reason: crate::vm_lab::orchestrator::error::ReasonCode::RequiredCapabilityAbsent,
        detail: format!(
            "{stage_name} is not provable on this backend: the run pins Linux nodes to `{pinned}`, which cannot host the authoritative shared transport every cross-network pass report requires; re-run with --linux-backend {AUTHORITATIVE_TRANSPORT_LINUX_BACKEND}"
        ),
    })
}

/// The interim guard against a false NAT-profile pass.
///
/// The vxlan scenario stages never call `NatSubstrateProvider::apply_nat_profile`:
/// the requested profile reaches the scenario only as a label that is copied into
/// the report (`ScenarioInputs.nat_profile`) and the per-profile witness line. A run
/// asked for `symmetric`, `full_cone` or `port_restricted_cone` therefore runs on the
/// flat overlay and would write a passing report naming a NAT that no packet crossed
/// (and `double_nat_cgnat` is not realisable on a vxlan site at all). Until the
/// stage applies the profile and records an enforcement witness, any profile other
/// than the default is NOT PROVEN, never a pass and never a skip: the suite was
/// requested, so the run must say it could not prove it.
///
/// Returns the first non-default profile in request order. A request that only
/// names the default profile (`baseline_lan`, which needs no NAT) is not judged here.
fn cross_network_nat_profile_not_applied(
    profiles: &[substrate::NatProfileId],
    stage_name: &str,
) -> Option<StageOutcome> {
    let default_profile = default_nat_profile();
    let unapplied = profiles
        .iter()
        .find(|profile| **profile != default_profile)?;
    Some(StageOutcome::NotProven {
        reason: crate::vm_lab::orchestrator::error::ReasonCode::RequiredCapabilityAbsent,
        detail: format!(
            "{stage_name} is not provable for NAT profile `{unapplied}`: this build runs the vxlan scenario stages on the flat overlay and does not yet apply a NAT profile or record an enforcement witness, so a pass report would name a NAT that no packet crossed; only `{DEFAULT_PROFILE}` is provable here"
        ),
    })
}

/// CN-3: run `cross_network_direct_remote_exit` in process.
///
/// The three process boundaries the old path carried — orchestrator → `cargo
/// run` → bin shim → bash — are gone. The scenario is a function call, every
/// remote command is an argv vector on a [`substrate::NetLeafRunner`], and the
/// report is written here from the single [`scenario::ScenarioOutcome`] the
/// scenario returns, so the report cannot disagree with what the scenario
/// proved.
fn run_ported_scenario_stage(
    ctx: &OrchestrationContext,
    options: &CrossNetworkOptions,
    spec: &CrossNetworkStageSpec,
) -> StageOutcome {
    let (topology, stage_dir) = match prepare_scenario_stage(ctx, options, spec) {
        Ok(prepared) => prepared,
        Err(outcome) => return outcome,
    };

    // After the topology gate (a run with no cross-network topology is a
    // skip), before any guest is touched: a run PINNED to the kernel backend
    // cannot produce the evidence these proofs require.
    let has_linux_node = ctx.assignments.iter().any(|assignment| {
        ctx.adapters
            .get(assignment.alias.as_str())
            .is_some_and(|adapter| adapter.platform() == VmGuestPlatform::Linux)
    });
    if let Some(outcome) = cross_network_unprovable_on_pinned_backend(
        ctx.linux_backend.as_deref(),
        has_linux_node,
        spec.name,
    ) {
        return outcome;
    }

    // After the topology gate, before the first profile runs and before any
    // guest is touched: a requested NAT profile this stage cannot apply is NOT
    // PROVEN (see `cross_network_nat_profile_not_applied`).
    if let Some(outcome) = cross_network_nat_profile_not_applied(&options.nat_profiles, spec.name) {
        return outcome;
    }

    for (idx, profile) in options.nat_profiles.iter().enumerate() {
        // The path helpers are shared with the unported `cargo run --bin` fan
        // and still key directories off the profile NAME, so the string is
        // borrowed here and nowhere else; the profile itself stays typed all
        // the way into the scenario.
        let report_path = stage_report_path_for_idx(&stage_dir, spec.name, profile.as_str(), idx);
        let log_path = stage_log_path_for_idx(&stage_dir, spec.name, profile.as_str(), idx);
        let outcome = run_ported_scenario_profile(
            ctx,
            &topology,
            options,
            spec.kind,
            profile,
            report_path.as_path(),
            log_path.as_path(),
        );
        if !matches!(outcome, StageOutcome::Passed) {
            return outcome;
        }
        // QH-83: the scenario stages carry multiple per-profile report paths,
        // so no single File witness can cover them — the declared witness is a
        // StageLog line per passed profile, carrying a real datum (profile,
        // index, report location). The write is fatal: a pass without its
        // witness line must be impossible.
        if let Err(err) = write_scenario_profile_witness(
            &ctx.report_dir,
            spec.id.as_str(),
            profile.as_str(),
            idx,
            report_path.as_path(),
        ) {
            return StageOutcome::Failed(format!("scenario witness write failed: {err}"));
        }
    }
    StageOutcome::Passed
}

/// QH-83: append the per-profile pass-witness line for one scenario stage to
/// that stage's rust-native stage log. The line names the passed profile, its
/// index in the run, and the report artifact that profile wrote.
fn write_scenario_profile_witness(
    report_dir: &Path,
    stage: &str,
    profile: &str,
    idx: usize,
    report_path: &Path,
) -> Result<(), String> {
    let report_relative = format!(
        "{}/{}",
        stage,
        report_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("<unnamed>")
    );
    let line = format!("scenario_pass profile={profile} idx={idx} report={report_relative}");
    crate::vm_lab::orchestrator::evidence::append_stage_evidence_line(report_dir, stage, &line)
}

/// One NAT profile's run of a ported scenario.
fn run_ported_scenario_profile(
    ctx: &OrchestrationContext,
    topology: &CrossNetworkTopology,
    options: &CrossNetworkOptions,
    kind: CrossNetworkStageKind,
    nat_profile: &substrate::NatProfileId,
    report_path: &Path,
    log_path: &Path,
) -> StageOutcome {
    // Only the relay scenarios resolve a relay, and only the adversarial one a
    // probe. Building either unconditionally would open an ssh transport to a
    // node the scenario never touches.
    let needs_relay = matches!(
        kind,
        CrossNetworkStageKind::RelayRemoteExit
            | CrossNetworkStageKind::FailbackRoaming
            | CrossNetworkStageKind::ControllerSwitch
    );
    let needs_probe = matches!(kind, CrossNetworkStageKind::TraversalAdversarial);
    let client_remote = match remote_host_for_role(ctx, "client") {
        Ok(host) => host,
        Err(err) => return StageOutcome::Failed(err),
    };
    let exit_remote = match remote_host_for_role(ctx, "exit") {
        Ok(host) => host,
        Err(err) => return StageOutcome::Failed(err),
    };
    let client_src_dir = match scenario_src_dir(&topology.client) {
        Ok(dir) => dir,
        Err(err) => return StageOutcome::Failed(err),
    };
    let exit_src_dir = match scenario_src_dir(&topology.exit) {
        Ok(dir) => dir,
        Err(err) => return StageOutcome::Failed(err),
    };
    let relay_remote = if needs_relay {
        match remote_host_for_any_role(ctx, &["entry", "aux"]) {
            Ok(host) => Some(host),
            Err(err) => return StageOutcome::Failed(err),
        }
    } else {
        None
    };
    let relay_src_dir = if needs_relay {
        match scenario_src_dir(&topology.relay) {
            Ok(dir) => Some(dir),
            Err(err) => return StageOutcome::Failed(err),
        }
    } else {
        None
    };
    let artifact_dir = match report_path.parent() {
        Some(dir) => dir.to_path_buf(),
        None => {
            return StageOutcome::Failed(format!(
                "cross-network report path has no parent directory: {}",
                report_path.display()
            ));
        }
    };

    let client_runner = substrate::RemoteShellRunner::new(
        client_remote,
        log_path.to_path_buf(),
        "client".to_owned(),
    );
    let exit_runner =
        substrate::RemoteShellRunner::new(exit_remote, log_path.to_path_buf(), "exit".to_owned());
    let relay_runner = relay_remote.map(|remote| {
        substrate::RemoteShellRunner::new(remote, log_path.to_path_buf(), "relay".to_owned())
    });

    let inputs = scenario::ScenarioInputs {
        // The underlay address is the resolved management host, which is what
        // the shell's `live_lab_resolved_target_address` produced; resolving it
        // once in the topology means the peer spec and the endpoint assertion
        // cannot disagree about which address the exit is dialled on.
        client: scenario::ScenarioNode::new(
            &client_runner,
            topology.client.node_id.as_str(),
            topology.client.host.as_str(),
        ),
        exit: scenario::ScenarioNode::new(
            &exit_runner,
            topology.exit.node_id.as_str(),
            topology.exit.host.as_str(),
        ),
        relay: relay_runner.as_ref().map(|runner| {
            scenario::ScenarioNode::new(
                runner,
                topology.relay.node_id.as_str(),
                topology.relay.host.as_str(),
            )
        }),
        probe: None,
        nat_profile: nat_profile.clone(),
        impairment_profile: options.impairment_profile.clone(),
    };

    let lab = scenario::provisioning::LabContext {
        ssh_identity_file: topology.client.identity_file.clone(),
        ssh_allow_cidrs: ctx.ssh_allow_cidrs.clone(),
        artifact_dir,
        client_ssh_target: topology.client.target.clone(),
        exit_ssh_target: topology.exit.target.clone(),
        relay_ssh_target: needs_relay.then(|| topology.relay.target.clone()),
        probe_ssh_target: needs_probe.then(|| topology.probe.target.clone()),
        client_src_dir,
        exit_src_dir,
        relay_src_dir,
        client_network_id: topology.client_network_id.clone(),
        exit_network_id: topology.exit_network_id.clone(),
        relay_network_id: needs_relay.then(|| topology.relay_network_id.clone()),
        time_scale: scenario::provisioning::TimeScale::Real,
    };

    // `RUSTYNET_EXPECTED_GIT_COMMIT` is deliberately not set here: the old path
    // did not set it either, so the sibling validator keeps inheriting whatever
    // the orchestrator process was given. Overriding it here would let this
    // stage stamp a commit the run was not actually pinned to.
    let scenario_root = match repo_root() {
        Ok(root) => root,
        Err(err) => return StageOutcome::Failed(err),
    };
    let host = scenario::host::LocalScenarioHost::new(scenario_root)
        .with_known_hosts_file(Some(topology.client.known_hosts.clone()))
        .with_ssh_identity_file(Some(topology.client.identity_file.clone()))
        // Sibling validator output must land in the stage's declared log, not
        // in the orchestrator's inherited stdio (D4, katana-xnet-1271's
        // traversal_adversarial empty-log failure).
        .with_stage_log(Some(log_path.to_path_buf()));

    let (suite, outcome) = match kind {
        CrossNetworkStageKind::DirectRemoteExit => (
            scenario::direct_remote_exit::SUITE,
            scenario::direct_remote_exit::run(&host, &inputs, &lab),
        ),
        CrossNetworkStageKind::RelayRemoteExit => (
            scenario::relay_remote_exit::SUITE,
            scenario::relay_remote_exit::run(&host, &inputs, &lab),
        ),
        // The reconnect SLO stays at the shell's default. It was a
        // `--reconnect-slo-secs` flag no orchestrator call site ever passed, so
        // exposing it as a stage option would add a knob with no caller.
        CrossNetworkStageKind::NodeNetworkSwitch => (
            scenario::node_network_switch::SUITE,
            scenario::node_network_switch::run(
                &host,
                &inputs,
                &lab,
                scenario::node_network_switch::NodeNetworkSwitchOptions::default(),
            ),
        ),
        // Same reasoning as the node-switch arm: the SLO and iteration count
        // were flags no orchestrator call site ever passed.
        CrossNetworkStageKind::FailbackRoaming => (
            scenario::failback_roaming::SUITE,
            scenario::failback_roaming::run(
                &host,
                &inputs,
                &lab,
                scenario::failback_roaming::FailbackRoamingOptions::default(),
            ),
        ),
        CrossNetworkStageKind::ControllerSwitch => (
            scenario::controller_switch::SUITE,
            scenario::controller_switch::run(
                &host,
                &inputs,
                &lab,
                scenario::controller_switch::ControllerSwitchOptions::default(),
            ),
        ),
        // The zone name, DNS interface and bind address stay at the shell's
        // defaults: they were flags no orchestrator call site ever passed.
        CrossNetworkStageKind::RemoteExitDns => (
            scenario::remote_exit_dns::SUITE,
            scenario::remote_exit_dns::run(
                &host,
                &inputs,
                &lab,
                &scenario::remote_exit_dns::RemoteExitDnsOptions::default(),
            ),
        ),
        // The soak's four tunables stay at the shell's defaults, so a live run
        // still takes the two minutes the stability claim is measured over.
        // `LabContext::time_scale` is `Real` here; only tests collapse it.
        CrossNetworkStageKind::RemoteExitSoak => (
            scenario::remote_exit_soak::SUITE,
            scenario::remote_exit_soak::run(
                &host,
                &inputs,
                &lab,
                scenario::remote_exit_soak::SoakOptions::default(),
            ),
        ),
        // The adversarial scenario runs no remote commands of its own — it
        // composes two sibling validator binaries that drive their own ssh
        // transport — so it takes ssh targets rather than the runner triple the
        // others need, and never builds a `NetLeafRunner` at all.
        CrossNetworkStageKind::TraversalAdversarial => {
            let probe_target =
                match lab.require_probe_ssh_target(scenario::traversal_adversarial::SUITE) {
                    Ok(target) => target.to_owned(),
                    Err(err) => return StageOutcome::Failed(err),
                };
            let adversarial_inputs = scenario::traversal_adversarial::TraversalAdversarialInputs {
                ssh_identity_file: lab.ssh_identity_file.as_path(),
                client_host: lab.client_ssh_target.as_str(),
                exit_host: lab.exit_ssh_target.as_str(),
                probe_host: probe_target.as_str(),
                rogue_endpoint_ip: scenario::traversal_adversarial::DEFAULT_ROGUE_ENDPOINT_IP,
                artifact_dir: lab.artifact_dir.as_path(),
                refresh_signed_baseline: &|| {
                    scenario::direct_remote_exit::restore_direct_baseline(&inputs, &lab)
                },
            };
            (
                scenario::traversal_adversarial::SUITE,
                scenario::traversal_adversarial::run(&host, &adversarial_inputs),
            )
        }
        // Unreachable in practice: `run_cross_network_stage` only routes the
        // eight scenario kinds here. Kept as a typed fail-closed arm rather
        // than an `unreachable!`, because a new stage kind added to the enum
        // should surface as a stage failure naming itself, not a panic.
        other => {
            return StageOutcome::Failed(format!(
                "{other:?} is not a cross-network scenario stage"
            ));
        }
    };
    write_cross_network_scenario_report(
        suite,
        &outcome,
        topology,
        options,
        nat_profile,
        &ScenarioParticipants {
            relay: needs_relay,
            probe: needs_probe,
        },
        &ScenarioReportPaths {
            report: report_path,
            log: log_path,
        },
    )
}

/// Where one ported scenario's own report and log go.
struct ScenarioReportPaths<'a> {
    report: &'a Path,
    log: &'a Path,
}

/// Which optional participants a scenario's report must name.
///
/// The report schema requires `participants.relay_host` +
/// `network_context.relay_network_id` for the relay suites and
/// `participants.probe_host` for the adversarial one, and rejects a report that
/// omits them — so this is not cosmetic metadata but a pass/fail gate on the
/// report itself.
struct ScenarioParticipants {
    relay: bool,
    probe: bool,
}

/// `live_lab_remote_src_dir` for a resolved role, derived from its ssh user.
fn scenario_src_dir(params: &ResolvedParams) -> Result<String, String> {
    let user = params
        .target
        .split('@')
        .next()
        .filter(|user| !user.is_empty())
        .ok_or_else(|| format!("ssh target names no user: {}", params.target))?;
    scenario::provisioning::remote_src_dir(user)
}

/// Write the one report a scenario's [`scenario::ScenarioOutcome`] describes.
///
/// The shell wrote its report from an `EXIT` trap reconciling four mutable
/// globals, so a validator that died early could leave a report disagreeing
/// with what it had proved. Here the outcome *is* the report's content, and it
/// is written on every path including failure — which is what keeps a failing
/// scenario assertable rather than merely absent.
fn write_cross_network_scenario_report(
    suite: &str,
    outcome: &scenario::ScenarioOutcome,
    topology: &CrossNetworkTopology,
    options: &CrossNetworkOptions,
    nat_profile: &substrate::NatProfileId,
    participants: &ScenarioParticipants,
    paths: &ScenarioReportPaths<'_>,
) -> StageOutcome {
    let report_path = paths.report;
    let log_path = paths.log;
    let source_root = match repo_root() {
        Ok(root) => root,
        Err(err) => return StageOutcome::Failed(err),
    };
    let mut source_artifacts: Vec<PathBuf> = vec![source_root.join(SCENARIO_SOURCE_ARTIFACT)];
    source_artifacts.extend(outcome.source_artifacts.iter().map(PathBuf::from));
    let config = crate::ops_cross_network_reports::GenerateCrossNetworkRemoteExitReportConfig {
        suite: suite.to_owned(),
        report_path: report_path.to_path_buf(),
        log_path: log_path.to_path_buf(),
        status: outcome.status.as_str().to_owned(),
        failure_summary: outcome.failure_summary.clone(),
        environment: "live_linux_skeleton".to_owned(),
        implementation_state: "live_measured_validator".to_owned(),
        source_artifacts,
        log_artifacts: outcome.log_artifacts.iter().map(PathBuf::from).collect(),
        client_host: Some(topology.client.target.clone()),
        exit_host: Some(topology.exit.target.clone()),
        relay_host: participants.relay.then(|| topology.relay.target.clone()),
        probe_host: participants.probe.then(|| topology.probe.target.clone()),
        client_network_id: Some(topology.client_network_id.clone()),
        exit_network_id: Some(topology.exit_network_id.clone()),
        relay_network_id: participants
            .relay
            .then(|| topology.relay_network_id.clone()),
        // The report schema is a JSON document with a string field; this is the
        // one place the typed profile is rendered back to text.
        nat_profile: nat_profile.as_str().to_owned(),
        impairment_profile: options.impairment_profile.clone(),
        check_overrides: outcome.checks.as_report_args(),
        path_status_line: outcome.path_status_line.clone(),
        path_evidence_report: outcome.path_evidence_report.as_deref().map(PathBuf::from),
        entry_status_line: outcome.entry_status_line.clone(),
        entry_status_uncaptured_reason: outcome.entry_status_uncaptured_reason.clone(),
        evidence_notes: outcome.evidence_notes.clone(),
    };
    if let Err(err) =
        crate::ops_cross_network_reports::execute_ops_generate_cross_network_remote_exit_report(
            config,
        )
    {
        return StageOutcome::Failed(format!("writing {suite} report failed: {err}"));
    }
    if outcome.is_pass() {
        StageOutcome::Passed
    } else {
        StageOutcome::Failed(format!(
            "{suite} failed: {}",
            outcome.failure_summary.as_str()
        ))
    }
}

/// The validator's own source, recorded as report provenance. The shell named
/// its own `.sh` file here; the Rust scenario names the module that replaced it.
const SCENARIO_SOURCE_ARTIFACT: &str =
    "crates/rustynet-cli/src/vm_lab/orchestrator/stage/cross_network/scenario/mod.rs";

#[derive(Debug)]
enum TopologyError {
    MissingRole(()),
    Message(String),
}

struct CrossNetworkTopology {
    client: ResolvedParams,
    exit: ResolvedParams,
    relay: ResolvedParams,
    probe: ResolvedParams,
    client_network_id: String,
    exit_network_id: String,
    relay_network_id: String,
}

impl CrossNetworkTopology {
    fn resolve(ctx: &OrchestrationContext) -> Result<Self, TopologyError> {
        // A topology without a client cannot dispatch the scenario suites: that
        // is the declared skip the role cells expect (review B, 2026-09-11),
        // not an internal desync. Exit stays `Message`: preflight guarantees
        // it, so its absence IS a desync.
        let client =
            ssh_params_for_role(ctx, "client").map_err(|_| TopologyError::MissingRole(()))?;
        let exit = ssh_params_for_role(ctx, "exit").map_err(TopologyError::Message)?;
        let relay = ssh_params_for_any_role(ctx, &["entry", "aux"])
            .map_err(|_| TopologyError::MissingRole(()))?;
        let probe = ssh_params_for_any_role(ctx, &["aux", "entry"])
            .map_err(|_| TopologyError::MissingRole(()))?;
        Ok(Self {
            client,
            exit,
            relay,
            probe,
            client_network_id: format!("{}-client", ctx.network_id),
            exit_network_id: format!("{}-exit", ctx.network_id),
            relay_network_id: format!("{}-relay", ctx.network_id),
        })
    }

    fn distinct_underlay_prefixes(&self) -> bool {
        match (self.client.host_ip(), self.exit.host_ip()) {
            (Some(client), Some(exit)) => !same_ipv4_prefix(client, exit, 24),
            _ => false,
        }
    }
}

struct ResolvedParams {
    target: String,
    host: String,
    identity_file: PathBuf,
    known_hosts: PathBuf,
    platform: VmGuestPlatform,
    node_id: String,
}

impl ResolvedParams {
    fn host_ip(&self) -> Option<Ipv4Addr> {
        self.host.parse().ok()
    }
}

pub(crate) struct RemoteHost {
    host: String,
    port: u16,
    user: Option<String>,
    identity_file: PathBuf,
    known_hosts: PathBuf,
}

fn ssh_params_for_any_role(
    ctx: &OrchestrationContext,
    labels: &[&str],
) -> Result<ResolvedParams, String> {
    for label in labels {
        if let Ok(params) = ssh_params_for_role(ctx, label) {
            return Ok(params);
        }
    }
    Err(format!(
        "no node assigned to any of roles {}",
        labels.join(", ")
    ))
}

/// As [`remote_host_for_role`], but keyed by node alias — the substrate
/// lifecycle stages operate on every assigned node, not a single role slot.
fn remote_host_for_alias(ctx: &OrchestrationContext, alias: &str) -> Result<RemoteHost, String> {
    let adapter = ctx
        .adapters
        .get(alias)
        .ok_or_else(|| format!("no adapter for {alias}"))?;
    let params = adapter
        .ssh_connection_params()
        .ok_or_else(|| format!("{alias}: no SSH params available"))?;
    Ok(RemoteHost {
        host: strip_ssh_host(params.host.as_str()),
        port: params.port,
        user: Some(
            params
                .user
                .unwrap_or_else(|| default_ssh_user(adapter.platform()).to_owned()),
        ),
        identity_file: params.identity_file,
        known_hosts: params.known_hosts,
    })
}

/// As [`remote_host_for_role`], but also returns the node's alias — the netns
/// gate needs it to key its leaf runner and to name the guest any residue
/// would be on.
fn alias_and_remote_host_for_role(
    ctx: &OrchestrationContext,
    label: &str,
) -> Result<(String, RemoteHost), String> {
    let assignment = ctx
        .assignments
        .iter()
        .find(|assignment| assignment.role.as_str() == label)
        .ok_or_else(|| format!("no node assigned to role {label}"))?;
    let alias = assignment.alias.clone();
    let host = remote_host_for_alias(ctx, &alias)?;
    Ok((alias, host))
}

/// The first of `labels` that has a node assigned. Mirrors
/// [`ssh_params_for_any_role`], which `CrossNetworkTopology::resolve` already
/// uses for the relay slot, so the runner and the resolved params cannot end up
/// pointing at different nodes.
fn remote_host_for_any_role(
    ctx: &OrchestrationContext,
    labels: &[&str],
) -> Result<RemoteHost, String> {
    for label in labels {
        if let Ok(host) = remote_host_for_role(ctx, label) {
            return Ok(host);
        }
    }
    Err(format!(
        "no node assigned to any of roles {}",
        labels.join(", ")
    ))
}

fn remote_host_for_role(ctx: &OrchestrationContext, label: &str) -> Result<RemoteHost, String> {
    let assignment = ctx
        .assignments
        .iter()
        .find(|assignment| assignment.role.as_str() == label)
        .ok_or_else(|| format!("no node assigned to role {label}"))?;
    let adapter = ctx
        .adapters
        .get(assignment.alias.as_str())
        .ok_or_else(|| format!("no adapter for {}", assignment.alias))?;
    let params = adapter
        .ssh_connection_params()
        .ok_or_else(|| format!("{} ({label}): no SSH params available", assignment.alias))?;
    Ok(RemoteHost {
        host: strip_ssh_host(params.host.as_str()),
        port: params.port,
        user: Some(
            params
                .user
                .unwrap_or_else(|| default_ssh_user(adapter.platform()).to_owned()),
        ),
        identity_file: params.identity_file,
        known_hosts: params.known_hosts,
    })
}

fn ssh_params_for_role(ctx: &OrchestrationContext, label: &str) -> Result<ResolvedParams, String> {
    let assignment = ctx
        .assignments
        .iter()
        .find(|assignment| assignment.role.as_str() == label)
        .ok_or_else(|| format!("no node assigned to role {label}"))?;
    let adapter = ctx
        .adapters
        .get(assignment.alias.as_str())
        .ok_or_else(|| format!("no adapter for {}", assignment.alias))?;
    let params = adapter
        .ssh_connection_params()
        .ok_or_else(|| format!("{} ({label}): no SSH params available", assignment.alias))?;
    let platform = adapter.platform();
    let user = params
        .user
        .unwrap_or_else(|| default_ssh_user(platform).to_owned());
    let host = strip_ssh_host(params.host.as_str());
    let node_id = ctx
        .node_ids
        .get(assignment.alias.as_str())
        .cloned()
        .unwrap_or_else(|| format!("{}-{}", ctx.network_id, label));
    Ok(ResolvedParams {
        target: format!("{user}@{}", params.host),
        host,
        identity_file: params.identity_file,
        known_hosts: params.known_hosts,
        platform,
        node_id,
    })
}

fn strip_ssh_host(host: &str) -> String {
    let without_user = host.split('@').next_back().unwrap_or(host);
    if without_user.starts_with('[')
        && let Some(end) = without_user.find(']')
    {
        return without_user[1..end].to_owned();
    }
    let mut parts = without_user.rsplitn(2, ':');
    let last = parts.next().unwrap_or(without_user);
    let first = parts.next();
    match first {
        Some(prefix) if last.chars().all(|c| c.is_ascii_digit()) => prefix.to_owned(),
        _ => without_user.to_owned(),
    }
}

fn same_ipv4_prefix(a: Ipv4Addr, b: Ipv4Addr, bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits.min(32))
    };
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

fn write_nodes_tsv(ctx: &OrchestrationContext, path: &Path) -> Result<(), String> {
    let mut body = String::new();
    for assignment in &ctx.assignments {
        let params = ssh_params_for_role(ctx, assignment.role.as_str())?;
        body.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            assignment.alias,
            params.target,
            params.node_id,
            assignment.role.as_str()
        ));
    }
    fs::write(path, body).map_err(|err| format!("write {} failed: {err}", path.display()))
}

fn validate_cross_network_options(options: &CrossNetworkOptions) -> Result<(), String> {
    // NAT profiles are `NatProfileId`s now, so emptiness and control characters
    // are unrepresentable by construction; only the impairment name still
    // carries free-form shape.
    let impairment = options.impairment_profile.as_str();
    if impairment.trim().is_empty() {
        return Err("cross-network profile values must not be empty".to_owned());
    }
    if impairment.chars().any(char::is_control) {
        return Err("cross-network profile values must not contain control chars".to_owned());
    }
    let profiles: HashSet<&str> = options
        .nat_profiles
        .iter()
        .map(substrate::NatProfileId::as_str)
        .collect();
    for required in &options.required_nat_profiles {
        if !profiles.contains(required.as_str()) {
            return Err(format!(
                "required NAT profile {required} is not present in cross-network NAT profiles"
            ));
        }
    }
    Ok(())
}

/// Parse a comma-separated NAT-profile list onto the closed §D5.1 vocabulary.
///
/// CN-4 behavioural change (owner-approved): a name outside
/// `substrate::KNOWN_NAT_PROFILES` is a parse-time error naming the whole
/// vocabulary. Before this, any `[A-Za-z0-9._-]+` string parsed and travelled
/// as far as a substrate before anything could object.
fn parse_profile_csv(value: &str, flag: &str) -> Result<Vec<substrate::NatProfileId>, String> {
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    for raw in value.split(',') {
        // Keep the shape check first so a control character or an
        // option-shaped token is reported as a malformed flag value rather
        // than as an unknown profile.
        let candidate = parse_profile_value(raw, flag)?;
        let profile =
            substrate::NatProfileId::parse(&candidate).map_err(|err| format!("{flag}: {err}"))?;
        if seen.insert(profile.clone()) {
            profiles.push(profile);
        }
    }
    if profiles.is_empty() {
        return Err(format!("{flag} must contain at least one profile"));
    }
    Ok(profiles)
}

fn parse_profile_value(value: &str, flag: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{flag} contains an empty profile"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{flag} values must not contain control chars"));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(format!(
            "{flag} values must contain only ASCII letters, digits, '.', '_' or '-'"
        ));
    }
    Ok(trimmed.to_owned())
}

fn build_ssh_command(host: &RemoteHost, remote_script: &str) -> Command {
    build_ssh_command_with_stdin(host, remote_script, false)
}

/// The shared ssh command line. `keep_stdin` leaves ssh's standard input as
/// the caller's pipe, for a remote command that reads a payload from stdin.
/// Without it ssh gets `-n` and reads /dev/null: a payload streamed into the
/// child never reaches the guest and the writer sees `Broken pipe`
/// (lenovo-lab-1004, `ship+verify prebuilt rustynet-netns-probe`: the guest
/// hashed an empty file against the pin and refused it).
fn build_ssh_command_with_stdin(
    host: &RemoteHost,
    remote_script: &str,
    keep_stdin: bool,
) -> Command {
    let mut cmd = Command::new("ssh");
    if !keep_stdin {
        cmd.arg("-n");
    }
    cmd.args([
        "-F",
        "/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=20",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "IdentitiesOnly=yes",
        "-p",
        &host.port.to_string(),
    ])
    .arg("-i")
    .arg(&host.identity_file)
    .arg("-o")
    .arg(format!("UserKnownHostsFile={}", host.known_hosts.display()));
    if let Some(user) = &host.user {
        cmd.arg("-l").arg(user);
    }
    cmd.arg("--").arg(&host.host).arg(remote_script);
    cmd
}

/// Ship or build the netns probe onto `host` at [`netns::PROBE_BIN`].
fn stage_netns_probe(
    ctx: &OrchestrationContext,
    alias: &str,
    host: &RemoteHost,
    log_path: &Path,
) -> Option<StageOutcome> {
    use crate::vm_lab::orchestrator::stage::host_cross_build;
    match host_cross_build::read_prebuilt_lab_tool(
        &ctx.report_dir,
        alias,
        host_cross_build::NETNS_PROBE_BINARY_NAME,
    ) {
        Err(err) => Some(StageOutcome::Failed(format!(
            "netns probe provenance for '{alias}' is unreadable: {err}"
        ))),
        Ok(Some((path, sha256))) => ship_prebuilt_netns_probe(host, &path, &sha256, log_path),
        Ok(None) => {
            // A non-login ssh shell has no `$HOME/.cargo/bin` on PATH (the probe
            // build below runs under `bash -lc` for the same reason), so the check
            // must run in the same login-shell context or it reports `missing_cargo`
            // on every correctly bootstrapped guest (review XNETREV).
            let user_dependency_check = concat!(
                "bash -lc 'm=0; ",
                "test -d \"$HOME/Rustynet\" || { echo missing_rustynet_source_tree=true >&2; m=1; }; ",
                "cargo --version >/dev/null 2>&1 || { echo missing_cargo=true >&2; m=1; }; ",
                "exit $m'",
            );
            if let Some(outcome) = run_ssh_checked(
                host,
                user_dependency_check,
                log_path,
                "netns user dependency check (source tree, cargo)",
            ) {
                return Some(outcome);
            }
            run_ssh_checked(
                host,
                NETNS_PROBE_OFFLINE_BUILD,
                log_path,
                "offline build+stage rustynet-netns-probe (no prebuilt probe for this node)",
            )
        }
    }
}

/// The on-guest fallback: `--offline --locked`, so it never touches the
/// network, then a root-owned install (the probe runs as root, so it must not
/// stay writable by the SSH user in sticky `/tmp`).
const NETNS_PROBE_OFFLINE_BUILD: &str = "bash -lc 'set -e; cd \"$HOME/Rustynet\"; cargo build --release --offline --locked -p rustynet-netns-probe; sudo -n rm -f /tmp/rustynet-netns-probe; sudo -n install -o root -g root -m 0755 target/release/rustynet-netns-probe /tmp/rustynet-netns-probe'";

/// Remote script that receives the probe on stdin, checks it against the
/// pinned hash BEFORE installing it, installs it root-owned at
/// [`netns::PROBE_BIN`], and checks the installed copy again. `sha256` is
/// interpolated, so anything but 64 lowercase hex digits is refused.
fn netns_probe_ship_script(sha256: &str) -> Result<String, String> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "netns probe pin {sha256:?} is not 64 lowercase hex digits"
        ));
    }
    let probe = netns::PROBE_BIN;
    Ok(format!(
        "set -eu; umask 077; t=$(mktemp /tmp/rn-netns-probe.XXXXXX); trap 'rm -f \"$t\"' EXIT; \
         cat > \"$t\"; printf '%s  %s\\n' {sha256} \"$t\" | sha256sum -c --quiet -; \
         sudo -n rm -f {probe}; sudo -n install -o root -g root -m 0755 \"$t\" {probe}; \
         printf '%s  %s\\n' {sha256} {probe} | sudo -n sha256sum -c --quiet -"
    ))
}

/// The ssh command that receives the probe: [`netns_probe_ship_script`] on the
/// guest, with ssh's stdin left open (no `-n`) because the probe travels on it.
fn netns_probe_ship_command(host: &RemoteHost, sha256: &str) -> Result<Command, String> {
    let script = netns_probe_ship_script(sha256)?;
    Ok(build_ssh_command_with_stdin(host, &script, true))
}

/// Ship the prebuilt probe: re-hash the local copy against its pin, then
/// stream it over ssh to [`netns_probe_ship_script`].
fn ship_prebuilt_netns_probe(
    host: &RemoteHost,
    path: &Path,
    sha256: &str,
    log_path: &Path,
) -> Option<StageOutcome> {
    let label = "ship+verify prebuilt rustynet-netns-probe";
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Some(StageOutcome::Failed(format!(
                "{label}: read {} failed: {err}",
                path.display()
            )));
        }
    };
    let local = crate::vm_lab::sha256_hex_bytes(&bytes);
    if local != sha256 {
        return Some(StageOutcome::Failed(format!(
            "{label}: {} hashes to {local}, not its pinned {sha256}",
            path.display()
        )));
    }
    let mut cmd = match netns_probe_ship_command(host, sha256) {
        Ok(cmd) => cmd,
        Err(err) => return Some(StageOutcome::Failed(format!("{label}: {err}"))),
    };
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return Some(StageOutcome::Failed(format!(
                "failed to run {label}: {err}"
            )));
        }
    };
    let written = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(&bytes))
        .unwrap_or(Ok(()));
    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(err) => {
            return Some(StageOutcome::Failed(format!(
                "failed to run {label}: {err}"
            )));
        }
    };
    append_command_output(log_path, label, &output.stdout, &output.stderr);
    if let Err(err) = written {
        return Some(StageOutcome::Failed(format!(
            "{label}: streaming the probe failed: {err}"
        )));
    }
    if output.status.success() {
        None
    } else {
        Some(StageOutcome::Failed(format!(
            "{label} exited with {}: {}",
            output.status,
            failure_snippet(&output.stderr, &output.stdout)
        )))
    }
}

fn run_ssh_checked(
    host: &RemoteHost,
    remote_script: &str,
    log_path: &Path,
    label: &str,
) -> Option<StageOutcome> {
    let mut cmd = build_ssh_command(host, remote_script);
    command_failure_outcome(&mut cmd, log_path, label)
}

fn command_failure_outcome(
    cmd: &mut Command,
    log_path: &Path,
    label: &str,
) -> Option<StageOutcome> {
    match cmd.output() {
        Ok(output) => {
            append_command_output(log_path, label, &output.stdout, &output.stderr);
            if output.status.success() {
                None
            } else {
                Some(StageOutcome::Failed(format!(
                    "{label} exited with {}: {}",
                    output.status,
                    failure_snippet(&output.stderr, &output.stdout)
                )))
            }
        }
        Err(err) => Some(StageOutcome::Failed(format!(
            "failed to run {label}: {err}"
        ))),
    }
}

fn append_command_output(log_path: &Path, label: &str, stdout: &[u8], stderr: &[u8]) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let _ = writeln!(file, "\n== {label} ==");
        if !stdout.is_empty() {
            let _ = writeln!(file, "-- stdout --");
            let _ = file.write_all(stdout);
            let _ = writeln!(file);
        }
        if !stderr.is_empty() {
            let _ = writeln!(file, "-- stderr --");
            let _ = file.write_all(stderr);
            let _ = writeln!(file);
        }
    }
}

fn stage_report_path(stage_dir: &Path, stage_name: &str, profile: &str) -> PathBuf {
    stage_dir.join(format!("{stage_name}_{profile}_report.json"))
}

fn stage_report_path_for_idx(
    stage_dir: &Path,
    stage_name: &str,
    profile: &str,
    idx: usize,
) -> PathBuf {
    if idx == 0 {
        stage_dir.join(format!("{stage_name}_report.json"))
    } else {
        stage_report_path(stage_dir, stage_name, profile)
    }
}

fn stage_log_path_for_idx(
    stage_dir: &Path,
    stage_name: &str,
    profile: &str,
    idx: usize,
) -> PathBuf {
    if idx == 0 {
        stage_dir.join(format!("{stage_name}.log"))
    } else {
        stage_dir.join(format!("{stage_name}_{profile}.log"))
    }
}

fn cargo_ops_command(subcommand: &str) -> Result<Command, String> {
    // `--features vm-lab` is REQUIRED. Every `ops` verb driven through here is
    // `#[cfg(feature = "vm-lab")]`-gated, so without it cargo builds a
    // default-feature binary that lacks them and the call dies with
    // `unknown ops subcommand` — which surfaces as exit 64 (bad_args) and
    // reads like a caller argument error rather than a missing build feature.
    // That is exactly how `cross_network_preflight` recorded a FALSE RED.
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root()?).args([
        "run",
        "--quiet",
        "-p",
        "rustynet-cli",
        "--features",
        "vm-lab",
        "--",
        "ops",
        subcommand,
    ]);
    Ok(cmd)
}

fn run_command(mut cmd: Command, label: &str) -> StageOutcome {
    match cmd.output() {
        Ok(output) if output.status.success() => StageOutcome::Passed,
        Ok(output) => StageOutcome::Failed(format!(
            "{label} exited with {}: {}",
            output.status,
            failure_snippet(&output.stderr, &output.stdout)
        )),
        Err(err) => {
            // A bare ENOENT cannot say whether the program or its working
            // directory is missing; name both so the failure self-diagnoses.
            let cwd = cmd
                .get_current_dir()
                .map_or_else(|| "<inherited>".to_owned(), |dir| dir.display().to_string());
            StageOutcome::Failed(format!(
                "failed to run {label}: {err} (program `{}`, working directory `{cwd}`)",
                cmd.get_program().to_string_lossy()
            ))
        }
    }
}

/// The workspace root this stage drives `cargo` and `git` from.
///
/// This is the root the RUNNING orchestrator resolved (`--inventory` ancestors,
/// then cwd, validated by [`crate::workspace_root`]), never the root this
/// binary was COMPILED in: an orchestrator built on one machine and run on
/// another (katana) has a compile-time path that does not exist there, and
/// spawning with it as the working directory fails with a bare ENOENT.
/// Fail closed: an unresolvable root, or one that is not a directory carrying
/// the workspace markers, is an error — there is no fallback to the
/// compile-time path.
fn repo_root() -> Result<PathBuf, String> {
    let root = crate::workspace_root::try_workspace_root_path()
        .map_err(|err| format!("cross-network stage refused: workspace root unresolved: {err}"))?;
    if !root.is_dir() || !crate::workspace_root::is_workspace_root(&root) {
        return Err(format!(
            "cross-network stage refused: resolved workspace root `{}` is not a directory \
             carrying Cargo.toml and documents/operations",
            root.display()
        ));
    }
    Ok(root)
}

fn git_head_commit() -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(repo_root()?)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|err| format!("git rev-parse HEAD failed to start: {err}"))?;
    if !output.status.success() {
        return Err("git rev-parse HEAD failed".to_owned());
    }
    let commit = String::from_utf8(output.stdout)
        .map_err(|err| format!("git rev-parse HEAD returned non-UTF-8 output: {err}"))?;
    let trimmed = commit.trim();
    if trimmed.is_empty() {
        Err("git rev-parse HEAD returned empty output".to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn default_ssh_user(platform: VmGuestPlatform) -> &'static str {
    match platform {
        VmGuestPlatform::Windows => "administrator",
        VmGuestPlatform::Macos => "admin",
        _ => "debian",
    }
}

/// The failure text of a helper command. The `rustynet` CLI reports its errors
/// on STDOUT (`error [code]: ...`) and leaves stderr empty, so a stderr-only
/// snippet rendered every validator refusal as `exited with exit status: 1: `
/// (katana-xnet-14/16/37/44/61). Fall back to stdout when stderr is empty.
fn failure_snippet(stderr: &[u8], stdout: &[u8]) -> String {
    let from_stderr = stderr_snippet(stderr);
    if from_stderr.is_empty() {
        stderr_snippet(stdout)
    } else {
        from_stderr
    }
}

fn stderr_snippet(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .chars()
        .take(500)
        .collect::<String>()
        .replace('\n', " ")
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    #[test]
    fn failure_snippet_falls_back_to_stdout_when_stderr_is_empty() {
        assert_eq!(
            failure_snippet(b"", b"error [generic_failure (1)]: reason\n"),
            "error [generic_failure (1)]: reason"
        );
        assert_eq!(failure_snippet(b"boom\n", b"ignored"), "boom");
        assert_eq!(failure_snippet(b"", b""), "");
    }

    use super::*;

    /// F-8 of the 41-patch review: the backend gate of patch 0017 was tested
    /// as a function, but nothing checked that the stage RETURNS its outcome.
    /// The stage body cannot be driven without guests, so this reads it: the
    /// gate is called with the run's backend pin, its outcome is returned,
    /// and that happens after the topology gate and before the first NAT
    /// profile runs. MUTANT H17b (`let _ = outcome;` at the call site) now
    /// fails here.
    #[test]
    fn the_scenario_stage_returns_the_backend_gate_outcome_before_any_profile_runs() {
        // The implementation slice only: a search of the whole file would be
        // satisfied by this test's own text.
        let source = crate::vm_lab::implementation_source_slice(include_str!("cross_network.rs"))
            .expect("cross_network.rs has an implementation slice");
        let body = source
            .split("\nfn run_ported_scenario_stage(")
            .nth(1)
            .and_then(|rest| rest.split("\nfn ").next())
            .expect("run_ported_scenario_stage body");
        // Whitespace-free, so line wrapping cannot change the match.
        let compact: String = body.split_whitespace().collect();
        let topology_at = compact
            .find("prepare_scenario_stage(ctx,options,spec)")
            .expect("the topology gate");
        let gate_at = compact
            .find(
                "ifletSome(outcome)=cross_network_unprovable_on_pinned_backend(\
                 ctx.linux_backend.as_deref(),has_linux_node,spec.name,){returnoutcome;}",
            )
            .expect("the backend gate is called with the run's pin and its outcome is returned");
        let first_profile_at = compact
            .find("for(idx,profile)inoptions.nat_profiles.iter().enumerate(){")
            .expect("the profile loop");
        assert!(
            topology_at < gate_at && gate_at < first_profile_at,
            "topology gate, then backend gate, then the profiles"
        );
        assert_eq!(
            compact
                .matches("cross_network_unprovable_on_pinned_backend(")
                .count(),
            1,
            "one call site in the stage"
        );
        // The Linux-node input is computed from the adapters of this run.
        assert!(
            compact.contains(
                "lethas_linux_node=ctx.assignments.iter().any(|assignment|{ctx.adapters\
                 .get(assignment.alias.as_str()).is_some_and(|adapter|adapter.platform()==\
                 VmGuestPlatform::Linux)});"
            ),
            "has_linux_node is derived from the run's adapters: {compact}"
        );
    }

    /// A run pinned to the kernel backend gets the typed, BLOCKING "not
    /// provable on this backend" outcome for a cross-network scenario: never
    /// a pass, never a skip. MUTANT: return `None` (run the scenario) or a
    /// `Skipped` and this test fails.
    #[test]
    fn a_kernel_backend_pin_makes_a_cross_network_scenario_not_proven_never_a_pass() {
        use crate::vm_lab::orchestrator::error::ReasonCode;
        let outcome = cross_network_unprovable_on_pinned_backend(
            Some("linux-wireguard"),
            true,
            "cross_network_relay_remote_exit",
        )
        .expect("a kernel pin cannot prove a cross-network scenario");
        match &outcome {
            StageOutcome::NotProven { reason, detail } => {
                assert_eq!(*reason, ReasonCode::RequiredCapabilityAbsent);
                assert!(
                    detail.contains("cross_network_relay_remote_exit"),
                    "{detail}"
                );
                assert!(detail.contains("`linux-wireguard`"), "{detail}");
                assert!(
                    detail.contains("--linux-backend linux-wireguard-userspace-shared"),
                    "the remedy is named: {detail}"
                );
            }
            other => panic!("expected NotProven, got {other:?}"),
        }
        assert!(outcome.is_blocking(), "not provable is a blocking non-pass");
        assert!(!matches!(
            outcome,
            StageOutcome::Passed | StageOutcome::Skipped(_)
        ));
    }

    /// The real PASS path and the cases the gate must not judge: the
    /// authoritative backend runs the scenario; an unpinned run (backend
    /// unknown to the orchestrator) and a run with no Linux node are left to
    /// the scenario and its report.
    #[test]
    fn the_backend_gate_only_decides_on_an_explicit_non_authoritative_linux_pin() {
        assert_eq!(
            cross_network_unprovable_on_pinned_backend(
                Some(AUTHORITATIVE_TRANSPORT_LINUX_BACKEND),
                true,
                "cross_network_direct_remote_exit",
            ),
            None
        );
        assert_eq!(
            cross_network_unprovable_on_pinned_backend(
                None,
                true,
                "cross_network_direct_remote_exit"
            ),
            None
        );
        assert_eq!(
            cross_network_unprovable_on_pinned_backend(
                Some("linux-wireguard"),
                false,
                "cross_network_direct_remote_exit",
            ),
            None
        );
        // Every allow-listed pin is either the authoritative backend or gated.
        for mode in crate::vm_lab::LINUX_BACKEND_MODES {
            let gated = cross_network_unprovable_on_pinned_backend(Some(mode), true, "s");
            assert_eq!(
                gated.is_none(),
                *mode == AUTHORITATIVE_TRANSPORT_LINUX_BACKEND,
                "{mode}"
            );
        }
        // Source pin: the gate sits after the topology gate and before the
        // first profile runs.
        let production =
            crate::vm_lab::implementation_source_slice(include_str!("cross_network.rs"))
                .expect("cross_network.rs implementation slice must parse");
        let body = &production[production
            .find("fn run_ported_scenario_stage(")
            .expect("runner exists")..];
        let prepare = body
            .find("prepare_scenario_stage(ctx, options, spec)")
            .expect("prepare");
        let gate = body
            .find("cross_network_unprovable_on_pinned_backend(")
            .expect("gate");
        let profiles = body
            .find("for (idx, profile) in options.nat_profiles.iter().enumerate()")
            .expect("profile loop");
        assert!(prepare < gate && gate < profiles);
    }

    /// The profile names as plain strings, so assertions stay readable now
    /// that the flags parse onto `NatProfileId`.
    fn names(profiles: &[substrate::NatProfileId]) -> Vec<&str> {
        profiles
            .iter()
            .map(substrate::NatProfileId::as_str)
            .collect()
    }

    #[test]
    fn cross_network_options_default_to_baseline_lan() {
        let options = CrossNetworkOptions::default();
        assert!(options.enable_suite);
        assert_eq!(names(&options.nat_profiles), ["baseline_lan"]);
        assert_eq!(names(&options.required_nat_profiles), ["baseline_lan"]);
        assert_eq!(options.impairment_profile, "none");
        assert_eq!(options.substrate, CrossNetworkSubstrate::Netns);
    }

    #[test]
    fn cross_network_options_from_cli_dedupes_and_requires_requested_profiles() {
        let options = CrossNetworkOptions::from_cli(
            true,
            Some("baseline_lan, full_cone,baseline_lan"),
            None,
            Some("netem_100ms"),
            Some("vxlan"),
        )
        .expect("cross-network CLI options should parse");
        assert_eq!(names(&options.nat_profiles), ["baseline_lan", "full_cone"]);
        assert_eq!(
            names(&options.required_nat_profiles),
            ["baseline_lan", "full_cone"]
        );
        assert_eq!(options.impairment_profile, "netem_100ms");
        assert_eq!(options.substrate, CrossNetworkSubstrate::Vxlan);
    }

    /// CN-4, owner-approved (`OwnerDecisionDigest_2026-08-27.md` §16): the
    /// flags parse onto the CLOSED §D5.1 vocabulary. Every one of these strings
    /// PARSED before this change and reached a substrate as a free string.
    #[test]
    fn cross_network_nat_profile_flags_reject_names_outside_the_closed_vocabulary() {
        for bad in [
            "full-cone",
            "FULL_CONE",
            "baseline_lan_v2",
            "cone",
            "port_restricted",
            "1.2.3",
        ] {
            let err = CrossNetworkOptions::from_cli(true, Some(bad), None, None, None)
                .expect_err("an unknown NAT profile must fail at parse time");
            assert!(
                err.contains("--cross-network-nat-profiles")
                    && err.contains("unknown NAT profile")
                    // The error must NAME the vocabulary, not just refuse.
                    && err.contains("baseline_lan")
                    && err.contains("double_nat_cgnat"),
                "{bad:?}: {err}"
            );
        }
        // The same tightening applies to the `--required` half.
        let err =
            CrossNetworkOptions::from_cli(true, Some("full_cone"), Some("full-cone"), None, None)
                .expect_err("the required-profile flag is tightened too");
        assert!(
            err.contains("--cross-network-required-nat-profiles"),
            "{err}"
        );
        // One bad name in a list of good ones still fails the whole flag.
        assert!(
            CrossNetworkOptions::from_cli(
                true,
                Some("full_cone,typo_cone,symmetric"),
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn every_known_nat_profile_parses_through_the_flag() {
        for known in substrate::KNOWN_NAT_PROFILES {
            let options = CrossNetworkOptions::from_cli(true, Some(known), None, None, None)
                .unwrap_or_else(|err| panic!("{known} must parse: {err}"));
            assert_eq!(names(&options.nat_profiles), [*known]);
        }
    }

    /// The default must stay inside the closed vocabulary, or
    /// `default_nat_profile()` would be an unreachable panic waiting to happen.
    #[test]
    fn default_nat_profile_is_in_the_closed_vocabulary() {
        assert!(substrate::KNOWN_NAT_PROFILES.contains(&DEFAULT_PROFILE));
        assert_eq!(default_nat_profile().as_str(), DEFAULT_PROFILE);
    }

    fn profile(name: &str) -> substrate::NatProfileId {
        substrate::NatProfileId::parse(name).expect("known NAT profile")
    }

    /// The interim guard: the vxlan scenario stages do not apply a NAT profile,
    /// so every profile except the default is NOT PROVEN. It is a blocking
    /// non-pass, never a pass and never a skip, and the default (which needs no
    /// NAT) is left to the scenario and its report.
    #[test]
    fn a_nat_profile_the_stage_cannot_apply_is_not_proven_never_a_pass() {
        assert_eq!(
            cross_network_nat_profile_not_applied(&[profile("baseline_lan")], "s"),
            None
        );
        assert_eq!(cross_network_nat_profile_not_applied(&[], "s"), None);
        for name in [
            "full_cone",
            "port_restricted_cone",
            "symmetric",
            "double_nat_cgnat",
        ] {
            let outcome =
                cross_network_nat_profile_not_applied(&[profile(name)], "cross_network_stage")
                    .unwrap_or_else(|| panic!("{name} must not be provable here"));
            match &outcome {
                StageOutcome::NotProven { reason, detail } => {
                    assert_eq!(
                        *reason,
                        crate::vm_lab::orchestrator::error::ReasonCode::RequiredCapabilityAbsent
                    );
                    assert!(detail.contains("cross_network_stage"), "{detail}");
                    assert!(detail.contains(&format!("`{name}`")), "{detail}");
                    assert!(detail.contains("`baseline_lan`"), "{detail}");
                }
                other => panic!("expected NotProven for {name}, got {other:?}"),
            }
            assert!(outcome.is_blocking(), "{name}: a blocking non-pass");
            assert!(
                !matches!(outcome, StageOutcome::Passed | StageOutcome::Skipped(_)),
                "{name}: never a pass, never a skip"
            );
        }
    }

    /// A mixed request is refused as a whole, and names the first profile that
    /// cannot be applied, so `baseline_lan,symmetric` cannot launder the
    /// second profile behind a pass of the first.
    #[test]
    fn a_mixed_nat_profile_request_is_refused_naming_the_first_unapplied_profile() {
        let requested = [
            profile("baseline_lan"),
            profile("symmetric"),
            profile("full_cone"),
        ];
        match cross_network_nat_profile_not_applied(&requested, "s") {
            Some(StageOutcome::NotProven { detail, .. }) => {
                assert!(detail.contains("`symmetric`"), "{detail}");
                assert!(!detail.contains("`full_cone`"), "{detail}");
            }
            other => panic!("expected NotProven, got {other:?}"),
        }
    }

    /// Source pin: the guard runs after the topology gate (`prepare_scenario_stage`)
    /// and before the first profile runs (so before any guest is touched), and the
    /// profile loop still starts only after it.
    #[test]
    fn the_nat_profile_guard_sits_between_the_topology_gate_and_the_profile_loop() {
        let production =
            crate::vm_lab::implementation_source_slice(include_str!("cross_network.rs"))
                .expect("cross_network.rs implementation slice must parse");
        let body = &production[production
            .find("fn run_ported_scenario_stage(")
            .expect("runner exists")..];
        let prepare = body
            .find("prepare_scenario_stage(ctx, options, spec)")
            .expect("topology gate");
        let nat_guard = body
            .find("cross_network_nat_profile_not_applied(")
            .expect("nat guard");
        let profiles = body
            .find("for (idx, profile) in options.nat_profiles.iter().enumerate()")
            .expect("profile loop");
        assert!(prepare < nat_guard && nat_guard < profiles);
        // The guard speaks only when it returns Some: a call site that returns
        // NotProven unconditionally would stop every baseline_lan run too.
        assert!(
            body.contains(
                "if let Some(outcome) = cross_network_nat_profile_not_applied(&options.nat_profiles, spec.name) {\n        return outcome;\n    }"
            ),
            "the guard result must be returned only when the guard speaks"
        );
    }

    #[test]
    fn cross_network_options_reject_missing_required_profile() {
        let err = CrossNetworkOptions::from_cli(
            true,
            Some("baseline_lan"),
            Some("symmetric"),
            None,
            None,
        )
        .expect_err("required profile outside profile set must fail closed");
        assert!(err.contains("required NAT profile symmetric"));
    }

    #[test]
    fn cross_network_options_reject_control_chars() {
        let err =
            CrossNetworkOptions::from_cli(true, Some("baseline_lan\nfull_cone"), None, None, None)
                .expect_err("control char in profile must fail closed");
        assert!(err.contains("control chars"));
    }

    #[test]
    fn cross_network_options_reject_bad_profile_chars() {
        let err = CrossNetworkOptions::from_cli(true, Some("baseline_lan;rm"), None, None, None)
            .expect_err("shell punctuation in profile must fail closed");
        assert!(err.contains("ASCII letters"));
    }

    #[test]
    fn cross_network_options_reject_bad_substrate() {
        let err = CrossNetworkOptions::from_cli(true, None, None, None, Some("raw"))
            .expect_err("unknown substrate must fail closed");
        assert!(err.contains("invalid --cross-network-substrate"));
    }

    #[test]
    fn cross_network_command_start_failure_is_failed_outcome() {
        let outcome = run_command(
            Command::new("__rustynet_missing_cross_network_command__"),
            "missing-cross-network-command",
        );
        assert!(matches!(outcome, StageOutcome::Failed(_)));
    }

    /// Run `body` with the process-wide workspace root forced to `root`, then
    /// restore it (also when `body` panics).
    fn with_forced_workspace_root<T>(root: Option<PathBuf>, body: impl FnOnce() -> T) -> T {
        let _guard = crate::workspace_root::TEST_SERIALIZER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::workspace_root::set_workspace_root_for_tests(root);
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        crate::workspace_root::set_workspace_root_for_tests(None);
        match out {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// The compile-time workspace root: the path of the machine the
    /// orchestrator was BUILT on, which need not exist where it runs.
    fn compiled_in_workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .expect("crate dir has a workspace parent")
    }

    /// katana-xnet-1150: `cargo_ops_command` spawned with the compile-time root
    /// as its cwd, which does not exist on the run host, so the stage died with
    /// a bare ENOENT. The cwd must be the root the running orchestrator
    /// resolved, not the compiled-in one.
    #[test]
    fn cargo_ops_command_runs_in_runtime_resolved_root_not_compiled_in_root() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let runtime_root = tmp.path().join("runtime-tree");
        fs::create_dir_all(runtime_root.join("documents/operations")).expect("marker dir");
        fs::write(runtime_root.join("Cargo.toml"), "[workspace]\n").expect("marker file");
        assert_ne!(runtime_root, compiled_in_workspace_root());

        let cmd = with_forced_workspace_root(Some(runtime_root.clone()), || {
            cargo_ops_command("write-cross-network-preflight-report")
                .expect("a valid runtime root must be accepted")
        });
        assert_eq!(cmd.get_current_dir(), Some(runtime_root.as_path()));
        assert_ne!(
            cmd.get_current_dir(),
            Some(compiled_in_workspace_root().as_path())
        );
    }

    #[test]
    fn repo_root_refuses_missing_or_unmarked_root_without_compile_time_fallback() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Root that does not exist (the katana failure shape).
        let missing = tmp.path().join("does-not-exist");
        let err = with_forced_workspace_root(Some(missing.clone()), repo_root)
            .expect_err("a missing root must be refused");
        assert!(err.contains("cross-network stage refused"), "{err}");
        assert!(err.contains(&missing.display().to_string()), "{err}");

        // Directory that exists but is not a workspace root.
        let unmarked = tmp.path().join("unmarked");
        fs::create_dir_all(&unmarked).expect("dir");
        let err = with_forced_workspace_root(Some(unmarked), repo_root)
            .expect_err("an unmarked directory must be refused");
        assert!(err.contains("Cargo.toml and documents/operations"), "{err}");

        // Every consumer refuses rather than substituting another directory.
        let cargo_err = with_forced_workspace_root(Some(missing.clone()), || {
            cargo_ops_command("write-cross-network-preflight-report")
        })
        .expect_err("cargo_ops_command must refuse");
        assert!(
            cargo_err.contains("cross-network stage refused"),
            "{cargo_err}"
        );
        let git_err = with_forced_workspace_root(Some(missing), git_head_commit)
            .expect_err("git_head_commit must refuse");
        assert!(git_err.contains("cross-network stage refused"), "{git_err}");
    }

    #[test]
    fn run_command_start_failure_names_program_and_working_directory() {
        let mut cmd = Command::new("__rustynet_missing_cross_network_command__");
        cmd.current_dir("/nonexistent-rustynet-cwd");
        let StageOutcome::Failed(msg) = run_command(cmd, "probe") else {
            panic!("a spawn failure must be a failed outcome");
        };
        assert!(
            msg.contains("__rustynet_missing_cross_network_command__"),
            "{msg}"
        );
        assert!(msg.contains("/nonexistent-rustynet-cwd"), "{msg}");
    }

    #[test]
    fn strip_ssh_host_removes_user_and_port() {
        assert_eq!(strip_ssh_host("debian@192.168.64.10"), "192.168.64.10");
        assert_eq!(strip_ssh_host("192.168.64.10:2222"), "192.168.64.10");
        assert_eq!(strip_ssh_host("debian@[fe80::1]:2222"), "fe80::1");
    }

    /// CN-PROOF-D1 fixtures. The NAT-matrix gate and the scenario suites it
    /// grades must answer identically on a topology that cannot dispatch, so
    /// both are driven through their real stage entry points here.
    mod nat_matrix_gate {
        use super::*;
        use crate::vm_lab::DaemonProbeOp;
        use crate::vm_lab::orchestrator::adapter::node_adapter::{
            NodeAdapter, SshConnectionParams,
        };
        use crate::vm_lab::orchestrator::error::{
            AdapterError, BundleKind, GossipIdentity, InstallReport, MembershipOwnerKey,
            MembershipSnapshot, NodeId, NodeMembershipPeer, TrafficTestResult, TunnelsList,
            ValidatorReport, WireguardPublicKey,
        };
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        use crate::vm_lab::orchestrator::source_archive::SourceArchive;

        /// Adapter double that answers only what topology resolution asks:
        /// `platform` and `ssh_connection_params`. Everything else is
        /// `unimplemented!()` so a future guard that starts touching a node
        /// fails loudly instead of silently taking a default.
        #[derive(Debug)]
        struct FakeSshAdapter {
            alias: String,
            host: String,
        }

        impl NodeAdapter for FakeSshAdapter {
            fn platform(&self) -> VmGuestPlatform {
                VmGuestPlatform::Linux
            }
            fn alias(&self) -> &str {
                &self.alias
            }
            fn ssh_connection_params(&self) -> Option<SshConnectionParams> {
                Some(SshConnectionParams::new(
                    self.host.clone(),
                    22,
                    Some("debian".to_owned()),
                    PathBuf::from("/dev/null"),
                    PathBuf::from("/dev/null"),
                ))
            }
            fn install_daemon(
                &self,
                _source: &SourceArchive,
                _ctx: &OrchestrationContext,
            ) -> Result<InstallReport, AdapterError> {
                unimplemented!()
            }
            fn start_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn stop_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn restart_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn uninstall_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn issue_membership_owner_key(&self) -> Result<MembershipOwnerKey, AdapterError> {
                unimplemented!()
            }
            fn init_membership_snapshot(
                &self,
                _owner_key: &MembershipOwnerKey,
                _peers: &[NodeMembershipPeer],
            ) -> Result<MembershipSnapshot, AdapterError> {
                unimplemented!()
            }
            fn distribute_signed_bundle(
                &self,
                _kind: BundleKind,
                _bundle_path: &Path,
            ) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn distribute_verifier_key(
                &self,
                _kind: BundleKind,
                _pub_key_path: &Path,
            ) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn issue_bundles_to_dir(
                &self,
                _kind: BundleKind,
                _env_content: &str,
                _local_out_dir: &Path,
            ) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn collect_wireguard_public_key(&self) -> Result<WireguardPublicKey, AdapterError> {
                unimplemented!()
            }
            fn collect_gossip_identity(&self) -> Result<GossipIdentity, AdapterError> {
                unimplemented!()
            }
            fn collect_node_id(&self) -> Result<NodeId, AdapterError> {
                unimplemented!()
            }
            fn run_validator(
                &self,
                _op: DaemonProbeOp,
                _extra_args: &[String],
            ) -> Result<ValidatorReport, AdapterError> {
                unimplemented!()
            }
            fn ping_mesh_peer(&self, _peer: &str) -> Result<TrafficTestResult, AdapterError> {
                unimplemented!()
            }
            fn probe_denied_peer(&self, _denied: &str) -> Result<TrafficTestResult, AdapterError> {
                unimplemented!()
            }
            fn collect_active_tunnels(&self) -> Result<TunnelsList, AdapterError> {
                unimplemented!()
            }
            fn cleanup_runtime_state(&self) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn check_ssh_reachable(&self) -> Result<(), AdapterError> {
                unimplemented!()
            }
            fn endpoint(&self) -> String {
                unimplemented!()
            }
            fn collect_mesh_ip(&self) -> Result<String, AdapterError> {
                unimplemented!()
            }
            fn collect_artifacts(&self, _dst: &Path) -> Result<(), AdapterError> {
                unimplemented!()
            }
        }

        /// A context whose assigned roles sit at the given management
        /// addresses — the plane `distinct_underlay_prefixes` actually reads.
        fn ctx_with(nodes: &[(&str, NodeRole, &str)]) -> OrchestrationContext {
            let assignments = nodes
                .iter()
                .map(|(alias, role, _)| NodeRoleAssignment {
                    alias: (*alias).to_owned(),
                    role: role.clone(),
                })
                .collect();
            let mut ctx =
                OrchestrationContext::new(assignments, std::env::temp_dir(), "cnproof".to_owned());
            for (alias, _, host) in nodes {
                ctx.adapters.insert(
                    (*alias).to_owned(),
                    Box::new(FakeSshAdapter {
                        alias: (*alias).to_owned(),
                        host: (*host).to_owned(),
                    }),
                );
            }
            ctx
        }

        fn vxlan_options() -> CrossNetworkOptions {
            CrossNetworkOptions {
                substrate: CrossNetworkSubstrate::Vxlan,
                ..CrossNetworkOptions::default()
            }
        }

        /// The one topology CN-PROOF-D1 was found on: a single /24, no `entry`
        /// or `aux` node, so not one scenario suite can dispatch. The gate must
        /// skip with the sibling suites' verbatim reason — it used to shell to
        /// the validator, find no matrix records, and fail the whole run.
        #[test]
        fn an_undispatchable_topology_skips_the_nat_matrix_gate_for_the_sibling_reason() {
            let mut ctx = ctx_with(&[
                ("client-1", NodeRole::Client, "192.168.64.10"),
                ("exit-1", NodeRole::Exit, "192.168.64.11"),
            ]);
            let sibling = CrossNetworkDirectRemoteExitStage::new(vxlan_options()).execute(&mut ctx);
            let matrix = CrossNetworkNatMatrixStage::new(vxlan_options()).execute(&mut ctx);
            assert_eq!(matrix, sibling, "the gate must grade as its suites do");
            assert!(
                matches!(matrix, StageOutcome::Skipped(ref reason)
                    if reason.contains("requires a role that no node in this topology is assigned")),
                "{matrix:?}"
            );
        }

        /// The second guard, reached only once the roles exist: every node on
        /// one underlay /24. Same requirement — the gate skips for the reason
        /// its suites skip for, not `fail`.
        #[test]
        fn a_single_underlay_prefix_skips_the_nat_matrix_gate_for_the_sibling_reason() {
            let mut ctx = ctx_with(&[
                ("client-1", NodeRole::Client, "192.168.64.10"),
                ("exit-1", NodeRole::Exit, "192.168.64.11"),
                ("entry-1", NodeRole::Entry, "192.168.64.12"),
                ("aux-1", NodeRole::Aux, "192.168.64.13"),
            ]);
            let sibling = CrossNetworkRemoteExitSoakStage::new(vxlan_options()).execute(&mut ctx);
            let matrix = CrossNetworkNatMatrixStage::new(vxlan_options()).execute(&mut ctx);
            assert_eq!(matrix, sibling);
            assert!(
                matches!(matrix, StageOutcome::Skipped(ref reason)
                    if reason.contains("distinct underlay prefixes")),
                "{matrix:?}"
            );
        }

        /// The fail-closed case, preserved. A topology that CAN dispatch the
        /// suites passes the shared guard, so the gate reaches the validator —
        /// which is what fails the stage on missing matrix evidence and passes
        /// it on complete evidence. Asserted at the guard because everything
        /// past it is an out-of-process `ops` validator call.
        #[test]
        fn a_dispatchable_topology_reaches_the_nat_matrix_validator() {
            let ctx = ctx_with(&[
                ("client-1", NodeRole::Client, "192.168.64.10"),
                ("exit-1", NodeRole::Exit, "192.168.0.30"),
                ("entry-1", NodeRole::Entry, "192.168.64.12"),
                ("aux-1", NodeRole::Aux, "192.168.0.31"),
            ]);
            assert!(
                resolve_dispatchable_topology(&ctx, &vxlan_options()).is_ok(),
                "a dispatchable topology must not be skipped away from the validator"
            );
        }

        /// The topology gate wins over the NAT guard: a run whose topology cannot
        /// dispatch is a typed skip whatever NAT profile was asked for, never a
        /// NOT PROVEN naming a profile it could never have run.
        #[test]
        fn an_undispatchable_topology_skips_before_the_nat_profile_guard_speaks() {
            let mut ctx = ctx_with(&[
                ("client-1", NodeRole::Client, "192.168.64.10"),
                ("exit-1", NodeRole::Exit, "192.168.64.11"),
                ("entry-1", NodeRole::Entry, "192.168.64.12"),
                ("aux-1", NodeRole::Aux, "192.168.64.13"),
            ]);
            let options =
                CrossNetworkOptions::from_cli(true, Some("symmetric"), None, None, Some("vxlan"))
                    .expect("options");
            let outcome = CrossNetworkDirectRemoteExitStage::new(options).execute(&mut ctx);
            assert!(
                matches!(outcome, StageOutcome::Skipped(ref reason)
                    if reason.contains("distinct underlay prefixes")),
                "{outcome:?}"
            );
        }

        /// The decisive wiring of the NAT guard, through the real stages: a
        /// dispatchable vxlan run that asks for a profile the stage cannot apply
        /// is NOT PROVEN (never a pass, never a skip), whichever of the eight
        /// scenario stages it reaches, and also when `baseline_lan` is the
        /// REQUIRED profile (so the guard must read `nat_profiles`, the list
        /// that selects the scenario, not `required_nat_profiles`, the list the
        /// matrix grades). Pins the call site that the unit tests of the guard
        /// function alone cannot see: a discarded result or the wrong list.
        #[test]
        fn a_dispatchable_run_with_an_unapplied_nat_profile_is_not_proven() {
            // Documentation addresses (RFC 5737, never routed) and a private report
            // directory: if the guard were ever defeated this test would run real
            // scenario code, which must neither reach a real host nor leave fixed-name
            // directories in the shared temp dir.
            let mut ctx = ctx_with(&[
                ("client-1", NodeRole::Client, "192.0.2.10"),
                ("exit-1", NodeRole::Exit, "198.51.100.30"),
                ("entry-1", NodeRole::Entry, "192.0.2.12"),
                ("aux-1", NodeRole::Aux, "198.51.100.31"),
            ]);
            ctx.report_dir = unique_witness_dir("nat_guard_through_stage");
            for (profiles, required) in [
                ("symmetric", "symmetric"),
                ("baseline_lan,symmetric", "baseline_lan"),
                ("baseline_lan,baseline_lan,full_cone", "baseline_lan"),
            ] {
                let options = CrossNetworkOptions::from_cli(
                    true,
                    Some(profiles),
                    Some(required),
                    None,
                    Some("vxlan"),
                )
                .expect("options");
                // Every scenario stage kind shares `run_ported_scenario_stage`;
                // all eight are driven so a guard limited to some of them
                // (a kind-specific exemption) cannot stay green.
                for (stage, outcome) in [
                    (
                        "direct_remote_exit",
                        CrossNetworkDirectRemoteExitStage::new(options.clone()).execute(&mut ctx),
                    ),
                    (
                        "relay_remote_exit",
                        CrossNetworkRelayRemoteExitStage::new(options.clone()).execute(&mut ctx),
                    ),
                    (
                        "traversal_adversarial",
                        CrossNetworkTraversalAdversarialStage::new(options.clone())
                            .execute(&mut ctx),
                    ),
                    (
                        "node_network_switch",
                        CrossNetworkNodeNetworkSwitchStage::new(options.clone()).execute(&mut ctx),
                    ),
                    (
                        "failback_roaming",
                        CrossNetworkFailbackRoamingStage::new(options.clone()).execute(&mut ctx),
                    ),
                    (
                        "controller_switch",
                        CrossNetworkControllerSwitchStage::new(options.clone()).execute(&mut ctx),
                    ),
                    (
                        "remote_exit_dns",
                        CrossNetworkRemoteExitDnsStage::new(options.clone()).execute(&mut ctx),
                    ),
                    (
                        "remote_exit_soak",
                        CrossNetworkRemoteExitSoakStage::new(options.clone()).execute(&mut ctx),
                    ),
                ] {
                    assert!(
                        matches!(outcome, StageOutcome::NotProven { .. }),
                        "{stage}: {profiles} / required {required}: {outcome:?}"
                    );
                }
            }
            let _ = fs::remove_dir_all(&ctx.report_dir);
        }

        /// The substrate guard is shared too: a netns run skips the gate and
        /// every scenario suite with one reason, not two.
        #[test]
        fn a_non_vxlan_substrate_skips_the_gate_and_its_suites_alike() {
            let mut ctx = ctx_with(&[
                ("client-1", NodeRole::Client, "192.168.64.10"),
                ("exit-1", NodeRole::Exit, "192.168.0.30"),
                ("entry-1", NodeRole::Entry, "192.168.64.12"),
                ("aux-1", NodeRole::Aux, "192.168.0.31"),
            ]);
            let options = CrossNetworkOptions::default();
            assert_eq!(options.substrate, CrossNetworkSubstrate::Netns);
            let sibling = CrossNetworkDirectRemoteExitStage::new(options.clone()).execute(&mut ctx);
            let matrix = CrossNetworkNatMatrixStage::new(options).execute(&mut ctx);
            assert_eq!(matrix, sibling);
            assert!(
                matches!(matrix, StageOutcome::Skipped(ref reason)
                    if reason.contains("requires the vxlan cross-network substrate")),
                "{matrix:?}"
            );
        }
    }

    #[test]
    fn same_ipv4_prefix_detects_same_slash_24() {
        assert!(same_ipv4_prefix(
            "192.168.64.10".parse().unwrap(),
            "192.168.64.99".parse().unwrap(),
            24
        ));
        assert!(!same_ipv4_prefix(
            "192.168.64.10".parse().unwrap(),
            "192.168.65.10".parse().unwrap(),
            24
        ));
    }

    // ---- QH-83 evidence-on-pass witnesses ---------------------------------
    //
    // Each stage's declared witness must match the artifact its `Passed`
    // verdict actually rests on, and the write must be fatal. These tests pin
    // both halves: the catalog declaration and the fail-closed verifier.

    /// Create a fresh, never-before-existing `cn_witness_{label}_{stamp}` dir
    /// under `base`. `create_dir` (not `create_dir_all`) is exclusive: an
    /// `AlreadyExists` means another test already owns that name, so draw a new
    /// stamp and retry instead of silently sharing the directory (the old
    /// pid+nanos scheme collided because macOS `SystemTime` has microsecond
    /// resolution and the `scenario_witness_tests!` pair share one label).
    fn create_exclusive_witness_dir(
        base: &Path,
        label: &str,
        mut stamp: impl FnMut() -> String,
    ) -> PathBuf {
        for _ in 0..1000 {
            let dir = base.join(format!("cn_witness_{label}_{}", stamp()));
            match std::fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("temp witness dir {}: {err}", dir.display()),
            }
        }
        panic!("could not allocate a unique witness dir for {label}");
    }

    fn unique_witness_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        create_exclusive_witness_dir(&std::env::temp_dir(), label, || {
            format!(
                "{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            )
        })
    }

    #[test]
    fn witness_dir_allocation_never_shares_a_dir_even_with_a_frozen_stamp() {
        let base = unique_witness_dir("base");
        // A stamp source stuck on one value models two tests drawing the same
        // pid+nanos: the exclusive create must skip the taken name.
        let mut draws = vec!["same", "same", "same", "other"].into_iter();
        let mut stamp = || draws.next().expect("stamp").to_string();
        let first = create_exclusive_witness_dir(&base, "x", &mut stamp);
        let second = create_exclusive_witness_dir(&base, "x", &mut stamp);
        assert_ne!(
            first, second,
            "second allocation must not reuse the first dir"
        );
        assert!(first.ends_with("cn_witness_x_same"));
        assert!(second.ends_with("cn_witness_x_other"));
        std::fs::remove_dir_all(&base).expect("cleanup");
    }

    #[test]
    fn unique_witness_dir_is_unique_across_threads_with_one_label() {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    (0..32)
                        .map(|_| unique_witness_dir("race"))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut all = HashSet::new();
        for handle in handles {
            for dir in handle.join().expect("thread") {
                assert!(all.insert(dir.clone()), "duplicate dir {}", dir.display());
                std::fs::remove_dir_all(&dir).expect("cleanup");
            }
        }
        assert_eq!(all.len(), 8 * 32);
    }

    /// QH-83 macro: for one scenario stage, pin the StageLog declaration and
    /// prove the per-profile witness line lands in that stage's own log, then
    /// prove the write failure propagates instead of degrading to best-effort.
    macro_rules! scenario_witness_tests {
        ($stage_id:ident, $content_test:ident, $failure_test:ident) => {
            #[test]
            fn $content_test() {
                use crate::vm_lab::orchestrator::stage::StageEvidence;
                assert_eq!(
                    StageId::$stage_id.evidence(),
                    StageEvidence::StageLog,
                    "the catalog row must declare StageLog for this scenario stage"
                );
                let dir = unique_witness_dir(stringify!($stage_id));
                let stage = StageId::$stage_id.as_str();
                let report_relative = format!("{stage}/{stage}_report.json");
                super::write_scenario_profile_witness(
                    &dir,
                    stage,
                    "baseline_lan",
                    0,
                    Path::new(&report_relative),
                )
                .expect("witness line must write");
                let log = std::fs::read_to_string(
                    crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(&dir, stage),
                )
                .expect("stage log must exist");
                assert!(
                    log.contains(&format!(
                        "scenario_pass profile=baseline_lan idx=0 report={report_relative}"
                    )),
                    "witness line must carry profile, index, and report path: {log}"
                );
                std::fs::remove_dir_all(&dir).expect("cleanup");
            }

            #[test]
            fn $failure_test() {
                let dir = unique_witness_dir(stringify!($stage_id));
                // A regular file where the log's parent directory must be
                // makes the append fail; the helper must surface that error
                // (the stage then fails) instead of swallowing it.
                std::fs::write(dir.join("logs"), b"not a directory").expect("blocker file");
                let stage = StageId::$stage_id.as_str();
                let err = super::write_scenario_profile_witness(
                    &dir,
                    stage,
                    "baseline_lan",
                    0,
                    Path::new(&format!("{stage}/{stage}_report.json")),
                )
                .expect_err("witness write failure must propagate");
                assert!(!err.is_empty());
                let _ = std::fs::remove_dir_all(&dir);
            }
        };
    }

    scenario_witness_tests!(
        CrossNetworkDirectRemoteExit,
        cross_network_direct_remote_exit_witness_line_carries_profile_and_report_path,
        cross_network_direct_remote_exit_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkNodeNetworkSwitch,
        cross_network_node_network_switch_witness_line_carries_profile_and_report_path,
        cross_network_node_network_switch_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkRelayRemoteExit,
        cross_network_relay_remote_exit_witness_line_carries_profile_and_report_path,
        cross_network_relay_remote_exit_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkFailbackRoaming,
        cross_network_failback_roaming_witness_line_carries_profile_and_report_path,
        cross_network_failback_roaming_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkControllerSwitch,
        cross_network_controller_switch_witness_line_carries_profile_and_report_path,
        cross_network_controller_switch_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkTraversalAdversarial,
        cross_network_traversal_adversarial_witness_line_carries_profile_and_report_path,
        cross_network_traversal_adversarial_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkRemoteExitDns,
        cross_network_remote_exit_dns_witness_line_carries_profile_and_report_path,
        cross_network_remote_exit_dns_witness_write_failure_is_propagated
    );
    scenario_witness_tests!(
        CrossNetworkRemoteExitSoak,
        cross_network_remote_exit_soak_witness_line_carries_profile_and_report_path,
        cross_network_remote_exit_soak_witness_write_failure_is_propagated
    );

    #[test]
    fn cross_network_preflight_declared_witness_matches_its_artifact_path() {
        use crate::vm_lab::orchestrator::stage::StageEvidence;
        assert_eq!(
            StageId::CrossNetworkPreflight.evidence(),
            StageEvidence::File(PREFLIGHT_REPORT_RELATIVE)
        );
    }

    #[test]
    fn cross_network_preflight_pass_without_report_artifact_is_fatal() {
        let dir = unique_witness_dir("preflight_missing");
        let err =
            super::verify_report_artifact(&dir, PREFLIGHT_REPORT_RELATIVE).expect_err("missing");
        assert!(err.contains(PREFLIGHT_REPORT_RELATIVE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn cross_network_nat_classification_declared_witness_matches_its_artifact_path() {
        use crate::vm_lab::orchestrator::stage::StageEvidence;
        assert_eq!(
            StageId::CrossNetworkNatClassification.evidence(),
            StageEvidence::File(NAT_CLASSIFICATION_REPORT_RELATIVE)
        );
    }

    #[test]
    fn cross_network_nat_classification_pass_without_report_artifact_is_fatal() {
        let dir = unique_witness_dir("nat_class_missing");
        let err = super::verify_report_artifact(&dir, NAT_CLASSIFICATION_REPORT_RELATIVE)
            .expect_err("missing");
        assert!(err.contains(NAT_CLASSIFICATION_REPORT_RELATIVE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn cross_network_nat_matrix_declared_witness_matches_its_artifact_path() {
        use crate::vm_lab::orchestrator::stage::StageEvidence;
        assert_eq!(
            StageId::CrossNetworkNatMatrix.evidence(),
            StageEvidence::File(NAT_MATRIX_REPORT_RELATIVE)
        );
    }

    #[test]
    fn cross_network_nat_matrix_pass_without_report_artifact_is_fatal() {
        let dir = unique_witness_dir("nat_matrix_missing");
        let err =
            super::verify_report_artifact(&dir, NAT_MATRIX_REPORT_RELATIVE).expect_err("missing");
        assert!(err.contains(NAT_MATRIX_REPORT_RELATIVE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn verify_report_artifact_rejects_an_empty_file() {
        let dir = unique_witness_dir("empty_artifact");
        std::fs::create_dir_all(dir.join("cross_network_preflight")).expect("stage dir");
        std::fs::write(dir.join(PREFLIGHT_REPORT_RELATIVE), b"").expect("empty artifact");
        let err =
            super::verify_report_artifact(&dir, PREFLIGHT_REPORT_RELATIVE).expect_err("empty");
        assert!(err.contains(PREFLIGHT_REPORT_RELATIVE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_nat_gate_report_failure_names_the_file() {
        // A directory where the report file must be written makes fs::write
        // fail; the fatal helper surfaces the error naming the witness file.
        let dir = unique_witness_dir("nat_gate_write_fail");
        std::fs::create_dir_all(dir.join(NAT_GATE_REPORT_FILE)).expect("blocker dir");
        let err = super::write_nat_gate_report(&dir, &[], None).expect_err("write must fail");
        assert!(err.contains(NAT_GATE_REPORT_FILE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_nat_gate_report_writes_rows_and_gate_error() {
        let dir = unique_witness_dir("nat_gate_write_ok");
        super::write_nat_gate_report(&dir, &[], Some("gate unavailable"))
            .expect("write must succeed");
        let body =
            std::fs::read_to_string(dir.join(NAT_GATE_REPORT_FILE)).expect("report readable");
        assert!(body.contains("== netns NAT mapping + filtering gates =="));
        assert!(body.contains("GATE COULD NOT RUN: gate unavailable"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// lenovo-lab-1003: the on-guest probe build went to crates.io and timed
    /// out. The fallback build must never touch the network.
    #[test]
    fn the_on_guest_probe_build_is_offline_and_locked() {
        assert!(
            NETNS_PROBE_OFFLINE_BUILD
                .contains("cargo build --release --offline --locked -p rustynet-netns-probe")
        );
        assert!(NETNS_PROBE_OFFLINE_BUILD.contains("install -o root -g root -m 0755"));
    }

    fn dummy_remote_host() -> RemoteHost {
        RemoteHost {
            host: "192.0.2.10".to_string(),
            port: 22,
            user: Some("debian".to_string()),
            identity_file: PathBuf::from("/nonexistent/id"),
            known_hosts: PathBuf::from("/nonexistent/known_hosts"),
        }
    }

    fn ssh_args(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    /// lenovo-lab-1004: the probe is streamed to the guest on ssh's stdin, but
    /// the shared ssh command line carried `-n` (stdin from /dev/null), so the
    /// guest received nothing and the stage failed with `Broken pipe`. The
    /// streaming command must not carry `-n`; every other remote command still
    /// does, so none of them can swallow the stage's own stdin.
    #[test]
    fn the_probe_ship_command_keeps_stdin_and_every_other_ssh_command_drops_it() {
        let host = dummy_remote_host();
        let script = "cat > /x";
        let streaming = ssh_args(&build_ssh_command_with_stdin(&host, script, true));
        assert!(!streaming.iter().any(|arg| arg == "-n"), "{streaming:?}");
        let plain = ssh_args(&build_ssh_command(&host, script));
        assert_eq!(plain.first().map(String::as_str), Some("-n"), "{plain:?}");
        // Everything else is identical, so the streaming form loses no
        // hardening option (batch mode, strict host keys, identity pinning).
        assert_eq!(streaming, plain[1..].to_vec());
        for must_have in [
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "IdentitiesOnly=yes",
        ] {
            assert!(streaming.iter().any(|arg| arg == must_have), "{must_have}");
        }
        assert_eq!(streaming.last().map(String::as_str), Some(script));
    }

    /// The command the stage really spawns to ship the probe: no `-n` (the
    /// probe is its stdin), the pinned-hash script as the remote command, and a
    /// bad pin refused before anything is spawned.
    #[test]
    fn the_probe_ship_stage_command_streams_on_stdin_and_runs_the_pinned_script() {
        let host = dummy_remote_host();
        let sha = "ab".repeat(32);
        let cmd = netns_probe_ship_command(&host, &sha).unwrap();
        let args = ssh_args(&cmd);
        assert!(!args.iter().any(|arg| arg == "-n"), "{args:?}");
        assert_eq!(
            args.last().map(String::as_str),
            Some(netns_probe_ship_script(&sha).unwrap().as_str())
        );
        assert!(netns_probe_ship_command(&host, "not-a-hash").is_err());
    }

    #[test]
    fn the_ship_script_checks_the_pin_before_and_after_installing() {
        let sha = "ab".repeat(32);
        let script = netns_probe_ship_script(&sha).unwrap();
        let check = script.find("sha256sum -c").expect("pre-install check");
        let install = script
            .find("install -o root -g root -m 0755")
            .expect("install");
        let recheck = script.rfind("sha256sum -c").expect("post-install check");
        assert!(check < install && install < recheck, "{script}");
        assert!(script.contains(netns::PROBE_BIN));
        for bad in [
            "",
            "AB",
            &"g".repeat(64),
            &format!("{}; rm -rf /", "a".repeat(64)),
        ] {
            assert!(netns_probe_ship_script(bad).is_err(), "{bad:?}");
        }
    }
}
