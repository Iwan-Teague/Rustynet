//! The NAT bracket: everything that wraps ONE (stage, NAT profile) scenario
//! run on the vxlan substrate so that the run can be judged.
//!
//! A scenario stage asked for a NAT profile used to run on the flat overlay and
//! write a report naming a NAT that no packet crossed. The bracket makes the
//! label true, and proves it, in this order:
//!
//! 1. provision the observer on a flat guest and route it to both sites;
//! 2. build the routed control (router site, no NAT rule) on the client and
//!    the exit and align the site MTUs;
//! 3. take the flat probe of each site;
//! 4. apply the profile to each site and align the MTUs again;
//! 5. record the apply, then the structure, the applied probe and the counters;
//! 6. run the scenario;
//! 7. read the flow (conntrack, counters, the endpoint every peer holds);
//! 8. reset BOTH sites to `baseline_lan`, then remove the observer;
//! 9. restore the direct baseline (so the egress pin follows the device back);
//! 10. judge the collected witness with the same judge the report validator
//!     uses.
//!
//! Failure rules, all enforced here and pinned by the tests below:
//!
//! * Once any site has been touched, EVERY error path resets both sites and
//!   removes the observer. The sweep tests fail every leaf command and every
//!   substrate operation in turn and check that.
//! * A site that cannot be reset, an observer that cannot be removed or a
//!   baseline that cannot be restored leaves the lab dirty: that is a
//!   `Failed` ([`BracketDecision::LabNotRestored`]), never a pass and never a
//!   quiet `NotProven`.
//! * A scenario that did not run, or ran and passed without a judged witness,
//!   is `NotProven` ([`BracketDecision::NotProven`]): a pass report would name
//!   a NAT nobody showed. A scenario that ran and failed keeps its own fail
//!   report.
//! * `baseline_lan` has no collectable witness (no router site, and a probe
//!   from the node's own namespace is dropped by the daemon's killswitch); the
//!   bracket refuses it before the first command.
//! * The collector is a pure observer and the judge decides. The bracket never
//!   edits a witness.

use super::nat_witness::{NatWitnessCollector, WitnessNodeSpec, align_site_mtus};
use super::substrate::{
    NatApplyError, NatModifiers, NatProfileId, NetLeafRunner, ObserverAddressing, RelayCounters,
    SiteRef, SubstrateHandle, VxlanSubstrateProvider,
};
use crate::ops_cross_network_nat_witness::{NatPathExpectation, judge_nat_enforcement};
use rand::{TryRngCore, rngs::OsRng};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

/// What the bracket needs from the substrate. The real implementation is
/// [`VxlanBracketSubstrate`]; the tests use a fake that records every
/// operation and can be made to fail at any one of them.
///
/// `site` is the orchestrator alias of a participating node (the vxlan
/// substrate's notion of a site), `guest` the alias of the flat guest that
/// hosts the observer.
pub trait BracketSubstrate {
    /// Stand up the observer on `guest`. Returns the observer's overlay
    /// address so the caller can check it against the witness topology.
    fn provision_observer(&mut self, guest: &str) -> Result<Ipv4Addr, String>;
    /// Route the observer to one site's LAN through that site's overlay
    /// address.
    fn route_observer_to_site(&mut self, guest: &str, site_overlay: Ipv4Addr)
    -> Result<(), String>;
    /// Build the routed control on `site`: router site, no NAT rule.
    fn routed_control(&mut self, site: &str) -> Result<(), String>;
    /// Reshape `site` to the NAT `profile`, optionally with the relay stage's
    /// two extra counters in the site's forward chain.
    fn apply_profile(
        &mut self,
        site: &str,
        profile: &NatProfileId,
        relay_counters: Option<&RelayCounters>,
    ) -> Result<(), String>;
    /// Reset `site` to `baseline_lan` (flat overlay, no router site).
    fn reset_to_flat(&mut self, site: &str) -> Result<(), String>;
    /// Remove the observer from `guest`.
    fn remove_observer(&mut self, guest: &str) -> Result<(), String>;
}

/// [`BracketSubstrate`] over the real vxlan provider and the live handle (so
/// the kernel objects it creates are on the handle and teardown sees them).
pub struct VxlanBracketSubstrate<'a, 'r> {
    provider: VxlanSubstrateProvider,
    handle: &'a mut SubstrateHandle,
    runners: &'a BTreeMap<String, &'r dyn NetLeafRunner>,
}

impl<'a, 'r> VxlanBracketSubstrate<'a, 'r> {
    pub fn new(
        handle: &'a mut SubstrateHandle,
        runners: &'a BTreeMap<String, &'r dyn NetLeafRunner>,
    ) -> Self {
        Self {
            provider: VxlanSubstrateProvider,
            handle,
            runners,
        }
    }
}

impl BracketSubstrate for VxlanBracketSubstrate<'_, '_> {
    fn provision_observer(&mut self, guest: &str) -> Result<Ipv4Addr, String> {
        self.provider
            .provision_observer(self.handle, guest, self.runners)
            .map(|addressing| addressing.overlay)
    }

    fn route_observer_to_site(
        &mut self,
        guest: &str,
        site_overlay: Ipv4Addr,
    ) -> Result<(), String> {
        self.provider
            .observer_route_to_site(guest, site_overlay, self.runners)
    }

    fn routed_control(&mut self, site: &str) -> Result<(), String> {
        let site = SiteRef::new(site)?;
        self.provider
            .apply_routed_control(self.handle, &site, self.runners)
            .map_err(|err| err.message())
    }

    fn apply_profile(
        &mut self,
        site: &str,
        profile: &NatProfileId,
        relay_counters: Option<&RelayCounters>,
    ) -> Result<(), String> {
        let site = SiteRef::new(site)?;
        self.provider
            .apply_nat_profile_with_relay_counters(
                self.handle,
                &site,
                profile,
                &NatModifiers::none(),
                relay_counters,
                self.runners,
            )
            .map_err(|err: NatApplyError| err.message())
    }

    fn reset_to_flat(&mut self, site: &str) -> Result<(), String> {
        use super::substrate::CrossNetworkSubstrateProvider as _;
        let site = SiteRef::new(site)?;
        let flat = NatProfileId::parse("baseline_lan")?;
        self.provider
            .apply_nat_profile(
                self.handle,
                &site,
                &flat,
                &NatModifiers::none(),
                self.runners,
            )
            .map_err(|err: NatApplyError| err.message())
    }

    fn remove_observer(&mut self, guest: &str) -> Result<(), String> {
        self.provider
            .remove_observer(self.handle, guest, self.runners)
    }
}

/// What one bracket run was asked to prove.
pub struct BracketSpec<'a> {
    /// A NAT profile (`baseline_lan` is refused).
    pub profile: &'a NatProfileId,
    /// The path the stage must end on under this profile
    /// (`nat_path_expectation`); `NoPath` is refused.
    pub expectation: NatPathExpectation,
    /// 32 lower-case hex digits, unique per report (the matrix rule: one
    /// witness fills one cell).
    pub run_nonce: &'a str,
    /// The witness topology: exactly one client, one exit and one observer,
    /// plus any flat node the expectation needs (the relay).
    pub nodes: Vec<WitnessNodeSpec>,
    /// The relay stage's two counters, installed in the EXIT's router when
    /// the profile is applied (they are part of the ruleset the witness
    /// hashes, so they cannot be added afterwards). `None` for every other
    /// stage: their rulesets are unchanged.
    pub exit_relay_counters: Option<RelayCounters>,
}

/// What a bracket run produced. Nothing here is a verdict.
#[derive(Debug)]
pub struct BracketOutcome<T> {
    /// What the scenario returned; `None` when the bracket never reached it.
    pub scenario: Option<T>,
    /// The collected witness, whether or not the judge accepted it. `None`
    /// when a step failed before the witness could be assembled.
    pub witness: Option<Value>,
    /// Why the witness is not usable: the step that failed, or the judge's
    /// problems. Empty exactly when `witness` is `Some` and the judge
    /// accepted it.
    pub witness_problems: Vec<String>,
    /// Set when the lab could not be returned to its baseline.
    pub cleanup_failure: Option<String>,
    /// Set when the in-run control (run once both sites are flat again) said
    /// the scenario's result cannot be attributed to the NAT.
    pub control_failure: Option<String>,
    /// What the relay's view of each site was computed from (the journal's
    /// sessions, the relay host's conntrack lines, the view chosen), when the
    /// path expected is a relayed one and the collector was reached. For the
    /// diagnostic file of a cell that ends NOT PROVEN: it is never part of
    /// `witness`, which is what the judge reads. `None` otherwise.
    pub witness_inputs: Option<Value>,
}

/// What a stage must do with a [`BracketOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BracketDecision {
    /// A site, the observer or the baseline could not be restored. `Failed`,
    /// whatever the scenario said: the next stage would start on a dirty lab.
    LabNotRestored(String),
    /// The in-run control failed: with the NAT removed the result did not
    /// change the way the claim says it must, so the lab, not the product, is
    /// the suspect. `Failed`, never `NotProven`.
    ControlFailed(String),
    /// No judged witness for a scenario that would otherwise pass (or the
    /// scenario never ran): `NotProven`, with the reason.
    NotProven(String),
    /// The scenario ran and failed; its own fail report stands (with the
    /// witness attached when there is one).
    ScenarioFailed,
    /// The scenario passed and the judge accepted its witness.
    Proven,
}

impl<T> BracketOutcome<T> {
    /// The witness, only when the judge accepted it.
    pub fn judged_witness(&self) -> Result<&Value, String> {
        match (&self.witness, self.witness_problems.is_empty()) {
            (Some(witness), true) => Ok(witness),
            (Some(_), false) => Err(format!(
                "the NAT witness was refused by the judge: {}",
                self.witness_problems.join("; ")
            )),
            (None, _) => Err(format!(
                "no NAT witness was collected: {}",
                if self.witness_problems.is_empty() {
                    "no reason recorded".to_owned()
                } else {
                    self.witness_problems.join("; ")
                }
            )),
        }
    }

    pub fn decide(&self, scenario_passed: impl Fn(&T) -> bool) -> BracketDecision {
        if let Some(failure) = &self.cleanup_failure {
            return BracketDecision::LabNotRestored(failure.clone());
        }
        if let Some(failure) = &self.control_failure {
            return BracketDecision::ControlFailed(failure.clone());
        }
        let Some(scenario) = &self.scenario else {
            return BracketDecision::NotProven(match self.judged_witness() {
                // A run that never reached the scenario cannot have a judged
                // witness; the problems say which step stopped it.
                Ok(_) => "the scenario did not run".to_owned(),
                Err(reason) => format!("the scenario did not run: {reason}"),
            });
        };
        if !scenario_passed(scenario) {
            return BracketDecision::ScenarioFailed;
        }
        match self.judged_witness() {
            Ok(_) => BracketDecision::Proven,
            Err(reason) => BracketDecision::NotProven(reason),
        }
    }
}

/// A fresh 32-hex-digit run nonce from the OS RNG. An unavailable RNG is an
/// error, never a fixed or predictable value.
pub fn new_run_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|err| format!("os randomness unavailable for the NAT run nonce: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// What the bracket has changed so far, so the cleanup knows what to undo.
#[derive(Default)]
struct Progress {
    observer_started: bool,
    /// Set BEFORE the first command that can change a site: a build that
    /// failed half-way still left things behind.
    sites_touched: bool,
}

/// The in-run control the bracket runs once both sites are flat again: it gets
/// the scenario's result and answers whether that result can be attributed to
/// the NAT.
pub type Control<'c, T> = Box<dyn FnOnce(&T) -> Result<(), String> + 'c>;

/// Run `scenario` inside the NAT bracket.
///
/// `runners` is keyed by the node's `host` (as the collector expects) and
/// must hold the observer guest and both sites. `control`, when given, runs
/// once both sites are back to flat and the observer is gone, and only when
/// the scenario ran and no step failed: it gets the scenario's result and
/// answers whether the result can be attributed to the NAT (an `Err` is
/// [`BracketDecision::ControlFailed`]). `restore` re-enforces the direct
/// baseline with the management addresses; it runs after the control, once
/// the sites are flat, and only then.
pub fn run_nat_bracket<'a, 'c, T>(
    spec: BracketSpec<'_>,
    substrate: &mut dyn BracketSubstrate,
    runners: &BTreeMap<String, &'a dyn NetLeafRunner>,
    pause: &'a dyn Fn(Duration),
    scenario: impl FnOnce() -> T,
    control: Option<Control<'c, T>>,
    restore: impl FnOnce() -> Result<(), String>,
) -> BracketOutcome<T> {
    let refused = |problem: String| BracketOutcome {
        scenario: None,
        witness: None,
        witness_problems: vec![problem],
        cleanup_failure: None,
        control_failure: None,
        witness_inputs: None,
    };
    if spec.expectation == NatPathExpectation::NoPath {
        return refused(
            "the stage expects no path under this profile and no pass shape is defined for that"
                .to_owned(),
        );
    }
    // The collector's constructor refuses baseline_lan, a topology it cannot
    // witness and a malformed nonce BEFORE any command is issued.
    let mut collector = match NatWitnessCollector::new(
        spec.profile,
        spec.expectation,
        spec.run_nonce,
        spec.nodes.clone(),
        runners.clone(),
        pause,
    ) {
        Ok(collector) => collector,
        Err(problem) => return refused(problem),
    };
    // Subjects in the order the collector's topology lists them: client
    // first, then exit.
    let mut subjects: Vec<&WitnessNodeSpec> = spec
        .nodes
        .iter()
        .filter(|node| node.role == "client" || node.role == "exit")
        .collect();
    subjects.sort_by_key(|node| node.role != "client");
    let Some(observer) = spec.nodes.iter().find(|node| node.role == "observer") else {
        return refused("the witness topology has no observer".to_owned());
    };

    let mut progress = Progress::default();
    let mut problems: Vec<String> = Vec::new();
    let mut ran: Option<T> = None;

    let before_scenario = prepare(
        &mut collector,
        substrate,
        runners,
        &spec,
        &subjects,
        observer,
        &mut progress,
    );
    match before_scenario {
        Ok(()) => {
            ran = Some(scenario());
            if let Err(problem) = read_flow(&mut collector, &subjects) {
                problems.push(problem);
            }
        }
        Err(problem) => problems.push(problem),
    }

    // From here on nothing returns early: every cleanup step is attempted
    // and every failure is recorded.
    let mut cleanup: Vec<String> = Vec::new();
    let mut sites_flat = true;
    if progress.sites_touched {
        for node in &subjects {
            if let Err(err) = substrate.reset_to_flat(&node.host) {
                sites_flat = false;
                cleanup.push(format!(
                    "reset of site {} to baseline_lan failed: {err}",
                    node.host
                ));
            }
        }
    }
    if progress.observer_started
        && let Err(err) = substrate.remove_observer(&observer.host)
    {
        cleanup.push(format!(
            "removal of the observer on {} failed: {err}",
            observer.host
        ));
    }
    let mut control_failure = None;
    if progress.sites_touched {
        if sites_flat {
            if problems.is_empty() {
                for node in &subjects {
                    if let Err(problem) = collector.after_reset(&node.alias) {
                        problems.push(problem);
                        break;
                    }
                }
            }
            if problems.is_empty()
                && let (Some(control), Some(result)) = (control, ran.as_ref())
                && let Err(failure) = control(result)
            {
                control_failure = Some(failure);
            }
            if let Err(err) = restore() {
                cleanup.push(format!("restoring the direct baseline failed: {err}"));
            }
        } else {
            cleanup.push(
                "the direct baseline was not restored because a site is not back to baseline_lan"
                    .to_owned(),
            );
        }
    }
    let cleanup_failure = (!cleanup.is_empty()).then(|| cleanup.join("; "));

    // Read before `finish` consumes the collector: the diagnostic of a NOT
    // PROVEN cell wants the inputs of the relay views whatever became of the
    // witness.
    let witness_inputs = collector.relay_view_inputs();
    let (witness, witness_problems) = if problems.is_empty() {
        let witness = collector.finish();
        match judge_nat_enforcement(spec.profile.as_str(), spec.expectation, &witness) {
            Ok(()) => (Some(witness), Vec::new()),
            Err(judged) => (Some(witness), judged),
        }
    } else {
        (None, problems)
    };
    BracketOutcome {
        scenario: ran,
        witness,
        witness_problems,
        cleanup_failure,
        control_failure,
        witness_inputs,
    }
}

/// Steps 1 to 5: everything before the scenario. Any error returns at once;
/// the caller's cleanup undoes whatever `progress` says was started.
fn prepare(
    collector: &mut NatWitnessCollector<'_>,
    substrate: &mut dyn BracketSubstrate,
    runners: &BTreeMap<String, &dyn NetLeafRunner>,
    spec: &BracketSpec<'_>,
    subjects: &[&WitnessNodeSpec],
    observer: &WitnessNodeSpec,
    progress: &mut Progress,
) -> Result<(), String> {
    // 1. The observer, on a flat guest, routed to both sites.
    progress.observer_started = true;
    let observer_overlay = substrate.provision_observer(&observer.host)?;
    let wanted = ObserverAddressing::for_group_of(observer.overlay).overlay;
    if observer_overlay != observer.overlay || observer_overlay != wanted {
        return Err(format!(
            "the observer on {} came up as {observer_overlay}, the witness topology says {}",
            observer.host, observer.overlay
        ));
    }
    for node in subjects {
        substrate.route_observer_to_site(&observer.host, node.overlay)?;
    }
    // 2. The routed control on both sites.
    for node in subjects {
        progress.sites_touched = true;
        substrate.routed_control(&node.host)?;
        align_site_mtus(runner_of(runners, node)?)?;
    }
    // 3. The flat probe.
    for node in subjects {
        collector.flat_probe(&node.alias)?;
    }
    // 4. The profile. Only the exit's router counts the relay stage's
    // datagrams.
    for node in subjects {
        let counters = if node.role == "exit" {
            spec.exit_relay_counters.as_ref()
        } else {
            None
        };
        substrate.apply_profile(&node.host, spec.profile, counters)?;
        align_site_mtus(runner_of(runners, node)?)?;
    }
    // 5. The apply, the structure, the applied probe, the counters.
    for node in subjects {
        collector.after_apply(&node.alias)?;
    }
    for node in subjects {
        collector.structure(&node.alias)?;
    }
    for node in subjects {
        collector.applied_probe(&node.alias)?;
    }
    for node in subjects {
        collector.counters_before(&node.alias)?;
    }
    collector.scenario_start()
}

fn runner_of<'r>(
    runners: &BTreeMap<String, &'r dyn NetLeafRunner>,
    node: &WitnessNodeSpec,
) -> Result<&'r dyn NetLeafRunner, String> {
    runners
        .get(&node.host)
        .copied()
        .ok_or_else(|| format!("no runner for {} (host {})", node.alias, node.host))
}

/// Step 7: what the scenario left behind, read while its state is live.
fn read_flow(
    collector: &mut NatWitnessCollector<'_>,
    subjects: &[&WitnessNodeSpec],
) -> Result<(), String> {
    collector.scenario_end()?;
    for node in subjects {
        collector.flow(&node.alias)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::nat_witness::collector_tests::{
        CLIENT_OVERLAY, EXIT_OVERLAY, Lab, NONCE, RelayFlow, nodes,
    };
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::net::SocketAddrV4;

    /// Records every substrate operation, drives the fake guest world the
    /// same way the real provider would, and fails the `fail_at`-th
    /// operation (0-based) when asked.
    struct FakeSubstrate<'a> {
        lab: &'a Lab,
        log: &'a RefCell<Vec<String>>,
        fail_at: Option<usize>,
        ops: usize,
        /// The overlay address the fake observer comes up with.
        observer_overlay: Option<Ipv4Addr>,
        /// Make the profile apply leave the routed control in place (the
        /// "NAT rules skipped" shape).
        skip_rules: bool,
    }

    impl<'a> FakeSubstrate<'a> {
        fn new(lab: &'a Lab, log: &'a RefCell<Vec<String>>) -> Self {
            Self {
                lab,
                log,
                fail_at: None,
                ops: 0,
                observer_overlay: None,
                skip_rules: false,
            }
        }

        fn op(&mut self, entry: String) -> Result<(), String> {
            let index = self.ops;
            self.ops += 1;
            self.log.borrow_mut().push(entry.clone());
            if self.fail_at == Some(index) {
                return Err(format!("injected failure at substrate op {index}: {entry}"));
            }
            Ok(())
        }
    }

    impl BracketSubstrate for FakeSubstrate<'_> {
        fn provision_observer(&mut self, guest: &str) -> Result<Ipv4Addr, String> {
            self.op(format!("provision_observer {guest}"))?;
            Ok(self
                .observer_overlay
                .unwrap_or_else(|| "172.20.30.250".parse().unwrap()))
        }
        fn route_observer_to_site(
            &mut self,
            guest: &str,
            site_overlay: Ipv4Addr,
        ) -> Result<(), String> {
            self.op(format!("route {guest} {site_overlay}"))
        }
        fn routed_control(&mut self, site: &str) -> Result<(), String> {
            self.op(format!("routed_control {site}"))?;
            self.lab.w().routed_control(site);
            Ok(())
        }
        fn apply_profile(
            &mut self,
            site: &str,
            profile: &NatProfileId,
            relay_counters: Option<&RelayCounters>,
        ) -> Result<(), String> {
            self.op(match relay_counters {
                Some(_) => format!("apply {site} {profile} +relay_counters"),
                None => format!("apply {site} {profile}"),
            })?;
            if self.skip_rules {
                self.lab.w().rebuild_without_rules(site);
            } else {
                self.lab.w().apply_profile(site, profile.as_str());
            }
            Ok(())
        }
        fn reset_to_flat(&mut self, site: &str) -> Result<(), String> {
            self.op(format!("reset {site}"))?;
            self.lab.w().reset(site);
            Ok(())
        }
        fn remove_observer(&mut self, guest: &str) -> Result<(), String> {
            self.op(format!("remove_observer {guest}"))
        }
    }

    fn profile(name: &str) -> NatProfileId {
        NatProfileId::parse(name).unwrap()
    }

    /// What a scenario leaves in the fake world: the direct stages leave the
    /// two daemons talking to each other, the relay stage leaves both of them
    /// having said hello to the relay (which logged their sessions).
    fn world_scenario(lab: &Lab, with_relay: bool) -> &'static str {
        use super::super::substrate::transit_alias_ip;
        let c: Ipv4Addr = CLIENT_OVERLAY.parse().unwrap();
        let e: Ipv4Addr = EXIT_OVERLAY.parse().unwrap();
        let mut world = lab.w();
        if with_relay {
            world.relay_scenario();
        } else {
            world.scenario("c", &[e, transit_alias_ip(e)]);
            world.scenario("e", &[c, transit_alias_ip(c)]);
            world.learn_view("e", "c", e);
            world.learn_view("c", "e", c);
        }
        "scenario ran"
    }

    struct Run {
        outcome: BracketOutcome<&'static str>,
        substrate_log: Vec<String>,
        restored: bool,
        scenario_ran: bool,
        commands: usize,
    }

    /// Run the bracket once over a fake lab. `configure` adjusts the fake
    /// substrate and `fail_command` makes the lab's `n`-th leaf command a
    /// transport failure.
    fn run(
        profile_name: &str,
        expectation: NatPathExpectation,
        with_relay: bool,
        configure: impl FnOnce(&mut FakeSubstrate<'_>),
        fail_command: Option<usize>,
        restore_result: Result<(), String>,
    ) -> Run {
        let lab = Lab::new(with_relay);
        lab.w().fail_command_at = fail_command;
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        configure(&mut substrate);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile(profile_name);
        let restored = Cell::new(false);
        let scenario_ran = Cell::new(false);
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation,
                run_nonce: NONCE,
                nodes: nodes(with_relay),
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || {
                scenario_ran.set(true);
                world_scenario(&lab, with_relay)
            },
            None,
            || {
                restored.set(true);
                restore_result
            },
        );
        let commands = lab.w().log.len();
        Run {
            outcome,
            substrate_log: log.into_inner(),
            restored: restored.get(),
            scenario_ran: scenario_ran.get(),
            commands,
        }
    }

    fn ok_run(profile_name: &str, expectation: NatPathExpectation, with_relay: bool) -> Run {
        run(profile_name, expectation, with_relay, |_| {}, None, Ok(()))
    }

    // ───────────────────────── the happy path ─────────────────────────

    #[test]
    fn a_bracketed_run_yields_a_witness_the_judge_accepts_for_every_defined_cell() {
        for (name, expectation, relay) in [
            ("full_cone", NatPathExpectation::Direct, false),
            ("port_restricted_cone", NatPathExpectation::Direct, false),
            ("symmetric", NatPathExpectation::Direct, false),
            ("symmetric", NatPathExpectation::Relay, true),
        ] {
            let got = ok_run(name, expectation, relay);
            assert!(got.scenario_ran, "{name}");
            assert_eq!(got.outcome.cleanup_failure, None, "{name}");
            let witness = got
                .outcome
                .judged_witness()
                .unwrap_or_else(|why| panic!("{name}: {why}"));
            assert_eq!(witness["profile"], name);
            assert_eq!(witness["schema"], 2);
            assert_eq!(
                witness["topology"].as_array().map(Vec::len),
                Some(if relay { 4 } else { 3 }),
                "{name}"
            );
            assert_eq!(
                got.outcome.decide(|ran| *ran == "scenario ran"),
                BracketDecision::Proven,
                "{name}"
            );
            assert!(got.restored, "{name}: the baseline must be restored");
        }
    }

    #[test]
    fn the_bracket_runs_its_steps_in_the_documented_order() {
        let got = ok_run("full_cone", NatPathExpectation::Direct, false);
        assert_eq!(
            got.substrate_log,
            [
                "provision_observer o",
                "route o 172.20.10.11",
                "route o 172.20.20.12",
                "routed_control c",
                "routed_control e",
                "apply c full_cone",
                "apply e full_cone",
                "reset c",
                "reset e",
                "remove_observer o",
            ]
        );
    }

    #[test]
    fn the_baseline_is_restored_only_after_both_sites_are_flat_and_the_observer_is_gone() {
        // `restore` is the last thing that happens: the fake records the
        // substrate log length when it is called.
        let lab = Lab::new(false);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("full_cone");
        let seen_at_restore = RefCell::new(Vec::new());
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Direct,
                run_nonce: NONCE,
                nodes: nodes(false),
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || world_scenario(&lab, false),
            None,
            || {
                *seen_at_restore.borrow_mut() = log.borrow().clone();
                Ok(())
            },
        );
        assert_eq!(outcome.cleanup_failure, None);
        let seen = seen_at_restore.into_inner();
        assert_eq!(
            seen[seen.len() - 3..],
            ["reset c", "reset e", "remove_observer o"]
        );
    }

    // ───────────────────────── refusals before any command ─────────────────────────

    #[test]
    fn baseline_lan_and_an_undefined_path_issue_no_command_at_all() {
        for (name, expectation) in [
            ("baseline_lan", NatPathExpectation::Direct),
            ("full_cone", NatPathExpectation::NoPath),
        ] {
            let got = ok_run(name, expectation, false);
            assert!(
                got.substrate_log.is_empty(),
                "{name}: {:?}",
                got.substrate_log
            );
            assert_eq!(got.commands, 0, "{name}: a leaf command was issued");
            assert!(!got.scenario_ran, "{name}");
            assert!(!got.restored, "{name}");
            assert!(matches!(
                got.outcome.decide(|_| true),
                BracketDecision::NotProven(_)
            ));
        }
    }

    #[test]
    fn a_topology_the_collector_cannot_witness_is_refused_before_any_command() {
        let lab = Lab::new(false);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("full_cone");
        let mut broken = nodes(false);
        broken.retain(|node| node.role != "observer");
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Direct,
                run_nonce: NONCE,
                nodes: broken,
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || -> &'static str { panic!("the scenario must not run") },
            None,
            || -> Result<(), String> { panic!("nothing was touched, nothing to restore") },
        );
        assert!(outcome.scenario.is_none());
        assert!(log.borrow().is_empty());
        assert_eq!(lab.w().log.len(), 0);
        assert!(!outcome.witness_problems.is_empty());
    }

    #[test]
    fn a_malformed_run_nonce_is_refused_before_any_command() {
        let lab = Lab::new(false);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("full_cone");
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Direct,
                run_nonce: "not-hex",
                nodes: nodes(false),
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || -> &'static str { panic!("the scenario must not run") },
            None,
            || -> Result<(), String> { panic!("nothing to restore") },
        );
        assert!(outcome.scenario.is_none() && log.borrow().is_empty());
        assert!(outcome.witness_problems[0].contains("nonce"));
    }

    #[test]
    fn run_nonces_are_32_lower_case_hex_digits_and_not_repeated() {
        let a = new_run_nonce().unwrap();
        let b = new_run_nonce().unwrap();
        for nonce in [&a, &b] {
            assert_eq!(nonce.len(), 32);
            assert!(
                nonce
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            );
        }
        assert_ne!(a, b);
    }

    // ───────────────────────── the in-run control and the relay counters ─────────────────────────

    /// One run with a control that records itself in the substrate log, so the
    /// order against the resets, the observer removal and the restore shows.
    fn run_with_control(
        control_result: Option<Result<(), String>>,
        fail_at: Option<usize>,
    ) -> (BracketOutcome<&'static str>, Vec<String>) {
        let lab = Lab::new(true);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        substrate.fail_at = fail_at;
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("symmetric");
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Relay,
                run_nonce: NONCE,
                nodes: nodes(true),
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || {
                log.borrow_mut().push("scenario".to_owned());
                world_scenario(&lab, true)
            },
            control_result.map(|result| {
                let log = &log;
                Box::new(move |ran: &&'static str| {
                    log.borrow_mut().push(format!("control({ran})"));
                    result
                }) as Box<dyn FnOnce(&&'static str) -> Result<(), String> + '_>
            }),
            || {
                log.borrow_mut().push("restore".to_owned());
                Ok(())
            },
        );
        (outcome, log.into_inner())
    }

    #[test]
    fn the_control_runs_once_both_sites_are_flat_and_before_the_baseline_is_restored() {
        let (outcome, log) = run_with_control(Some(Ok(())), None);
        let at = |entry: &str| {
            log.iter()
                .position(|e| e == entry)
                .unwrap_or_else(|| panic!("{entry}: {log:?}"))
        };
        assert_eq!(log.iter().filter(|e| e.starts_with("control(")).count(), 1);
        assert!(at("scenario") < at("reset c") && at("reset e") < at("control(scenario ran)"));
        assert!(at("remove_observer o") < at("control(scenario ran)"));
        assert!(at("control(scenario ran)") < at("restore"), "{log:?}");
        assert_eq!(outcome.control_failure, None);
        assert_eq!(
            outcome.decide(|ran| *ran == "scenario ran"),
            BracketDecision::Proven
        );
    }

    #[test]
    fn a_failed_control_fails_the_run_and_the_baseline_is_still_restored() {
        let (outcome, log) =
            run_with_control(Some(Err("still relayed without NAT".to_owned())), None);
        assert!(log.contains(&"restore".to_owned()), "{log:?}");
        assert_eq!(
            outcome.control_failure.as_deref(),
            Some("still relayed without NAT")
        );
        // The scenario passed and the witness is judged: only the control
        // stands between this run and a pass, and it outranks both.
        assert!(outcome.judged_witness().is_ok());
        assert_eq!(
            outcome.decide(|ran| *ran == "scenario ran"),
            BracketDecision::ControlFailed("still relayed without NAT".to_owned())
        );
    }

    #[test]
    fn a_cleanup_failure_outranks_a_failed_control() {
        // Operation 7 is `reset c`: the baseline is not restored and the
        // control (which needs flat sites) does not run.
        let (outcome, log) = run_with_control(Some(Err("never reached".to_owned())), Some(7));
        assert!(!log.iter().any(|e| e.starts_with("control(")), "{log:?}");
        assert!(!log.contains(&"restore".to_owned()));
        assert!(matches!(
            outcome.decide(|_| true),
            BracketDecision::LabNotRestored(_)
        ));
    }

    #[test]
    fn the_control_does_not_run_when_a_step_failed_before_the_scenario() {
        for at in 0..7 {
            let (outcome, log) = run_with_control(Some(Err("must not run".to_owned())), Some(at));
            assert!(!log.contains(&"scenario".to_owned()), "op {at}: {log:?}");
            assert!(
                !log.iter().any(|e| e.starts_with("control(")),
                "op {at}: the control ran without a scenario: {log:?}"
            );
            assert_eq!(outcome.control_failure, None, "op {at}");
        }
    }

    #[test]
    fn a_run_without_a_control_behaves_as_before() {
        let (outcome, log) = run_with_control(None, None);
        assert!(!log.iter().any(|e| e.starts_with("control(")));
        assert_eq!(outcome.control_failure, None);
        assert!(log.contains(&"restore".to_owned()));
    }

    #[test]
    fn only_the_exit_site_is_given_the_relay_counters() {
        let lab = Lab::new(true);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("symmetric");
        let counters = RelayCounters::new(
            vec![Ipv4Addr::new(172, 20, 10, 11)],
            Ipv4Addr::new(198, 18, 30, 13),
        )
        .unwrap();
        run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Relay,
                run_nonce: NONCE,
                nodes: nodes(true),
                exit_relay_counters: Some(counters),
            },
            &mut substrate,
            &runners,
            &pause,
            || world_scenario(&lab, true),
            None,
            || Ok(()),
        );
        let applies: Vec<String> = log
            .borrow()
            .iter()
            .filter(|e| e.starts_with("apply "))
            .cloned()
            .collect();
        assert_eq!(
            applies,
            ["apply c symmetric", "apply e symmetric +relay_counters"]
        );
    }

    // ───────────────────────── every error path resets ─────────────────────────

    /// The invariant of every failed run: once a site was touched, both sites
    /// were reset (after the last non-reset operation) and the observer was
    /// removed, and the baseline restore ran exactly when the resets worked.
    /// `reset_failed`: the failure under test is a site reset itself, so the
    /// baseline restore must not run over a dirty site. Any other failure
    /// (an observer that cannot be removed, a leaf command) leaves the sites
    /// flat and the restore still runs.
    fn assert_cleaned_up(label: &str, got: &Run, reset_failed: bool) {
        let log = &got.substrate_log;
        let touched = log.iter().any(|entry| entry.starts_with("routed_control"));
        let started = log
            .iter()
            .any(|entry| entry.starts_with("provision_observer"));
        if touched {
            for site in ["c", "e"] {
                let reset = format!("reset {site}");
                let last_reset = log.iter().rposition(|entry| *entry == reset);
                let last_other = log.iter().rposition(|entry| {
                    !entry.starts_with("reset ") && !entry.starts_with("remove_observer")
                });
                assert!(
                    last_reset.is_some() && last_reset > last_other,
                    "{label}: site {site} was not reset after the failure: {log:?}"
                );
            }
        } else {
            assert!(
                !log.iter().any(|entry| entry.starts_with("reset ")),
                "{label}: a site that was never touched was reset: {log:?}"
            );
        }
        if started {
            assert!(
                log.iter().any(|entry| entry.starts_with("remove_observer")),
                "{label}: the observer was not removed: {log:?}"
            );
        }
        assert_eq!(
            got.restored,
            touched && !reset_failed,
            "{label}: the baseline restore must run exactly when the sites were touched \
             and flat: {log:?}"
        );
    }

    #[test]
    fn every_leaf_command_failing_leaves_both_sites_reset_and_the_observer_removed() {
        // Find how many leaf commands a clean run issues, then fail each in
        // turn. Every failure is a witness collection failure or a scenario
        // that never ran: never a Proven, never a silent skip of the reset.
        let clean = ok_run("full_cone", NatPathExpectation::Direct, false);
        assert_eq!(clean.outcome.cleanup_failure, None);
        let total = clean.commands;
        assert!(total > 50, "a clean run issued only {total} commands");
        let mut touched_failures = 0;
        for at in 0..total {
            let got = run(
                "full_cone",
                NatPathExpectation::Direct,
                false,
                |_| {},
                Some(at),
                Ok(()),
            );
            let label = format!("leaf command {at} failing");
            assert_cleaned_up(&label, &got, false);
            let decision = got.outcome.decide(|ran| *ran == "scenario ran");
            assert!(
                !matches!(decision, BracketDecision::Proven),
                "{label}: a failed command still produced a proven cell"
            );
            if got
                .substrate_log
                .iter()
                .any(|e| e.starts_with("routed_control"))
            {
                touched_failures += 1;
            }
        }
        assert!(
            touched_failures > 20,
            "the sweep reached too few post-touch paths: {touched_failures}"
        );
    }

    #[test]
    fn every_leaf_command_failing_in_a_relay_run_leaves_both_sites_reset_and_proves_nothing() {
        // The relayed path issues two more kinds of command than the direct
        // one: the relay guest's clock when the scenario starts and its
        // journal when each site is read. Fail each command of a clean run
        // in turn.
        let clean = ok_run("symmetric", NatPathExpectation::Relay, true);
        assert_eq!(clean.outcome.cleanup_failure, None);
        let total = clean.commands;
        assert!(total > 50, "a clean run issued only {total} commands");
        for at in 0..total {
            let got = run(
                "symmetric",
                NatPathExpectation::Relay,
                true,
                |_| {},
                Some(at),
                Ok(()),
            );
            let label = format!("relay run, leaf command {at} failing");
            assert_cleaned_up(&label, &got, false);
            assert!(
                !matches!(
                    got.outcome.decide(|ran| *ran == "scenario ran"),
                    BracketDecision::Proven
                ),
                "{label}: a failed command still produced a proven cell"
            );
        }
    }

    #[test]
    fn every_substrate_operation_failing_leaves_both_sites_reset_and_the_observer_removed() {
        let clean = ok_run("full_cone", NatPathExpectation::Direct, false);
        let total = clean.substrate_log.len();
        for at in 0..total {
            let got = run(
                "full_cone",
                NatPathExpectation::Direct,
                false,
                |substrate| substrate.fail_at = Some(at),
                None,
                Ok(()),
            );
            let label = format!("substrate op {at} ({}) failing", clean.substrate_log[at]);
            assert_cleaned_up(&label, &got, clean.substrate_log[at].starts_with("reset "));
            assert!(
                !matches!(
                    got.outcome.decide(|ran| *ran == "scenario ran"),
                    BracketDecision::Proven
                ),
                "{label}: proven"
            );
        }
    }

    #[test]
    fn a_failure_before_the_scenario_never_runs_the_scenario() {
        // Operations 0..=6 of a clean run precede the scenario (observer,
        // two observer routes, two routed controls, two profile applies);
        // operation 7 is the first reset, after the scenario.
        for at in 0..7 {
            let got = run(
                "full_cone",
                NatPathExpectation::Direct,
                false,
                |substrate| substrate.fail_at = Some(at),
                None,
                Ok(()),
            );
            assert!(!got.scenario_ran, "substrate op {at}");
            assert!(got.outcome.scenario.is_none());
        }
    }

    #[test]
    fn a_site_that_cannot_be_reset_is_a_failure_and_the_other_site_is_still_reset() {
        // Operation 7 is `reset c` in a clean run (see the order test).
        let got = run(
            "full_cone",
            NatPathExpectation::Direct,
            false,
            |substrate| substrate.fail_at = Some(7),
            None,
            Ok(()),
        );
        assert_eq!(got.substrate_log[7], "reset c");
        assert!(got.substrate_log.contains(&"reset e".to_owned()));
        assert!(got.substrate_log.contains(&"remove_observer o".to_owned()));
        assert!(
            !got.restored,
            "the baseline must not be restored over a dirty site"
        );
        let decision = got.outcome.decide(|ran| *ran == "scenario ran");
        match decision {
            BracketDecision::LabNotRestored(message) => {
                assert!(message.contains("reset of site c"), "{message}");
                assert!(message.contains("not restored"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_observer_that_cannot_be_removed_and_a_baseline_that_cannot_be_restored_are_failures() {
        let got = run(
            "full_cone",
            NatPathExpectation::Direct,
            false,
            |substrate| substrate.fail_at = Some(9),
            None,
            Ok(()),
        );
        assert_eq!(got.substrate_log[9], "remove_observer o");
        assert!(matches!(
            got.outcome.decide(|_| true),
            BracketDecision::LabNotRestored(message) if message.contains("observer")
        ));
        let got = run(
            "full_cone",
            NatPathExpectation::Direct,
            false,
            |_| {},
            None,
            Err("enforce failed".to_owned()),
        );
        assert!(got.restored);
        assert!(matches!(
            got.outcome.decide(|_| true),
            BracketDecision::LabNotRestored(message) if message.contains("enforce failed")
        ));
    }

    #[test]
    fn an_observer_that_comes_up_with_the_wrong_address_stops_the_run() {
        let got = run(
            "full_cone",
            NatPathExpectation::Direct,
            false,
            |substrate| substrate.observer_overlay = Some("172.20.30.7".parse().unwrap()),
            None,
            Ok(()),
        );
        assert!(!got.scenario_ran);
        assert!(got.outcome.witness_problems[0].contains("came up as 172.20.30.7"));
        assert_cleaned_up("wrong observer address", &got, false);
    }

    // ───────────────────────── verdicts ─────────────────────────

    #[test]
    fn a_passing_scenario_without_an_accepted_witness_is_not_proven() {
        // The NAT rules were skipped: the collector observes the routed
        // control, and the judge refuses it.
        let got = run(
            "full_cone",
            NatPathExpectation::Direct,
            false,
            |substrate| substrate.skip_rules = true,
            None,
            Ok(()),
        );
        assert!(got.scenario_ran);
        assert!(
            got.outcome.witness.is_some(),
            "the witness is kept as evidence"
        );
        assert!(!got.outcome.witness_problems.is_empty());
        assert!(got.outcome.judged_witness().is_err());
        match got.outcome.decide(|ran| *ran == "scenario ran") {
            BracketDecision::NotProven(reason) => {
                assert!(reason.contains("refused by the judge"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        // A failing scenario keeps its own fail report whatever the witness.
        assert_eq!(
            got.outcome.decide(|_| false),
            BracketDecision::ScenarioFailed
        );
    }

    #[test]
    fn a_relay_run_whose_journal_shows_no_session_of_a_site_is_not_proven_and_keeps_the_witness() {
        let lab = Lab::new(true);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("symmetric");
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Relay,
                run_nonce: NONCE,
                nodes: nodes(true),
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || {
                // Only the client's daemon reached the relay.
                lab.w().relay_session("c");
                "scenario ran"
            },
            None,
            || Ok(()),
        );
        assert_eq!(outcome.cleanup_failure, None);
        assert!(outcome.witness.is_some(), "the witness is kept as evidence");
        assert!(
            outcome
                .witness_problems
                .iter()
                .any(|problem| problem.contains("F flow: r holds no endpoint for e")),
            "{:?}",
            outcome.witness_problems
        );
        match outcome.decide(|ran| *ran == "scenario ran") {
            BracketDecision::NotProven(reason) => {
                assert!(reason.contains("refused by the judge"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_relay_run_carries_the_inputs_of_its_views_beside_the_witness_and_never_inside_it() {
        let relayed = ok_run("symmetric", NatPathExpectation::Relay, true);
        let inputs = relayed
            .outcome
            .witness_inputs
            .as_ref()
            .expect("a relayed run keeps the inputs of its views");
        for site in ["c", "e"] {
            assert!(
                inputs["sites"][site]["chosen_view"].is_string(),
                "{site}: {inputs}"
            );
            assert!(inputs["sites"][site]["error"].is_null(), "{site}: {inputs}");
        }
        let witness = relayed.outcome.witness.as_ref().expect("a witness");
        let witness_text = witness.to_string();
        for key in [
            "journal_sessions",
            "conntrack_lines_into_relay",
            "chosen_view",
        ] {
            assert!(!witness_text.contains(key), "{key} is in the witness");
        }
        // The other paths have no relay view to explain.
        for (profile_name, expectation) in [
            ("full_cone", NatPathExpectation::Direct),
            ("port_restricted_cone", NatPathExpectation::Direct),
        ] {
            let got = ok_run(profile_name, expectation, false);
            assert_eq!(got.outcome.witness_inputs, None, "{profile_name}");
        }
        let refused = run_nat_bracket(
            BracketSpec {
                profile: &profile("symmetric"),
                expectation: NatPathExpectation::NoPath,
                run_nonce: NONCE,
                nodes: nodes(false),
                exit_relay_counters: None,
            },
            &mut FakeSubstrate::new(&Lab::new(false), &RefCell::new(Vec::new())),
            &Lab::new(false).runners(),
            &|_: Duration| {},
            || "scenario ran",
            None,
            || Ok(()),
        );
        assert_eq!(refused.witness_inputs, None);
    }

    #[test]
    fn a_relay_run_with_an_ambiguous_relay_view_proves_nothing_and_keeps_why() {
        let lab = Lab::new(true);
        let log = RefCell::new(Vec::new());
        let mut substrate = FakeSubstrate::new(&lab, &log);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let profile = profile("symmetric");
        let outcome = run_nat_bracket(
            BracketSpec {
                profile: &profile,
                expectation: NatPathExpectation::Relay,
                run_nonce: NONCE,
                nodes: nodes(true),
                exit_relay_counters: None,
            },
            &mut substrate,
            &runners,
            &pause,
            || {
                let mut world = lab.w();
                let leg = world.relay_session("c");
                world.relay_session("e");
                // Another source for the client's allocated port: the relay
                // host cannot say which one is the client's mapping.
                let relay = *world.relay_flows[1].dst.ip();
                let client_transit = *world.relay_flows[1].src.ip();
                world.relay_flows.push(RelayFlow {
                    src: SocketAddrV4::new(client_transit, 31_000),
                    dst: SocketAddrV4::new(relay, leg.alloc),
                    replied: true,
                });
                "scenario ran"
            },
            None,
            || Ok(()),
        );
        assert_eq!(outcome.cleanup_failure, None);
        // No witness could be assembled, and the reason says why.
        assert!(outcome.witness.is_none());
        assert!(
            outcome
                .witness_problems
                .iter()
                .any(|problem| problem.contains("ambiguous")),
            "{:?}",
            outcome.witness_problems
        );
        // What led to the refusal is kept for the diagnostic.
        let inputs = outcome
            .witness_inputs
            .as_ref()
            .expect("the inputs are kept");
        assert!(
            inputs["sites"]["c"]["error"]
                .as_str()
                .is_some_and(|error| error.contains("ambiguous")),
            "{inputs}"
        );
        assert!(inputs["sites"]["c"]["chosen_view"].is_null(), "{inputs}");
        assert!(
            inputs["sites"]["c"]["conntrack_lines_into_relay"]
                .as_array()
                .is_some_and(|lines| lines.len() == 5),
            "{inputs}"
        );
        assert!(matches!(
            outcome.decide(|ran| *ran == "scenario ran"),
            BracketDecision::NotProven(_)
        ));
    }

    #[test]
    fn a_scenario_that_never_ran_is_not_proven_and_says_why() {
        let got = run(
            "full_cone",
            NatPathExpectation::Direct,
            false,
            |substrate| substrate.fail_at = Some(0),
            None,
            Ok(()),
        );
        match got.outcome.decide(|_| true) {
            BracketDecision::NotProven(reason) => {
                assert!(reason.contains("did not run"), "{reason}");
                assert!(reason.contains("provision_observer"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_cleanup_failure_outranks_every_other_verdict() {
        for scenario_passes in [true, false] {
            let got = run(
                "full_cone",
                NatPathExpectation::Direct,
                false,
                |_| {},
                None,
                Err("x".to_owned()),
            );
            assert!(matches!(
                got.outcome.decide(|_| scenario_passes),
                BracketDecision::LabNotRestored(_)
            ));
        }
    }

    #[test]
    fn the_stage_hands_one_real_sleeping_pause_down_to_the_witness() {
        // Source pin: run_nat_bracketed_scenario in cross_network.rs builds
        // exactly one production pause closure (a thread::sleep) and hands
        // it to run_nat_bracket, whose signature forwards that same
        // parameter — not a no-op — into the witness collector. Every other
        // test here injects its own no-op pause, so without this pin a
        // refactor could replace the sleeping pause with a silent no-op and
        // no test would notice (the collector's own tests exercise only the
        // witness; this file's tests exercise only the bracket shell).
        let bracket_production =
            crate::vm_lab::implementation_source_slice(include_str!("nat_bracket.rs"))
                .unwrap_or_else(|err| panic!("nat_bracket slice failed: {err}"));
        assert!(
            bracket_production
                .lines()
                .any(|l| l.trim() == "pause: &'a dyn Fn(Duration),"),
            "run_nat_bracket no longer takes the handed-through pause parameter"
        );
        assert_eq!(
            bracket_production
                .matches("NatWitnessCollector::new(")
                .count(),
            1,
            "expected exactly one witness collector construction in production"
        );
        let call = &bracket_production[bracket_production
            .find("NatWitnessCollector::new(")
            .unwrap()..];
        assert!(
            call.lines().any(|l| l.trim() == "pause,"),
            "collector call does not forward the handed-through pause"
        );
        let stage_production =
            crate::vm_lab::implementation_source_slice(include_str!("../cross_network.rs"))
                .unwrap_or_else(|err| panic!("cross_network slice failed: {err}"));
        let closure = "let pause = |duration: std::time::Duration| std::thread::sleep(duration);";
        assert_eq!(
            stage_production.matches(closure).count(),
            1,
            "expected exactly one sleeping pause closure in stage production code"
        );
        let body = &stage_production[stage_production
            .find("fn run_nat_bracketed_scenario")
            .unwrap()..];
        assert!(
            body.lines().any(|l| l.trim() == "&pause,"),
            "stage body does not pass the sleeping pause to run_nat_bracket"
        );
        assert_eq!(
            stage_production.matches("&pause,").count(),
            1,
            "the sleeping pause must be handed to the bracket exactly once"
        );
    }
}
