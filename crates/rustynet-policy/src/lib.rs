#![forbid(unsafe_code)]
// AQ-08 step 1: test code is exempt from the panic-family lints (deny via [lints]
// in Cargo.toml); non-test code must propagate errors instead.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficContext {
    Mesh,
    SharedSubnetRouter,
    SharedExit,
    /// Session access to a `serves_nas` host's tunnel-bound storage
    /// API (D13). Service contexts are never matched by rules with
    /// an empty `contexts` list — access requires a rule that names
    /// the context explicitly.
    NasService,
    /// Session access to a `serves_llm` host's tunnel-bound
    /// inference API (D13). Same explicit-naming requirement as
    /// [`TrafficContext::NasService`].
    LlmService,
}

impl TrafficContext {
    /// Whether this is a service-hosting access context
    /// (application-layer session to a nas/llm host) as opposed to
    /// a dataplane traffic context.
    pub fn is_service_context(self) -> bool {
        matches!(
            self,
            TrafficContext::NasService | TrafficContext::LlmService
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub src: String,
    pub dst: String,
    pub protocol: Protocol,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequest {
    pub src: String,
    pub dst: String,
    pub protocol: Protocol,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextualAccessRequest {
    pub src: String,
    pub dst: String,
    pub protocol: Protocol,
    pub context: TrafficContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipStatus {
    Active,
    Revoked,
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct MembershipDirectory {
    nodes: HashMap<String, MembershipStatus>,
    selector_members: HashMap<String, Vec<String>>,
}

impl MembershipDirectory {
    pub fn set_node_status(&mut self, node_id: impl Into<String>, status: MembershipStatus) {
        self.nodes.insert(node_id.into(), status);
    }

    pub fn set_selector_members<I, S>(&mut self, selector: impl Into<String>, node_ids: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.selector_members.insert(
            selector.into(),
            node_ids.into_iter().map(Into::into).collect(),
        );
    }

    pub fn node_status(&self, node_id: &str) -> MembershipStatus {
        self.nodes
            .get(node_id)
            .copied()
            .unwrap_or(MembershipStatus::Unknown)
    }

    /// Returns `true` if at least one node has been registered in this directory.
    ///
    /// # This is NOT a governance-disabled bypass (POL-06)
    ///
    /// The previous doc comment claimed that on an empty directory "the
    /// membership enforcement gate treats nodes as pre-membership and skips the
    /// check so that deployments that have not yet adopted governance are not
    /// broken." **That bypass does not exist and must not be reintroduced.**
    /// `8cca1458` removed it under RN-11 ("empty membership directory denies peer
    /// provisioning") and deleted the twin comment in `phase10.rs`, but left this
    /// one standing as untouched context — so the crate's own documentation
    /// advertised a fail-open that the code had already closed.
    ///
    /// What the code actually does: `selector_membership_allowed` never consults
    /// this method, and an empty directory with a `node:` selector evaluates to
    /// `Deny`. That is the mandated posture — absent trust state denies — and the
    /// test named after this comment pins it.
    ///
    /// Correcting the comment is the point. A stale doc describing a removed
    /// fail-open is an invitation to "restore" it, and this one had already
    /// outlived the code it described by long enough to be cited as current
    /// behaviour in a security review.
    ///
    /// Remaining callers use this as an *advisory* signal about whether
    /// membership state has been distributed yet, never to decide access.
    pub fn is_populated(&self) -> bool {
        !self.nodes.is_empty()
    }

    fn selector_members(&self, selector: &str) -> Option<&[String]> {
        self.selector_members.get(selector).map(Vec::as_slice)
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicySet {
    pub rules: Vec<PolicyRule>,
}

impl PolicySet {
    /// RN-28 (X48, first half): the allow-all guard for a `PolicySet` that is
    /// ingested directly, without passing through
    /// [`PolicyRolloutController::stage_revision`]. The rule is the rollout
    /// rule unchanged: any `*` → `*` `Allow` is refused, whatever its protocol
    /// and wherever it sits in the rule list (an earlier `*` → `*` `Deny` does
    /// not make it acceptable). RN-28 (second half): the guard also refuses
    /// rules that union to an effective allow-all for one protocol (coverage).
    /// On `Err` the caller must not use the policy.
    pub fn validate_safety(&self) -> Result<(), PolicySafetyError> {
        if self
            .rules
            .iter()
            .any(|rule| is_allow_all_shape(&rule.src, &rule.dst, rule.action))
        {
            return Err(PolicySafetyError::UnsafeAllowAll);
        }
        refuse_effective_allow_all(&plain_rule_views(&self.rules), &plain_coverage_cells())
    }

    pub fn evaluate(&self, request: &AccessRequest) -> Decision {
        for rule in &self.rules {
            if !selector_matches(&rule.src, &request.src) {
                continue;
            }
            if !selector_matches(&rule.dst, &request.dst) {
                continue;
            }
            if rule.protocol != Protocol::Any && rule.protocol != request.protocol {
                continue;
            }

            return match rule.action {
                RuleAction::Allow => Decision::Allow,
                RuleAction::Deny => Decision::Deny,
            };
        }

        Decision::Deny
    }

    pub fn evaluate_with_membership(
        &self,
        request: &AccessRequest,
        membership: &MembershipDirectory,
    ) -> Decision {
        if !membership_request_allowed(request.src.as_str(), request.dst.as_str(), membership) {
            return Decision::Deny;
        }

        for rule in &self.rules {
            if !membership_rule_allowed(rule.src.as_str(), rule.dst.as_str(), membership) {
                continue;
            }
            if !selector_matches(&rule.src, &request.src) {
                continue;
            }
            if !selector_matches(&rule.dst, &request.dst) {
                continue;
            }
            if rule.protocol != Protocol::Any && rule.protocol != request.protocol {
                continue;
            }

            return match rule.action {
                RuleAction::Allow => Decision::Allow,
                RuleAction::Deny => Decision::Deny,
            };
        }

        Decision::Deny
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextualPolicyRule {
    pub src: String,
    pub dst: String,
    pub protocol: Protocol,
    pub action: RuleAction,
    pub contexts: Vec<TrafficContext>,
}

#[derive(Debug, Clone, Default)]
pub struct ContextualPolicySet {
    pub rules: Vec<ContextualPolicyRule>,
}

impl ContextualPolicySet {
    /// RN-28 (X48, first half): the same allow-all guard the rollout path
    /// runs, exposed so a caller that builds a `ContextualPolicySet` without
    /// the rollout controller runs the identical check. Any `*` → `*` `Allow`
    /// is refused, whatever its protocol, contexts or position. RN-28 (second
    /// half): the guard also refuses rules that union to the same coverage in
    /// any (protocol, context) cell. On `Err` the caller must keep the policy
    /// it had and apply none of the refused one.
    pub fn validate_safety(&self) -> Result<(), PolicySafetyError> {
        if self
            .rules
            .iter()
            .any(|rule| is_allow_all_shape(&rule.src, &rule.dst, rule.action))
        {
            return Err(PolicySafetyError::UnsafeAllowAll);
        }
        refuse_effective_allow_all(
            &contextual_rule_views(&self.rules),
            &contextual_coverage_cells(),
        )
    }

    pub fn evaluate(&self, request: &ContextualAccessRequest) -> Decision {
        for rule in &self.rules {
            if !selector_matches(&rule.src, &request.src) {
                continue;
            }
            if !selector_matches(&rule.dst, &request.dst) {
                continue;
            }
            if rule.protocol != Protocol::Any && rule.protocol != request.protocol {
                continue;
            }
            if !context_matches(&rule.contexts, request.context) {
                continue;
            }

            return match rule.action {
                RuleAction::Allow => Decision::Allow,
                RuleAction::Deny => Decision::Deny,
            };
        }

        Decision::Deny
    }

    pub fn evaluate_with_membership(
        &self,
        request: &ContextualAccessRequest,
        membership: &MembershipDirectory,
    ) -> Decision {
        if !membership_request_allowed(request.src.as_str(), request.dst.as_str(), membership) {
            return Decision::Deny;
        }

        for rule in &self.rules {
            if !membership_rule_allowed(rule.src.as_str(), rule.dst.as_str(), membership) {
                continue;
            }
            if !selector_matches(&rule.src, &request.src) {
                continue;
            }
            if !selector_matches(&rule.dst, &request.dst) {
                continue;
            }
            if rule.protocol != Protocol::Any && rule.protocol != request.protocol {
                continue;
            }
            if !context_matches(&rule.contexts, request.context) {
                continue;
            }

            return match rule.action {
                RuleAction::Allow => Decision::Allow,
                RuleAction::Deny => Decision::Deny,
            };
        }

        Decision::Deny
    }
}

/// Per-peer (or per-group) restriction attached to an existing
/// `LlmService` allow decision. Scopes only ever *narrow* what an
/// authorised peer may do — they are never an authorisation source:
/// the gateway must first obtain `Decision::Allow` from
/// [`ContextualPolicySet::evaluate_with_membership`] for
/// `TrafficContext::LlmService`, then apply the scope.
///
/// Deny-on-absent (default-deny): a granted peer with **no** scope
/// entry — an absent scopes file, no line matching the peer, or a
/// bare selector line with no keys ([`LlmAccessScope::default`]) —
/// is denied every model. Absence never means unrestricted. The only
/// way to express full access is the explicit [`LlmAccessScope::unrestricted`]
/// marker on the peer's scope line; it cannot be combined with any
/// limit key, and the gateway's loader hard-errors on that
/// contradiction instead of degrading.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlmAccessScope {
    /// Models the peer may invoke. With `unrestricted == false`,
    /// `None` denies every model (no explicit model grant — never
    /// "any model"); `Some(list)` permits only the named models, and
    /// an empty list denies every model. With
    /// [`LlmAccessScope::unrestricted`], every model is permitted and
    /// this field must stay `None`.
    pub allowed_models: Option<Vec<String>>,
    /// Token budget per accounting window. `None` imposes no token
    /// quota (scopes never invent a default quota; the deny posture
    /// comes from the model list, not from a fabricated limit). Must
    /// stay `None` on an [`LlmAccessScope::unrestricted`] scope.
    pub max_tokens_per_window: Option<u64>,
    /// Request-rate ceiling per minute. `None` imposes no rate
    /// ceiling. Must stay `None` on an
    /// [`LlmAccessScope::unrestricted`] scope.
    pub max_requests_per_minute: Option<u32>,
    /// Explicit full-access marker. `false` (the `Default`) is the
    /// deny posture: `permits_model` answers from
    /// `allowed_models` alone, where `None` denies. `true` is the
    /// only path to "any model, no quota, no rate ceiling" and is
    /// mutually exclusive with every limit field by construction —
    /// see [`LlmAccessScope::unrestricted`].
    pub unrestricted: bool,
}

impl LlmAccessScope {
    /// The explicit full-access scope: every model permitted, no
    /// quota, no rate ceiling. The ONLY way to reproduce
    /// "unrestricted" under deny-on-absent semantics — it must be
    /// written explicitly into the peer's scope line; absence of a
    /// scope never resolves to this.
    pub fn unrestricted() -> Self {
        Self {
            allowed_models: None,
            max_tokens_per_window: None,
            max_requests_per_minute: None,
            unrestricted: true,
        }
    }

    /// Whether this scope permits invoking `model`. Purely a
    /// restriction check — callers must already hold an Allow
    /// decision for the peer. Fail-closed: an unknown model, or a
    /// scoped scope with no model list, denies.
    pub fn permits_model(&self, model: &str) -> bool {
        if self.unrestricted {
            return true;
        }
        match &self.allowed_models {
            // Deny-on-absent: a scope without an explicit model list
            // grants nothing (it is `Default`, the deny posture).
            None => false,
            Some(models) => models.iter().any(|m| m == model),
        }
    }

    /// Whether this scope is at least as permissive as `baseline`
    /// for every capability `baseline` grants: it permits every
    /// model `baseline` permits and never sets a lower limit.
    ///
    /// Used for mid-stream scope-currency checks: an in-flight
    /// request admitted under `baseline` must be severed the moment
    /// the freshly loaded scope is NOT a superset of it (narrowed or
    /// removed). An `unrestricted` baseline is only matched by an
    /// `unrestricted` current scope — losing the marker mid-stream is
    /// a narrowing and severs the stream.
    pub fn is_at_least_as_permissive_as(&self, baseline: &LlmAccessScope) -> bool {
        if baseline.unrestricted {
            return self.unrestricted;
        }
        if self.unrestricted {
            // Widening relative to a scoped baseline; never narrower.
            return true;
        }
        let models_ok = match &baseline.allowed_models {
            // A deny-all baseline permits nothing; anything matches.
            None => true,
            Some(list) => match &self.allowed_models {
                Some(mine) => list.iter().all(|m| mine.contains(m)),
                None => false,
            },
        };
        // A limit of `None` imposes no ceiling, so a current scope that
        // dropped a limit is wider, never narrower; only a lower `Some`
        // narrows. (The in-flight request keeps its admission-time
        // accounting regardless, so a dropped limit never widens it.)
        let quota_ok = match (baseline.max_tokens_per_window, self.max_tokens_per_window) {
            (None, _) | (Some(_), None) => true,
            (Some(baseline_limit), Some(limit)) => limit >= baseline_limit,
        };
        let rate_ok = match (
            baseline.max_requests_per_minute,
            self.max_requests_per_minute,
        ) {
            (None, _) | (Some(_), None) => true,
            (Some(baseline_limit), Some(limit)) => limit >= baseline_limit,
        };
        models_ok && quota_ok && rate_ok
    }
}

/// Selector → [`LlmAccessScope`] table distributed alongside the
/// signed service-access policy.
///
/// # Specificity is the CALLER's responsibility (POL-12)
///
/// This doc used to claim that "lookup prefers the most specific selector: an
/// exact peer selector (e.g. `node:laptop-1`) wins over a group selector (e.g.
/// `group:family`); first match wins within each specificity tier". There is no
/// tier concept, no prefix parsing and no ranking anywhere in this type —
/// [`LlmScopePolicy::scope_for`] walks the selectors the CALLER supplies, in the
/// order supplied, and returns the first entry that matches one of them.
///
/// The outcome the old comment described does happen, but only because callers
/// pass `["node:<id>", "group:<g>", …]` in that order. Hand it
/// `["group:family", "node:laptop-1"]` and the group scope wins. The obligation
/// is real and it is the caller's; documenting it as a property of this type hid
/// that, and a reader could reasonably have added a caller that ordered
/// selectors differently and silently widened every scope it resolved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LlmScopePolicy {
    pub entries: Vec<(String, LlmAccessScope)>,
}

impl LlmScopePolicy {
    /// Resolve the effective scope for a peer.
    ///
    /// `peer_selectors` MUST be ordered by decreasing specificity — typically
    /// `["node:<id>", "group:<g1>", …]`. This method does not sort, rank or
    /// parse them; it returns the scope for the first supplied selector that has
    /// an entry, so the caller's ordering IS the precedence (POL-12).
    ///
    /// Returns `None` when no entry applies. Deny-on-absent: the
    /// consumer MUST treat a `None` resolution as "no access" (deny
    /// every model) — absence never means unrestricted, and the only
    /// full-access value is an explicit
    /// [`LlmAccessScope::unrestricted`] entry. The ordering
    /// obligation above still matters: a mis-ordered call does not
    /// error, it silently resolves whichever selector the caller
    /// listed first — under deny-on-absent the realistic
    /// mis-resolution is a wrong *narrow* scope (confusing denies),
    /// never a silent widening.
    pub fn scope_for<'a>(&'a self, peer_selectors: &[String]) -> Option<&'a LlmAccessScope> {
        for selector in peer_selectors {
            if let Some((_, scope)) = self
                .entries
                .iter()
                .find(|(entry_selector, _)| entry_selector == selector)
            {
                return Some(scope);
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutError {
    UnsafeAllowAll,
    UnknownRevision,
    /// POL-08: a revision id that is already staged. Ids are the rollback
    /// target's only handle, so reusing one silently redefines what rolling back
    /// to it means.
    DuplicateRevision,
    /// POL-09: a rollback target that has never been active. "Rollback" must
    /// return to a known-good state, not activate something never observed.
    RevisionNeverPromoted,
    /// RN-28: the staged rules union to an effective allow-all (coverage),
    /// distinct from the literal `*`/`*` shape so operators can tell the two.
    UnsafeAllowAllCoverage,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyRolloutController {
    revisions: HashMap<String, ContextualPolicySet>,
    active_revision: Option<String>,
    canary_revision: Option<String>,
    /// Revision ids that have been active at least once. POL-09: `rollback_to`
    /// requires membership here, so a staged-but-never-observed revision cannot
    /// be activated by a method whose name reads as a safety action.
    promoted_revisions: BTreeSet<String>,
}

impl PolicyRolloutController {
    /// Stage a revision as the canary.
    ///
    /// POL-08: a duplicate id is REFUSED rather than overwriting. The id is the
    /// rollback target's only handle, so a bare `insert` meant
    /// `stage("rev-1", tcp)` → promote → `stage("rev-1", udp)` →
    /// `rollback_to("rev-1")` succeeded while silently activating different
    /// content than the operator rolled back to — and re-staging also silently
    /// made that id the canary again. Rollback is the control operators reach for
    /// when something is already wrong; it must not be the step that changes
    /// what they are returning to.
    ///
    /// Refusing is chosen over content-addressing because it keeps operator-named
    /// ids meaningful. Content-addressed revisions would also fix this and remain
    /// a reasonable future change; either way the invariant is that one id names
    /// one policy forever.
    pub fn stage_revision(
        &mut self,
        revision_id: String,
        policy: ContextualPolicySet,
    ) -> Result<(), RolloutError> {
        validate_policy_safety(&policy)?;
        if self.revisions.contains_key(&revision_id) {
            return Err(RolloutError::DuplicateRevision);
        }
        self.revisions.insert(revision_id.clone(), policy);
        self.canary_revision = Some(revision_id);
        Ok(())
    }

    pub fn promote_canary(&mut self) -> Result<(), RolloutError> {
        let Some(canary) = self.canary_revision.clone() else {
            return Err(RolloutError::UnknownRevision);
        };
        self.promoted_revisions.insert(canary.clone());
        self.active_revision = Some(canary);
        self.canary_revision = None;
        Ok(())
    }

    /// Return to a previously-active revision.
    ///
    /// POL-09: the target must have been promoted at least once. The old check
    /// was `contains_key`, so `stage_revision("rev-evil", …)` followed directly
    /// by `rollback_to("rev-evil")` activated it — skipping the runbook's
    /// "promote to canary, observe canary metrics and audit events" steps
    /// entirely, under a method name that reads as a safety action rather than a
    /// deployment.
    ///
    /// `UnknownRevision` and `RevisionNeverPromoted` are kept distinct so an
    /// operator can tell a typo from a revision that exists but was never
    /// observed running.
    pub fn rollback_to(&mut self, revision_id: &str) -> Result<(), RolloutError> {
        if !self.revisions.contains_key(revision_id) {
            return Err(RolloutError::UnknownRevision);
        }
        if !self.promoted_revisions.contains(revision_id) {
            return Err(RolloutError::RevisionNeverPromoted);
        }
        self.active_revision = Some(revision_id.to_owned());
        self.canary_revision = None;
        Ok(())
    }

    pub fn active_revision(&self) -> Option<&str> {
        self.active_revision.as_deref()
    }
}

/// Refuse to stage a policy that allows everything to everything.
///
/// # POL-07 / RSA-0006: the protocol enumeration evaded this
///
/// The check used to require `protocol == Protocol::Any`, so three rules
/// `*`/`*`/`Tcp`, `*`/`*`/`Udp` and `*`/`*`/`Icmp` staged successfully while
/// being operationally equivalent to allow-all. Enumerating the protocol set is
/// not a narrowing, and a guard that can be stepped around by writing the same
/// policy in three lines is not a guard.
///
/// Any `*` → `*` Allow is now refused regardless of protocol. A rule that
/// genuinely needs to be that broad must name a real selector on at least one
/// side, which is the point: the operator has to say who.
///
/// Scope: the literal `*`/`*` shape is refused by
/// [`ContextualPolicySet::validate_safety`] (and its plain twin), and the same
/// method now ALSO refuses rules whose union covers every source/destination
/// pair for at least one protocol/context under the conservative
/// fleet-exhaustion abstraction (RN-28 coverage). What remains out of scope:
/// directory-aware coverage (both-sides-named enumerations, a single named
/// selector that is the whole fleet, runtime-empty groups) — see the
/// analyzer's doc comment on [`effective_allow_all_cell`].
///
/// The rule itself lives in [`ContextualPolicySet::validate_safety`] so the
/// rollout path and every direct-ingestion path (RN-28) can never disagree.
fn validate_policy_safety(policy: &ContextualPolicySet) -> Result<(), RolloutError> {
    policy.validate_safety().map_err(|error| match error {
        PolicySafetyError::UnsafeAllowAll => RolloutError::UnsafeAllowAll,
        PolicySafetyError::UnsafeAllowAllCoverage => RolloutError::UnsafeAllowAllCoverage,
    })
}

/// The one shape the allow-all guard refuses: `*` → `*` with `Allow`. Only the
/// exact spelling `"*"` is the everything-selector (`parse_selector`); every
/// other spelling is a literal.
fn is_allow_all_shape(src: &str, dst: &str, action: RuleAction) -> bool {
    src == "*" && dst == "*" && action == RuleAction::Allow
}

/// RN-28: the policy-domain refusal returned by
/// [`PolicySet::validate_safety`] and [`ContextualPolicySet::validate_safety`].
/// The rollout path maps it to [`RolloutError::UnsafeAllowAll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySafetyError {
    /// The policy holds a `*` → `*` `Allow` rule.
    UnsafeAllowAll,
    /// RN-28 (second half): the rules union to an effective allow-all —
    /// every source to every destination for at least one request protocol
    /// (a concrete protocol or the `Any` request class; contextual: one
    /// (protocol, context) cell) under the conservative fleet-exhaustion
    /// abstraction.
    UnsafeAllowAllCoverage,
}

impl std::fmt::Display for PolicySafetyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicySafetyError::UnsafeAllowAll => write!(
                f,
                "policy rejected: a rule allows every source to every destination (allow-all)"
            ),
            PolicySafetyError::UnsafeAllowAllCoverage => write!(
                f,
                "policy rejected: rules union to an effective allow-all (every source to every destination) for at least one protocol/context (allow-all coverage)"
            ),
        }
    }
}

impl std::error::Error for PolicySafetyError {}

const CONCRETE_PROTOCOLS: [Protocol; 3] = [Protocol::Tcp, Protocol::Udp, Protocol::Icmp];
const ALL_TRAFFIC_CONTEXTS: [TrafficContext; 5] = [
    TrafficContext::Mesh,
    TrafficContext::SharedSubnetRouter,
    TrafficContext::SharedExit,
    TrafficContext::NasService,
    TrafficContext::LlmService,
];
/// RN-28 owner decision D2: the number of distinct named selectors opposite
/// a wildcard at which an enumeration is treated as potentially exhausting
/// the fleet. One named selector is a scope the operator chose.
const MIN_EXHAUSTING_SELECTORS: usize = 2;

/// RN-28 effective allow-all coverage analysis (ingestion-time only).
///
/// Domain and soundness: the `*`/`*` shape check is already complete over
/// the engine's open-string domain (a finite union of allow rectangles covers
/// every pair of identity strings only through a `*` → `*` `Allow` rule). This
/// analysis adds the fleet-relative union cases through a conservative
/// abstraction: the universe on each side is every named selector the policy
/// uses (all rules the engine can apply, any action, protocol or context) plus
/// one [`AbsId::Fresh`] identity, and an enumeration of at least
/// [`MIN_EXHAUSTING_SELECTORS`] distinct selectors opposite a wildcard in the
/// same cell's allow set is treated as potentially exhausting the fleet. It
/// may refuse a policy whose enumeration does not cover the fleet (the
/// sanctioned over-approximation, never the reverse). It does not catch: both
/// sides named, a single named selector that is the whole fleet, selectors
/// that name nothing at runtime — those need a membership directory, which
/// the analysis does not take.
///
/// A rule with an empty selector on either side is inert in the engine
/// (POL-03) and is ignored here as well, everywhere: it contributes no
/// wildcard, no enumeration and no universe member. The verdict is therefore
/// a function of the rules the engine can apply, and a dead rule can neither
/// mask a refusal nor cause one.
///
/// Request classes: the analysis runs over every concrete protocol and over
/// the `Protocol::Any` request class. The engine answers an `Any` request with
/// `Any` rules only, so that class is decided by its own rule subset: a union
/// can be complete there while every concrete protocol keeps a hole, and the
/// daemon's policy gates evaluate `Any` requests. RN-28 lane-surfaced
/// decision C: the design listed the concrete protocols only.
///
/// MIRROR WARNING: [`cell_is_fully_allowed`] folds the pair decisions of
/// [`coverage_decision`], a structural copy of
/// [`PolicySet::evaluate`] and [`ContextualPolicySet::evaluate`]. Any change to
/// evaluation semantics (a new selector form, glob matching — see the POL-03
/// note on [`selector_matches`]) MUST update this mirror: the differential
/// tests pin named-pair fidelity and the full-cell certificate (a full cell
/// implies every named pair is really allowed by the engine). Exhaustion adds
/// matches, not decisions: under first match it can flip a Fresh-pair decision
/// either way, so abstract decisions are never claimed to dominate concrete
/// ones pointwise. Membership gates only narrow, so the ungated analysis is
/// the worst case over all directories.
#[derive(Clone, Copy)]
enum AbsId<'a> {
    Named(&'a str),
    /// An identity the policy never names; matched by a wildcard, and by an
    /// enumerated selector once that side is treated as exhausting the fleet.
    Fresh,
}

/// One rule of either policy type, so plain and contextual policies share
/// one analyzer.
struct RuleView<'a> {
    src: &'a str,
    dst: &'a str,
    protocol: Protocol,
    action: RuleAction,
    /// Empty for a plain rule: the context dimension exists only in
    /// contextual cells.
    contexts: &'a [TrafficContext],
}

#[derive(Clone, Copy)]
struct CoverageCell {
    /// The protocol of the request being decided.
    protocol: Protocol,
    /// `None` for a plain cell; `Some(context)` for a contextual cell.
    context: Option<TrafficContext>,
}

/// The request classes covered: every concrete protocol plus the `Any`
/// request class.
fn coverage_protocols() -> Vec<Protocol> {
    let mut protocols = CONCRETE_PROTOCOLS.to_vec();
    protocols.push(Protocol::Any);
    protocols
}

fn plain_coverage_cells() -> Vec<CoverageCell> {
    coverage_protocols()
        .into_iter()
        .map(|protocol| CoverageCell {
            protocol,
            context: None,
        })
        .collect()
}

fn contextual_coverage_cells() -> Vec<CoverageCell> {
    let protocols = coverage_protocols();
    let mut cells = Vec::with_capacity(protocols.len() * ALL_TRAFFIC_CONTEXTS.len());
    for protocol in protocols {
        for context in ALL_TRAFFIC_CONTEXTS {
            cells.push(CoverageCell {
                protocol,
                context: Some(context),
            });
        }
    }
    cells
}

fn plain_rule_views(rules: &[PolicyRule]) -> Vec<RuleView<'_>> {
    rules
        .iter()
        .map(|rule| RuleView {
            src: rule.src.as_str(),
            dst: rule.dst.as_str(),
            protocol: rule.protocol,
            action: rule.action,
            contexts: &[],
        })
        .collect()
}

fn contextual_rule_views(rules: &[ContextualPolicyRule]) -> Vec<RuleView<'_>> {
    rules
        .iter()
        .map(|rule| RuleView {
            src: rule.src.as_str(),
            dst: rule.dst.as_str(),
            protocol: rule.protocol,
            action: rule.action,
            contexts: rule.contexts.as_slice(),
        })
        .collect()
}

/// The protocol and context filters of `evaluate`: whether the rule can apply
/// to a request in this cell at all.
fn rule_applies_to_cell(rule: &RuleView<'_>, cell: CoverageCell) -> bool {
    if rule.protocol != Protocol::Any && rule.protocol != cell.protocol {
        return false;
    }
    match cell.context {
        Some(candidate) => context_matches(rule.contexts, candidate),
        None => true,
    }
}

/// A rule the engine can never apply: an empty selector matches nothing in
/// either position, so the rule is inert whatever its other side says.
fn rule_is_inert(rule: &RuleView<'_>) -> bool {
    rule.src.is_empty() || rule.dst.is_empty()
}

/// Every named (`*`-free, non-empty) selector of each side across ALL rules
/// the engine can apply (any action, protocol or context); inert rules
/// ([`rule_is_inert`]) name nothing as far as the analysis is concerned.
fn side_vocabularies<'a>(rules: &[RuleView<'a>]) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
    let mut src = BTreeSet::new();
    let mut dst = BTreeSet::new();
    for rule in rules {
        if rule_is_inert(rule) {
            continue;
        }
        if is_named_selector(rule.src) {
            src.insert(rule.src);
        }
        if is_named_selector(rule.dst) {
            dst.insert(rule.dst);
        }
    }
    (src, dst)
}

fn is_named_selector(selector: &str) -> bool {
    !selector.is_empty() && selector != "*"
}

struct CellAnalysis<'a> {
    /// Distinct named selectors of the side, over the Allow rules that apply
    /// to the cell. Only these can exhaust the side.
    allow_src: BTreeSet<&'a str>,
    allow_dst: BTreeSet<&'a str>,
    /// The side enumerates enough named selectors opposite a wildcard to be
    /// treated as exhausting the fleet.
    exhaust_src: bool,
    exhaust_dst: bool,
}

fn cell_analysis<'a>(rules: &[RuleView<'a>], cell: CoverageCell) -> CellAnalysis<'a> {
    let mut allow_src = BTreeSet::new();
    let mut allow_dst = BTreeSet::new();
    let (mut wild_src, mut wild_dst) = (false, false);
    for rule in rules {
        // An inert rule (POL-03) contributes no wildcard and no enumeration.
        if rule.action != RuleAction::Allow
            || rule_is_inert(rule)
            || !rule_applies_to_cell(rule, cell)
        {
            continue;
        }
        if rule.src == "*" {
            wild_src = true;
        } else {
            allow_src.insert(rule.src);
        }
        if rule.dst == "*" {
            wild_dst = true;
        } else {
            allow_dst.insert(rule.dst);
        }
    }
    CellAnalysis {
        exhaust_src: wild_dst && allow_src.len() >= MIN_EXHAUSTING_SELECTORS,
        exhaust_dst: wild_src && allow_dst.len() >= MIN_EXHAUSTING_SELECTORS,
        allow_src,
        allow_dst,
    }
}

/// [`selector_matches`] on [`AbsId::Named`]; on [`AbsId::Fresh`] the
/// conservative extension: a wildcard always matches, and so does a selector
/// of the side's allow set once that side is treated as exhausting the fleet.
fn matches_abs(selector: &str, id: AbsId<'_>, exhaust: bool, allow_set: &BTreeSet<&str>) -> bool {
    if selector.is_empty() {
        return false;
    }
    match id {
        AbsId::Named(value) => !value.is_empty() && (selector == "*" || selector == value),
        AbsId::Fresh => selector == "*" || (exhaust && allow_set.contains(selector)),
    }
}

/// The decision on one abstract pair: the first rule of the cell that
/// matches both sides decides, an unmatched pair is denied. Since
/// [`cell_is_fully_allowed`] stopped enumerating pairs this is the per-pair
/// oracle of the tests only (the mirror tests and the differential runs).
#[cfg(test)]
fn coverage_decision(
    rules: &[RuleView<'_>],
    analysis: &CellAnalysis<'_>,
    cell: CoverageCell,
    src: AbsId<'_>,
    dst: AbsId<'_>,
) -> Decision {
    for rule in rules {
        if !matches_abs(rule.src, src, analysis.exhaust_src, &analysis.allow_src)
            || !matches_abs(rule.dst, dst, analysis.exhaust_dst, &analysis.allow_dst)
            || !rule_applies_to_cell(rule, cell)
        {
            continue;
        }

        return match rule.action {
            RuleAction::Allow => Decision::Allow,
            RuleAction::Deny => Decision::Deny,
        };
    }

    Decision::Deny
}

/// The destination side of one rule, as the part of the destination universe
/// it matches ([`matches_abs`] read backwards): `*` is the whole universe; a
/// named selector is that named destination while it is in the vocabulary,
/// plus `Fresh` when the side is exhausting and the selector is in its allow
/// set; an empty selector, or a named one outside the vocabulary, is nothing.
#[derive(Clone, Copy)]
enum DstMatch {
    All,
    Slots {
        /// The named destination; `None` when the selector is not in the
        /// vocabulary.
        slot: Option<usize>,
        /// `Fresh`; `None` when the side does not match it.
        fresh: Option<usize>,
    },
}

/// One rule that applies to the cell, reduced to what the per-source pass of
/// [`cell_is_fully_allowed`] reads, so that the pass hashes and walks nothing.
#[derive(Clone, Copy)]
struct CellRule<'a> {
    src: &'a str,
    action: RuleAction,
    dst: DstMatch,
}

/// Whether every abstract pair of the cell (each source of `v_src`, then
/// [`AbsId::Fresh`], crossed with each destination of `v_dst`, then `Fresh`)
/// is allowed.
///
/// Same answer as asking [`coverage_decision`] of every pair, in one pass per
/// source instead of one rule scan per pair. For a fixed source `s`, the
/// rules that apply to the cell and match `s` form a sequence, and a
/// destination `d` is allowed exactly when the FIRST rule of that sequence
/// whose destination side matches `d` is an Allow (a destination no rule
/// matches falls to the default Deny). So `undecided` holds the destinations
/// no earlier rule of the sequence has matched; each rule meets
/// `D` = the undecided members its destination side matches:
///
/// * a Deny rule with `D` non-empty denies those pairs: the cell is not full;
/// * an Allow rule with `D` non-empty settles them: they leave `undecided`;
/// * rules with an empty `D` settle nothing and change nothing.
///
/// The source is fully allowed when its sequence ends with `undecided`
/// empty. `D` is [`DstMatch`]: the rule's destination side read once per
/// cell, without scanning the universe.
///
/// Cost per cell: O(|Vsrc| x (|Vdst| + R)) with constant-time set operations,
/// against O(|Vsrc| x |Vdst| x R) for the pair enumeration
/// (`coverage_reference` in the tests). The cell is computed once for all
/// sources ([`cell_analysis`] and the applicable-rule list).
fn cell_is_fully_allowed(
    rules: &[RuleView<'_>],
    cell: CoverageCell,
    v_src: &BTreeSet<&str>,
    v_dst: &BTreeSet<&str>,
) -> bool {
    let analysis = cell_analysis(rules, cell);
    // The destination universe as slots: each named destination in
    // vocabulary order, then `Fresh` last.
    let fresh_slot = v_dst.len();
    let slot_of: HashMap<&str, usize> = v_dst
        .iter()
        .enumerate()
        .map(|(slot, dst)| (*dst, slot))
        .collect();
    let applies: Vec<CellRule<'_>> = rules
        .iter()
        .filter(|rule| rule_applies_to_cell(rule, cell))
        .map(|rule| CellRule {
            src: rule.src,
            action: rule.action,
            dst: if rule.dst == "*" {
                DstMatch::All
            } else {
                DstMatch::Slots {
                    slot: slot_of.get(rule.dst).copied(),
                    fresh: (analysis.exhaust_dst && analysis.allow_dst.contains(rule.dst))
                        .then_some(fresh_slot),
                }
            },
        })
        .collect();
    let mut undecided = vec![true; fresh_slot + 1];
    // `Fresh` first: it is the source a policy without an exhausting side
    // fails on, and the answer does not depend on the source order (each
    // source starts from a reset `undecided`).
    std::iter::once(AbsId::Fresh)
        .chain(v_src.iter().map(|src| AbsId::Named(src)))
        .all(|src| {
            undecided.fill(true);
            let mut left = undecided.len();
            for rule in &applies {
                if !matches_abs(rule.src, src, analysis.exhaust_src, &analysis.allow_src) {
                    continue;
                }
                match rule.dst {
                    // The whole universe, and `undecided` is not empty here.
                    DstMatch::All => return rule.action == RuleAction::Allow,
                    DstMatch::Slots { slot, fresh } => {
                        // `met`: how many undecided destinations D holds (at most two).
                        let mut met = 0;
                        if settle(&mut undecided, slot) {
                            met += 1;
                        }
                        if settle(&mut undecided, fresh) {
                            met += 1;
                        }
                        if met == 0 {
                            continue;
                        }
                        if rule.action == RuleAction::Deny {
                            return false;
                        }
                        left -= met;
                        if left == 0 {
                            return true;
                        }
                    }
                }
            }
            // What is still undecided falls to the default Deny.
            false
        })
}

/// Marks the slot `slot` of `undecided` settled when it is a slot that is
/// still undecided; whether it was. `None` is never a slot: a side that holds
/// nothing settles nothing.
fn settle(undecided: &mut [bool], slot: Option<usize>) -> bool {
    slot.and_then(|slot| undecided.get_mut(slot))
        .is_some_and(|open| std::mem::replace(open, false))
}

/// The first cell in which every pair of the abstract universe is allowed.
fn effective_allow_all_cell(
    rules: &[RuleView<'_>],
    cells: &[CoverageCell],
) -> Option<CoverageCell> {
    let (v_src, v_dst) = side_vocabularies(rules);
    cells
        .iter()
        .copied()
        .find(|cell| cell_is_fully_allowed(rules, *cell, &v_src, &v_dst))
}

/// The refusal shared by both `validate_safety` methods, run after the
/// shape check.
fn refuse_effective_allow_all(
    views: &[RuleView<'_>],
    cells: &[CoverageCell],
) -> Result<(), PolicySafetyError> {
    if effective_allow_all_cell(views, cells).is_some() {
        return Err(PolicySafetyError::UnsafeAllowAllCoverage);
    }
    Ok(())
}

/// RN-28 performance lane: the coverage analyzer exactly as the RN-28 patch
/// shipped it (the O(|Vsrc|*|Vdst|*R) per-cell enumeration), kept as the
/// reference implementation of the differential tests. It is never called
/// outside `cfg(test)`. Do not optimise it: its only job is to be the thing
/// the production analyzer is compared with. Differences from the shipped
/// code: the module wrapper, the imports and one doc comment.
#[cfg(test)]
mod coverage_reference {
    use super::{
        ALL_TRAFFIC_CONTEXTS, CONCRETE_PROTOCOLS, ContextualPolicyRule, Decision,
        MIN_EXHAUSTING_SELECTORS, PolicyRule, PolicySafetyError, Protocol, RuleAction,
        TrafficContext, context_matches,
    };
    use std::collections::BTreeSet;

    #[derive(Clone, Copy)]
    enum AbsId<'a> {
        Named(&'a str),
        /// An identity the policy never names; matched by a wildcard, and by an
        /// enumerated selector once that side is treated as exhausting the fleet.
        Fresh,
    }

    /// One rule of either policy type, so plain and contextual policies share
    /// one analyzer.
    struct RuleView<'a> {
        src: &'a str,
        dst: &'a str,
        protocol: Protocol,
        action: RuleAction,
        /// Empty for a plain rule: the context dimension exists only in
        /// contextual cells.
        contexts: &'a [TrafficContext],
    }

    #[derive(Clone, Copy)]
    struct CoverageCell {
        /// The protocol of the request being decided.
        protocol: Protocol,
        /// `None` for a plain cell; `Some(context)` for a contextual cell.
        context: Option<TrafficContext>,
    }

    /// The request classes covered: every concrete protocol plus the `Any`
    /// request class.
    fn coverage_protocols() -> Vec<Protocol> {
        let mut protocols = CONCRETE_PROTOCOLS.to_vec();
        protocols.push(Protocol::Any);
        protocols
    }

    fn plain_coverage_cells() -> Vec<CoverageCell> {
        coverage_protocols()
            .into_iter()
            .map(|protocol| CoverageCell {
                protocol,
                context: None,
            })
            .collect()
    }

    fn contextual_coverage_cells() -> Vec<CoverageCell> {
        let protocols = coverage_protocols();
        let mut cells = Vec::with_capacity(protocols.len() * ALL_TRAFFIC_CONTEXTS.len());
        for protocol in protocols {
            for context in ALL_TRAFFIC_CONTEXTS {
                cells.push(CoverageCell {
                    protocol,
                    context: Some(context),
                });
            }
        }
        cells
    }

    fn plain_rule_views(rules: &[PolicyRule]) -> Vec<RuleView<'_>> {
        rules
            .iter()
            .map(|rule| RuleView {
                src: rule.src.as_str(),
                dst: rule.dst.as_str(),
                protocol: rule.protocol,
                action: rule.action,
                contexts: &[],
            })
            .collect()
    }

    fn contextual_rule_views(rules: &[ContextualPolicyRule]) -> Vec<RuleView<'_>> {
        rules
            .iter()
            .map(|rule| RuleView {
                src: rule.src.as_str(),
                dst: rule.dst.as_str(),
                protocol: rule.protocol,
                action: rule.action,
                contexts: rule.contexts.as_slice(),
            })
            .collect()
    }

    /// The protocol and context filters of `evaluate`: whether the rule can apply
    /// to a request in this cell at all.
    fn rule_applies_to_cell(rule: &RuleView<'_>, cell: CoverageCell) -> bool {
        if rule.protocol != Protocol::Any && rule.protocol != cell.protocol {
            return false;
        }
        match cell.context {
            Some(candidate) => context_matches(rule.contexts, candidate),
            None => true,
        }
    }

    /// A rule the engine can never apply: an empty selector matches nothing in
    /// either position, so the rule is inert whatever its other side says.
    fn rule_is_inert(rule: &RuleView<'_>) -> bool {
        rule.src.is_empty() || rule.dst.is_empty()
    }

    /// Every named (`*`-free, non-empty) selector of each side across ALL rules
    /// the engine can apply (any action, protocol or context); inert rules
    /// ([`rule_is_inert`]) name nothing as far as the analysis is concerned.
    fn side_vocabularies<'a>(rules: &[RuleView<'a>]) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
        let mut src = BTreeSet::new();
        let mut dst = BTreeSet::new();
        for rule in rules {
            if rule_is_inert(rule) {
                continue;
            }
            if is_named_selector(rule.src) {
                src.insert(rule.src);
            }
            if is_named_selector(rule.dst) {
                dst.insert(rule.dst);
            }
        }
        (src, dst)
    }

    fn is_named_selector(selector: &str) -> bool {
        !selector.is_empty() && selector != "*"
    }

    struct CellAnalysis<'a> {
        /// Distinct named selectors of the side, over the Allow rules that apply
        /// to the cell. Only these can exhaust the side.
        allow_src: BTreeSet<&'a str>,
        allow_dst: BTreeSet<&'a str>,
        /// The side enumerates enough named selectors opposite a wildcard to be
        /// treated as exhausting the fleet.
        exhaust_src: bool,
        exhaust_dst: bool,
    }

    fn cell_analysis<'a>(rules: &[RuleView<'a>], cell: CoverageCell) -> CellAnalysis<'a> {
        let mut allow_src = BTreeSet::new();
        let mut allow_dst = BTreeSet::new();
        let (mut wild_src, mut wild_dst) = (false, false);
        for rule in rules {
            // An inert rule (POL-03) contributes no wildcard and no enumeration.
            if rule.action != RuleAction::Allow
                || rule_is_inert(rule)
                || !rule_applies_to_cell(rule, cell)
            {
                continue;
            }
            if rule.src == "*" {
                wild_src = true;
            } else {
                allow_src.insert(rule.src);
            }
            if rule.dst == "*" {
                wild_dst = true;
            } else {
                allow_dst.insert(rule.dst);
            }
        }
        CellAnalysis {
            exhaust_src: wild_dst && allow_src.len() >= MIN_EXHAUSTING_SELECTORS,
            exhaust_dst: wild_src && allow_dst.len() >= MIN_EXHAUSTING_SELECTORS,
            allow_src,
            allow_dst,
        }
    }

    /// [`selector_matches`] on [`AbsId::Named`]; on [`AbsId::Fresh`] the
    /// conservative extension: a wildcard always matches, and so does a selector
    /// of the side's allow set once that side is treated as exhausting the fleet.
    fn matches_abs(
        selector: &str,
        id: AbsId<'_>,
        exhaust: bool,
        allow_set: &BTreeSet<&str>,
    ) -> bool {
        if selector.is_empty() {
            return false;
        }
        match id {
            AbsId::Named(value) => !value.is_empty() && (selector == "*" || selector == value),
            AbsId::Fresh => selector == "*" || (exhaust && allow_set.contains(selector)),
        }
    }

    fn coverage_decision(
        rules: &[RuleView<'_>],
        analysis: &CellAnalysis<'_>,
        cell: CoverageCell,
        src: AbsId<'_>,
        dst: AbsId<'_>,
    ) -> Decision {
        for rule in rules {
            if !matches_abs(rule.src, src, analysis.exhaust_src, &analysis.allow_src)
                || !matches_abs(rule.dst, dst, analysis.exhaust_dst, &analysis.allow_dst)
                || !rule_applies_to_cell(rule, cell)
            {
                continue;
            }

            return match rule.action {
                RuleAction::Allow => Decision::Allow,
                RuleAction::Deny => Decision::Deny,
            };
        }

        Decision::Deny
    }

    fn cell_is_fully_allowed(
        rules: &[RuleView<'_>],
        cell: CoverageCell,
        v_src: &BTreeSet<&str>,
        v_dst: &BTreeSet<&str>,
    ) -> bool {
        let analysis = cell_analysis(rules, cell);
        v_src
            .iter()
            .map(|src| AbsId::Named(src))
            .chain(std::iter::once(AbsId::Fresh))
            .all(|src| {
                v_dst
                    .iter()
                    .map(|dst| AbsId::Named(dst))
                    .chain(std::iter::once(AbsId::Fresh))
                    .all(|dst| {
                        coverage_decision(rules, &analysis, cell, src, dst) == Decision::Allow
                    })
            })
    }

    /// The first cell in which every pair of the abstract universe is allowed.
    fn effective_allow_all_cell(
        rules: &[RuleView<'_>],
        cells: &[CoverageCell],
    ) -> Option<CoverageCell> {
        let (v_src, v_dst) = side_vocabularies(rules);
        cells
            .iter()
            .copied()
            .find(|cell| cell_is_fully_allowed(rules, *cell, &v_src, &v_dst))
    }

    /// The refusal shared by both `validate_safety` methods, run after the
    /// shape check.
    fn refuse_effective_allow_all(
        views: &[RuleView<'_>],
        cells: &[CoverageCell],
    ) -> Result<(), PolicySafetyError> {
        if effective_allow_all_cell(views, cells).is_some() {
            return Err(PolicySafetyError::UnsafeAllowAllCoverage);
        }
        Ok(())
    }

    // ── Test adapter: not part of the shipped analyzer ────────────────────
    //
    // The shipped items above stay private and untouched. What follows only
    // runs them on a rule list and reports what they concluded, so the
    // differential tests in `tests` can compare that with the production
    // analyzer.

    /// Everything one analyzer concludes about one rule list.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Answers {
        /// The named source selectors, sorted.
        pub(super) src_vocabulary: Vec<String>,
        /// The named destination selectors, sorted.
        pub(super) dst_vocabulary: Vec<String>,
        /// `cell_is_fully_allowed` for every cell, in cell order.
        pub(super) full_cells: Vec<bool>,
        /// The first fully allowed cell, as (protocol, context).
        pub(super) first_full_cell: Option<(Protocol, Option<TrafficContext>)>,
        /// Per cell, in cell order, the decision of every abstract pair (each
        /// named source then `Fresh`, crossed with each named destination then
        /// `Fresh`). Only asked for in `deep` mode: the pairs are the
        /// expensive part, and `full_cells` already folds them.
        pub(super) pair_decisions: Option<Vec<Vec<Decision>>>,
    }

    fn answers(views: &[RuleView<'_>], cells: &[CoverageCell], deep: bool) -> Answers {
        let (v_src, v_dst) = side_vocabularies(views);
        let pair_decisions = deep.then(|| {
            let sources: Vec<AbsId<'_>> = v_src
                .iter()
                .map(|src| AbsId::Named(src))
                .chain(std::iter::once(AbsId::Fresh))
                .collect();
            let destinations: Vec<AbsId<'_>> = v_dst
                .iter()
                .map(|dst| AbsId::Named(dst))
                .chain(std::iter::once(AbsId::Fresh))
                .collect();
            cells
                .iter()
                .map(|cell| {
                    let analysis = cell_analysis(views, *cell);
                    sources
                        .iter()
                        .flat_map(|src| destinations.iter().map(move |dst| (*src, *dst)))
                        .map(|(src, dst)| coverage_decision(views, &analysis, *cell, src, dst))
                        .collect()
                })
                .collect()
        });
        Answers {
            src_vocabulary: v_src.iter().map(|src| (*src).to_owned()).collect(),
            dst_vocabulary: v_dst.iter().map(|dst| (*dst).to_owned()).collect(),
            full_cells: cells
                .iter()
                .map(|cell| cell_is_fully_allowed(views, *cell, &v_src, &v_dst))
                .collect(),
            first_full_cell: effective_allow_all_cell(views, cells)
                .map(|cell| (cell.protocol, cell.context)),
            pair_decisions,
        }
    }

    /// The shipped analyzer's answers for a plain policy.
    pub(super) fn answers_plain(rules: &[PolicyRule], deep: bool) -> Answers {
        answers(&plain_rule_views(rules), &plain_coverage_cells(), deep)
    }

    /// The shipped analyzer's answers for a contextual policy.
    pub(super) fn answers_contextual(rules: &[ContextualPolicyRule], deep: bool) -> Answers {
        answers(
            &contextual_rule_views(rules),
            &contextual_coverage_cells(),
            deep,
        )
    }

    /// `PolicySet::validate_safety` as the shipped analyzer gave it: the shape
    /// check first, then the shipped coverage refusal.
    pub(super) fn verdict_plain(rules: &[PolicyRule]) -> Result<(), PolicySafetyError> {
        if rules
            .iter()
            .any(|rule| super::is_allow_all_shape(&rule.src, &rule.dst, rule.action))
        {
            return Err(PolicySafetyError::UnsafeAllowAll);
        }
        refuse_effective_allow_all(&plain_rule_views(rules), &plain_coverage_cells())
    }

    /// `ContextualPolicySet::validate_safety` as the shipped analyzer gave it.
    pub(super) fn verdict_contextual(
        rules: &[ContextualPolicyRule],
    ) -> Result<(), PolicySafetyError> {
        if rules
            .iter()
            .any(|rule| super::is_allow_all_shape(&rule.src, &rule.dst, rule.action))
        {
            return Err(PolicySafetyError::UnsafeAllowAll);
        }
        refuse_effective_allow_all(&contextual_rule_views(rules), &contextual_coverage_cells())
    }
}

fn selector_matches(rule_value: &str, candidate: &str) -> bool {
    // POL-03: an empty selector is absent trust state, not a harmless literal, so
    // it must never match — in either position.
    //
    // Previously `selector_matches("*", "")` was true, so a request carrying an
    // empty identity was admitted by any wildcard rule. An empty *rule* field
    // likewise matched an empty request field. Now an empty candidate matches
    // nothing (evaluation falls through to the terminal `Decision::Deny`) and a
    // rule with an accidentally-empty selector is inert rather than dangerously
    // permissive.
    //
    // Note precisely what this does and does not do: the deny comes from *this*
    // function, not from the membership gate. `selector_membership_allowed` also
    // refuses an empty selector now (see there), but any future evaluator that
    // consults membership without routing through `selector_matches` would need
    // its own guard. No caller in this workspace emits an empty selector, so this
    // cannot false-reject a real request.
    // The `candidate` half is what actually closes the hole. The `rule_value` half
    // is currently REDUNDANT and no test can distinguish it: under equality
    // matching an empty rule value already fails (`"" != "*"` and `"" != <any real
    // identity>`), so the only case it decides is both-empty, which the candidate
    // half already covers. It is kept anyway so the invariant is stated locally
    // rather than depending on the matching semantics below — if this function ever
    // gains prefix or glob matching, an empty pattern could otherwise match
    // everything. Stated explicitly so nobody reads it as tested behaviour.
    if rule_value.is_empty() || candidate.is_empty() {
        return false;
    }
    rule_value == "*" || rule_value == candidate
}

fn context_matches(allowed_contexts: &[TrafficContext], candidate: TrafficContext) -> bool {
    if allowed_contexts.is_empty() {
        // An empty contexts list is the legacy "applies to all
        // dataplane contexts" form. It deliberately does NOT match
        // service-hosting contexts: a pre-D13 rule must never start
        // granting application-layer NAS/LLM access just because the
        // context taxonomy grew. Service access requires a rule that
        // names the service context explicitly (default-deny).
        return !candidate.is_service_context();
    }
    allowed_contexts.contains(&candidate)
}

fn membership_rule_allowed(
    src_selector: &str,
    dst_selector: &str,
    membership: &MembershipDirectory,
) -> bool {
    selector_membership_allowed(src_selector, membership)
        && selector_membership_allowed(dst_selector, membership)
}

fn membership_request_allowed(src: &str, dst: &str, membership: &MembershipDirectory) -> bool {
    selector_membership_allowed(src, membership) && selector_membership_allowed(dst, membership)
}

fn selector_membership_allowed(selector: &str, membership: &MembershipDirectory) -> bool {
    // POL-03: an empty selector is absent trust state — refuse it here too, so the
    // revocation gate does not depend on `selector_matches` having already
    // rejected it. Before POL-01 removed it, `selector_requires_membership("")`
    // returned false here and an empty identity passed the gate unexamined.
    if selector.is_empty() {
        return false;
    }
    // POL-01: an unrecognised selector is unresolvable trust state, not a
    // harmless literal. This match is exhaustive over `SelectorKind` on purpose:
    // adding a variant without deciding its membership semantics fails to
    // compile, so a future selector form cannot silently inherit an allow.
    let Some(kind) = parse_selector(selector) else {
        return false;
    };
    match kind {
        // Matches anything; there is no identity to resolve.
        SelectorKind::Wildcard => return true,
        // A literal network destination carries no membership. See
        // `SelectorKind::Cidr` — an explicitly enumerated allow, not a
        // fallthrough, and unchanged in behaviour from before this fix.
        SelectorKind::Cidr(_) => return true,
        SelectorKind::Node(_)
        | SelectorKind::User(_)
        | SelectorKind::Group(_)
        | SelectorKind::Tag(_) => {}
    }
    let Some(node_id) = selector_node_id(selector) else {
        let Some(members) = membership.selector_members(selector) else {
            return false;
        };
        return !members.is_empty()
            && members
                .iter()
                .all(|node_id| membership.node_status(node_id) == MembershipStatus::Active);
    };
    membership.node_status(node_id) == MembershipStatus::Active
}

fn selector_node_id(selector: &str) -> Option<&str> {
    match parse_selector(selector) {
        Some(SelectorKind::Node(id)) => Some(id),
        _ => None,
    }
}

/// Every selector form this engine recognises.
///
/// POL-01: the point of this enum is that the set is CLOSED. The previous design
/// asked "does this selector start with a known prefix?" and, on a miss, returned
/// `false` from the former `selector_requires_membership` helper — which
/// `selector_membership_allowed` read as "not an identity, therefore nothing to
/// check" and allowed. So an unrecognised string was reclassified as harmless
/// rather than as unresolvable trust state, and the revocation check never ran.
///
/// Confirmed consequences of that inversion, against the daemon's own shipped
/// default policy with `revoked-node` marked `Revoked`: `node:revoked-node` was
/// correctly denied, while `NODE:revoked-node`, `Node:revoked-node`,
/// `nodes:revoked-node`, `svc:revoked-node`, `" node:revoked-node"` (leading
/// space) and the bare `revoked-node` were all ALLOWED.
///
/// Now every selector must parse into one of these variants and anything else
/// denies. Each variant that permits without a membership lookup does so
/// EXPLICITLY, so the allow is enumerated rather than reached by fallthrough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorKind<'a> {
    /// `*` — matches anything. No identity to resolve.
    Wildcard,
    /// `node:<id>` — resolves to a single membership entry.
    Node(&'a str),
    /// `user:<name>` — resolves via the directory's selector members.
    User(&'a str),
    /// `group:<name>`.
    Group(&'a str),
    /// `tag:<name>`.
    Tag(&'a str),
    /// A literal network destination such as `192.168.1.0/24` or `100.64.0.2/32`.
    ///
    /// Not an identity, so no membership lookup applies — but it is a real and
    /// load-bearing selector form: LAN-route grants and exit-route intents pass
    /// `route.destination_cidr` / `request.cidr` straight through as `dst`.
    /// Recognising it explicitly is what lets the miss branch deny without
    /// breaking route authorization. Whether a literal CIDR *should* be
    /// authorizable without resolving a peer is a separate open question
    /// (POL-02); this change does not alter that behaviour, only stops it sharing
    /// a code path with an unrecognised string.
    Cidr(&'a str),
}

/// Parse a selector into its kind, or `None` if it conforms to no known form.
///
/// Deliberately strict, and deliberately NOT canonicalising:
///
/// - **Case-sensitive.** `NODE:x` is rejected rather than folded to `node:x`.
///   Folding would make a mis-cased selector start MATCHING, which widens what a
///   rule admits; rejecting keeps the failure direction closed.
/// - **No trimming.** `" node:x"` is rejected rather than trimmed. Trimming is
///   also a widening: it makes two distinct strings match.
/// - **A prefix with an empty body is malformed**, so `node:` cannot reach a
///   membership lookup with an empty id.
///
/// Note: this REPLACES the former `selector_requires_membership` helper rather
/// than sitting alongside it. That helper's whole contract was "false means no
/// membership check applies", which is the fail-open shape POL-01 is about, so
/// keeping it available would leave the defect one call site away from returning.
fn parse_selector(selector: &str) -> Option<SelectorKind<'_>> {
    if selector == "*" {
        return Some(SelectorKind::Wildcard);
    }
    if selector.is_empty() {
        return None;
    }
    if let Some(body) = selector.strip_prefix("node:") {
        return (!body.is_empty()).then_some(SelectorKind::Node(body));
    }
    if let Some(body) = selector.strip_prefix("user:") {
        return (!body.is_empty()).then_some(SelectorKind::User(body));
    }
    if let Some(body) = selector.strip_prefix("group:") {
        return (!body.is_empty()).then_some(SelectorKind::Group(body));
    }
    if let Some(body) = selector.strip_prefix("tag:") {
        return (!body.is_empty()).then_some(SelectorKind::Tag(body));
    }
    if selector_is_literal_cidr(selector) {
        return Some(SelectorKind::Cidr(selector));
    }
    None
}

/// Whether a selector is a syntactically valid literal CIDR.
///
/// Validated rather than sniffed for a `/`: "contains a slash" would simply move
/// the fail-open miss branch behind a cheaper test, which is the defect this
/// change exists to remove. The address must parse and the prefix length must be
/// in range for its family.
fn selector_is_literal_cidr(selector: &str) -> bool {
    let Some((address, prefix)) = selector.split_once('/') else {
        return false;
    };
    // Reject a redundantly-written prefix such as `/024`, so one network has one
    // spelling and any allowlist keyed on the text cannot be bypassed by
    // rewriting it.
    if prefix.len() > 1 && prefix.starts_with('0') {
        return false;
    }
    // A signed spelling (`/+24`) parses as the same network but reads as
    // different text — the same one-spelling bypass `/024` was rejected for.
    // Digits only; signs are never part of a canonical prefix.
    if !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix_len) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix_len <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix_len <= 128,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AccessRequest, ContextualAccessRequest, ContextualPolicyRule, ContextualPolicySet,
        Decision, LlmAccessScope, LlmScopePolicy, MembershipDirectory, MembershipStatus,
        PolicyRolloutController, PolicyRule, PolicySafetyError, PolicySet, Protocol, RolloutError,
        RuleAction, TrafficContext, selector_membership_allowed,
    };

    /// POL-01, verbatim from the review's confirmed exploit table.
    ///
    /// Each of these was ALLOWED against the daemon's shipped default policy with
    /// `revoked-node` marked `Revoked`, because the former
    /// `selector_requires_membership` helper returned false on a prefix miss and
    /// the caller read that as "nothing to check". Every one must now be denied.
    #[test]
    fn unrecognised_selectors_do_not_skip_the_revocation_check() {
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("revoked-node", MembershipStatus::Revoked);
        membership.set_node_status("active-node", MembershipStatus::Active);

        // The control: the correctly-spelled selector was already denied.
        assert!(
            !selector_membership_allowed("node:revoked-node", &membership),
            "the correctly-spelled revoked selector must deny"
        );

        for evasion in [
            // Case variants -- rejected rather than folded, since folding would
            // make a mis-cased selector start matching.
            "NODE:revoked-node",
            "Node:revoked-node",
            "nOdE:revoked-node",
            // Near-miss prefixes.
            "nodes:revoked-node",
            "svc:revoked-node",
            "node-revoked-node",
            "node.revoked-node",
            // Whitespace -- rejected rather than trimmed.
            " node:revoked-node",
            "node:revoked-node ",
            "\tnode:revoked-node",
            // No prefix at all: a bare id is not a selector.
            "revoked-node",
            // A prefix with no body cannot reach a membership lookup.
            "node:",
            "user:",
            "group:",
            "tag:",
            // Not a valid CIDR, so it must not be classified as one. Sniffing for
            // a `/` would simply relocate the fail-open branch.
            "node/revoked",
            "999.999.999.999/24",
            "192.168.1.0/33",
            "192.168.1.0/",
            "192.168.1.0/24extra",
            "::1/129",
            // A redundantly-written prefix: one network, one spelling.
            "192.168.1.0/024",
            // Signed prefixes parse to the same network but read as different
            // text — same spelling-bypass shape as `/024`.
            "192.168.1.0/+24",
            "192.168.1.0/-24",
        ] {
            assert!(
                !selector_membership_allowed(evasion, &membership),
                "an unrecognised selector must deny, not skip the revocation check: {evasion:?}"
            );
        }
    }

    /// The other direction: every selector form this workspace actually emits
    /// must still resolve, or the strict parser breaks real authorization.
    ///
    /// The literal-CIDR form is the one that makes this non-obvious. LAN-route
    /// grants and exit-route intents pass `route.destination_cidr` /
    /// `request.cidr` through as `dst`, so denying unrecognised selectors without
    /// recognising a CIDR would have failed route authorization closed.
    #[test]
    fn every_selector_form_in_use_still_resolves() {
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("active-node", MembershipStatus::Active);
        membership.set_selector_members("user:local", vec!["active-node".to_owned()]);
        membership.set_selector_members("group:family", vec!["active-node".to_owned()]);
        membership.set_selector_members("tag:servers", vec!["active-node".to_owned()]);

        for allowed in [
            "*",
            "node:active-node",
            "user:local",
            "group:family",
            "tag:servers",
            // Literal destinations, as emitted by the route paths.
            "192.168.1.0/24",
            "100.64.0.2/32",
            "0.0.0.0/0",
            "10.0.0.0/8",
            "fd00::/8",
            "::1/128",
        ] {
            assert!(
                selector_membership_allowed(allowed, &membership),
                "a selector form this workspace emits must still resolve: {allowed:?}"
            );
        }
    }

    /// POL-06: an empty membership directory DENIES; `is_populated()` is not a
    /// bypass. This is the behaviour the corrected doc comment on
    /// `MembershipDirectory::is_populated` describes, pinned so the removed
    /// fail-open cannot come back with the comment that used to advertise it.
    /// Post-gate empty-set terminal: with selectors that RESOLVE (bare-id
    /// directory keys matching the `node:` inner ids) the membership gate
    /// passes, so the deny must come from rule evaluation itself. Every
    /// earlier membership test registered `node:`-prefixed keys while its
    /// selectors resolved to bare ids, short-circuiting at the gate — this
    /// pin is the first to reach the terminal with an empty rule set.
    #[test]
    fn gate_passing_empty_set_still_denies_at_the_terminal() {
        let empty = PolicySet::default();
        assert!(empty.rules.is_empty());
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("a", MembershipStatus::Active);
        membership.set_node_status("b", MembershipStatus::Active);
        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            empty.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "an empty ACL denies even when the membership gate itself passes"
        );
    }

    /// Mirror of `gate_passing_empty_set_still_denies_at_the_terminal` for
    /// the contextual engine: resolvable selectors pass the gate, so the
    /// empty rule set itself must produce the terminal deny.
    #[test]
    fn contextual_gate_passing_empty_set_still_denies_at_the_terminal() {
        let empty = ContextualPolicySet::default();
        assert!(empty.rules.is_empty());
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("a", MembershipStatus::Active);
        membership.set_node_status("b", MembershipStatus::Active);
        let request = ContextualAccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };
        assert_eq!(
            empty.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "an empty contextual ACL denies even when the membership gate passes"
        );
    }

    #[test]
    fn an_empty_membership_directory_denies_rather_than_skipping_the_check() {
        let membership = MembershipDirectory::default();
        assert!(
            !membership.is_populated(),
            "the directory under test must be empty"
        );
        for selector in ["node:any-node", "user:local", "group:family", "tag:servers"] {
            assert!(
                !selector_membership_allowed(selector, &membership),
                "an empty directory must deny {selector:?}, not treat it as pre-membership"
            );
        }
        // The wildcard resolves no identity, so it is unaffected either way --
        // stated so the assertion above is not misread as "everything denies".
        assert!(selector_membership_allowed("*", &membership));
    }

    fn allow_all_rule(protocol: Protocol) -> ContextualPolicyRule {
        ContextualPolicyRule {
            src: "*".to_owned(),
            dst: "*".to_owned(),
            protocol,
            action: RuleAction::Allow,
            contexts: vec![TrafficContext::Mesh],
        }
    }

    /// POL-07 / RSA-0006: enumerating protocols was equivalent to allow-all and
    /// staged successfully, because the guard required `Protocol::Any`.
    #[test]
    fn protocol_enumeration_no_longer_evades_the_allow_all_guard() {
        for protocol in [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
            let mut controller = PolicyRolloutController::default();
            let policy = ContextualPolicySet {
                rules: vec![allow_all_rule(protocol)],
            };
            assert_eq!(
                controller.stage_revision("rev-1".to_owned(), policy),
                Err(RolloutError::UnsafeAllowAll),
                "a `*` -> `*` Allow must be refused for protocol {protocol:?}"
            );
        }

        // The original reported evasion: the three specific protocols together.
        let mut controller = PolicyRolloutController::default();
        let enumerated = ContextualPolicySet {
            rules: vec![
                allow_all_rule(Protocol::Tcp),
                allow_all_rule(Protocol::Udp),
                allow_all_rule(Protocol::Icmp),
            ],
        };
        assert_eq!(
            controller.stage_revision("rev-enum".to_owned(), enumerated),
            Err(RolloutError::UnsafeAllowAll)
        );
    }

    /// A rule that names a real selector on either side must still stage, or the
    /// guard blocks every usable policy.
    #[test]
    fn a_policy_naming_a_real_selector_still_stages() {
        let mut controller = PolicyRolloutController::default();
        let policy = ContextualPolicySet {
            rules: vec![
                ContextualPolicyRule {
                    src: "user:local".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Allow,
                    contexts: vec![TrafficContext::Mesh],
                },
                // A `*` -> `*` DENY is a tightening, not an allow-all.
                ContextualPolicyRule {
                    src: "*".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Deny,
                    contexts: vec![TrafficContext::Mesh],
                },
            ],
        };
        controller
            .stage_revision("rev-1".to_owned(), policy)
            .expect("a policy naming a real selector must stage");
    }

    fn narrow_policy(protocol: Protocol) -> ContextualPolicySet {
        ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "user:local".to_owned(),
                dst: "node:target".to_owned(),
                protocol,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        }
    }

    /// POL-08: re-staging an id silently redefined what rolling back to it meant.
    ///
    /// The confirmed sequence was stage `rev-1` (Tcp) -> promote -> re-stage
    /// `rev-1` (Udp) -> `rollback_to("rev-1")` -> Ok, with the content replaced.
    #[test]
    fn a_duplicate_revision_id_is_refused_rather_than_overwriting() {
        let mut controller = PolicyRolloutController::default();
        controller
            .stage_revision("rev-1".to_owned(), narrow_policy(Protocol::Tcp))
            .expect("first stage should succeed");
        controller.promote_canary().expect("promote should succeed");

        assert_eq!(
            controller.stage_revision("rev-1".to_owned(), narrow_policy(Protocol::Udp)),
            Err(RolloutError::DuplicateRevision),
            "one id must name one policy forever"
        );
        // And the refusal must not have disturbed the active revision or made the
        // re-staged id the canary again.
        assert_eq!(controller.active_revision(), Some("rev-1"));
        controller
            .rollback_to("rev-1")
            .expect("the original revision must still be the rollback target");
    }

    /// POL-09: `rollback_to` activated never-promoted revisions, skipping the
    /// runbook's canary-observation steps under a method name that reads as a
    /// safety action.
    #[test]
    fn rollback_refuses_a_revision_that_was_never_promoted() {
        let mut controller = PolicyRolloutController::default();
        controller
            .stage_revision("rev-evil".to_owned(), narrow_policy(Protocol::Tcp))
            .expect("stage should succeed");

        assert_eq!(
            controller.rollback_to("rev-evil"),
            Err(RolloutError::RevisionNeverPromoted),
            "a staged-but-never-observed revision must not be activatable via rollback"
        );
        assert_eq!(controller.active_revision(), None);

        // A typo stays distinguishable from a never-promoted revision.
        assert_eq!(
            controller.rollback_to("rev-typo"),
            Err(RolloutError::UnknownRevision)
        );

        // Once actually promoted, rollback to it works -- so this is a gate on
        // provenance, not a block on the feature.
        controller.promote_canary().expect("promote should succeed");
        controller
            .stage_revision("rev-2".to_owned(), narrow_policy(Protocol::Udp))
            .expect("stage should succeed");
        controller.promote_canary().expect("promote should succeed");
        assert_eq!(controller.active_revision(), Some("rev-2"));
        controller
            .rollback_to("rev-evil")
            .expect("a previously-promoted revision is a valid rollback target");
        assert_eq!(controller.active_revision(), Some("rev-evil"));
    }

    /// POL-12: `scope_for` has no specificity logic — the CALLER's selector order
    /// is the precedence. The pre-existing test passes because it happens to pass
    /// node-first, which reads as proof of tiering the code does not have.
    #[test]
    fn scope_for_precedence_comes_from_the_caller_order_not_from_specificity() {
        let node_scope = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned()]),
            ..LlmAccessScope::default()
        };
        let group_scope = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned(), "big-model".to_owned()]),
            ..LlmAccessScope::default()
        };
        let policy = LlmScopePolicy {
            entries: vec![
                ("group:family".to_owned(), group_scope.clone()),
                ("node:laptop-1".to_owned(), node_scope.clone()),
            ],
        };

        // Node-first: the narrow scope wins.
        assert_eq!(
            policy.scope_for(&["node:laptop-1".to_owned(), "group:family".to_owned()]),
            Some(&node_scope)
        );
        // Group-first, SAME table: the broad scope wins. If any tiering existed
        // this would still resolve the node scope. It does not, which is exactly
        // what the corrected doc comment now says.
        assert_eq!(
            policy.scope_for(&["group:family".to_owned(), "node:laptop-1".to_owned()]),
            Some(&group_scope),
            "a mis-ordered call silently resolves the BROADER scope -- the ordering \
             obligation is the caller's and is documented as such"
        );
    }

    #[test]
    fn policy_defaults_to_deny() {
        let set = PolicySet::default();
        let request = AccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
        };

        assert_eq!(set.evaluate(&request), Decision::Deny);
    }

    #[test]
    fn empty_policy_set_denies_every_request_shape() {
        // Core default-deny invariant, broader than
        // `policy_defaults_to_deny`: an EMPTY set denies EVERY
        // request shape — every protocol, both policy engines, and
        // even requests from fully-active membership. No rule means
        // no allow, ever.
        let empty = PolicySet::default();
        let empty_contextual = ContextualPolicySet::default();
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node-a", MembershipStatus::Active);
        membership.set_node_status("node-b", MembershipStatus::Active);

        for protocol in [Protocol::Tcp, Protocol::Udp, Protocol::Any] {
            let request = AccessRequest {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol,
            };
            assert_eq!(
                empty.evaluate(&request),
                Decision::Deny,
                "empty set must deny plain request ({protocol:?})"
            );
            assert_eq!(
                empty.evaluate_with_membership(&request, &membership),
                Decision::Deny,
                "empty set must deny active-membership request ({protocol:?})"
            );

            for context in [
                TrafficContext::Mesh,
                TrafficContext::SharedExit,
                TrafficContext::NasService,
            ] {
                let contextual = ContextualAccessRequest {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol,
                    context,
                };
                assert_eq!(
                    empty_contextual.evaluate(&contextual),
                    Decision::Deny,
                    "empty contextual set must deny ({protocol:?}, {context:?})"
                );
                assert_eq!(
                    empty_contextual.evaluate_with_membership(&contextual, &membership),
                    Decision::Deny,
                    "empty contextual set must deny with active membership \
                     ({protocol:?}, {context:?})"
                );
            }
        }
    }

    #[test]
    fn policy_respects_first_match() {
        let set = PolicySet {
            rules: vec![
                PolicyRule {
                    src: "group:family".to_owned(),
                    dst: "tag:servers".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                },
                PolicyRule {
                    src: "*".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Deny,
                },
            ],
        };

        let request = AccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
        };

        assert_eq!(set.evaluate(&request), Decision::Allow);
    }

    #[test]
    fn nonempty_policy_set_denies_request_matching_no_rule() {
        // Default-deny holds WITH rules present: every rule here is
        // an ALLOW, and none of them matches this request (wrong src,
        // wrong dst, wrong protocol) — so evaluation falls through
        // every rule and must still terminate in Deny.
        let set = PolicySet {
            rules: vec![
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                },
                PolicyRule {
                    src: "group:x".to_owned(),
                    dst: "tag:y".to_owned(),
                    protocol: Protocol::Udp,
                    action: RuleAction::Allow,
                },
            ],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node-a", MembershipStatus::Active);
        membership.set_node_status("node-c", MembershipStatus::Active);

        let off_src = AccessRequest {
            src: "node:c".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&off_src), Decision::Deny);
        assert_eq!(
            set.evaluate_with_membership(&off_src, &membership),
            Decision::Deny
        );

        let off_dst = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:z".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&off_dst), Decision::Deny);

        let off_protocol = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Udp,
        };
        assert_eq!(set.evaluate(&off_protocol), Decision::Deny);
    }

    #[test]
    fn deny_rule_wins_when_it_matches_first() {
        // First-match semantics are fail-safe only because a DENY
        // rule that matches the tuple terminates evaluation before
        // any later ALLOW for the SAME tuple can be reached. Both
        // engines must honour that ordering.
        let set = PolicySet {
            rules: vec![
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Deny,
                },
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                },
            ],
        };
        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&request), Decision::Deny);
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node-a", MembershipStatus::Active);
        membership.set_node_status("node-b", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny
        );

        let contextual_set = ContextualPolicySet {
            rules: vec![
                ContextualPolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Deny,
                    contexts: vec![TrafficContext::Mesh],
                },
                ContextualPolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                    contexts: vec![TrafficContext::Mesh],
                },
            ],
        };
        let contextual_request = ContextualAccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };
        assert_eq!(contextual_set.evaluate(&contextual_request), Decision::Deny);
    }

    #[test]
    fn absent_or_unknown_tag_requests_are_denied_even_against_wildcard() {
        // POL-03, evaluator level: an EMPTY identity in either
        // position is absent trust state and matches NOTHING — not
        // even a wildcard ALLOW rule. An unknown tag simply matches
        // no rule. Both must fall through to terminal Deny.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "*".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node:a", MembershipStatus::Active);
        membership.set_node_status("tag:servers", MembershipStatus::Active);

        let empty_src = AccessRequest {
            src: String::new(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&empty_src), Decision::Deny);
        assert_eq!(
            set.evaluate_with_membership(&empty_src, &membership),
            Decision::Deny
        );

        let empty_dst = AccessRequest {
            src: "node:a".to_owned(),
            dst: String::new(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&empty_dst), Decision::Deny);

        // A malformed empty-body tag ("tag:") is NOT the empty-string
        // case: the raw engine's equality matching lets a wildcard
        // match it, and rejecting malformed selector FORMS is the
        // membership gate's job — so pin the denial there.
        let empty_body_tag = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate_with_membership(&empty_body_tag, &membership),
            Decision::Deny,
            "the membership gate must reject the malformed 'tag:' form"
        );

        let unknown_tag = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:never-provisioned".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate_with_membership(&unknown_tag, &membership),
            Decision::Deny
        );
    }

    #[test]
    fn single_tag_allow_admits_matching_tag_and_denies_others() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:web".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };

        let web_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:web".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&web_request),
            Decision::Allow,
            "a request tagged 'web' must be allowed by the tag rule"
        );

        let db_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:db".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&db_request),
            Decision::Deny,
            "a request tagged 'db' matches no allow rule and must be denied"
        );
    }

    #[test]
    fn tcp_only_tag_rule_denies_udp_requests_for_same_tag() {
        // Protocol-specific enforcement: the rule grants ONLY TCP for
        // tag:web. A UDP request for the same tag misses the protocol
        // filter, matches no rule, and must be denied.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:web".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let tcp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:web".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&tcp_request), Decision::Allow);

        let udp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:web".to_owned(),
            protocol: Protocol::Udp,
        };
        assert_eq!(
            set.evaluate(&udp_request),
            Decision::Deny,
            "the TCP-only rule must not admit UDP traffic for tag:web"
        );
    }

    #[test]
    fn icmp_allow_rule_does_not_admit_tcp_to_same_destination() {
        // Protocol isolation: an ICMP-only allow rule must not leak
        // into TCP. The TCP request misses the protocol filter,
        // matches nothing, and falls through to terminal Deny.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "tag:web".to_owned(),
                protocol: Protocol::Icmp,
                action: RuleAction::Allow,
            }],
        };

        let icmp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:web".to_owned(),
            protocol: Protocol::Icmp,
        };
        assert_eq!(set.evaluate(&icmp_request), Decision::Allow);

        let tcp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:web".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&tcp_request),
            Decision::Deny,
            "an ICMP-only rule must not admit TCP traffic to the same destination"
        );
    }

    #[test]
    fn allow_rule_for_source_x_denies_request_from_source_y() {
        // Default-deny for unmatched sources: the ONLY allow rule is
        // scoped to node:x. A request from node:y hits no rule and
        // must be denied even though the destination matches.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:x".to_owned(),
                dst: "tag:data".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let from_y = AccessRequest {
            src: "node:y".to_owned(),
            dst: "tag:data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&from_y),
            Decision::Deny,
            "a source with no matching rule must be denied"
        );

        // Control: the granted source itself is admitted.
        let from_x = AccessRequest {
            src: "node:x".to_owned(),
            dst: "tag:data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&from_x), Decision::Allow);
    }

    #[test]
    fn empty_set_denies_representative_request() {
        // Default-deny: no rules means no allows, ever.
        let empty = PolicySet::default();
        assert!(empty.rules.is_empty());
        let request = AccessRequest {
            src: "node:laptop".to_owned(),
            dst: "tag:nas".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(empty.evaluate(&request), Decision::Deny);
    }

    #[test]
    fn icmp_request_on_empty_acl_denies() {
        // Default-deny must also hold for ICMP — the one protocol
        // shape the broader empty-set sweep omits. An empty ACL
        // allows nothing, for any protocol, ever.
        let empty = PolicySet::default();
        assert!(empty.rules.is_empty());
        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:nas".to_owned(),
            protocol: Protocol::Icmp,
        };
        assert_eq!(empty.evaluate(&request), Decision::Deny);

        // Same shape through the membership-aware path: even a fully
        // active directory must not let an empty ACL allow ICMP.
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node-a", MembershipStatus::Active);
        membership.set_node_status("node-b", MembershipStatus::Active);
        assert_eq!(
            empty.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "empty ACL denies ICMP even with fully-active membership"
        );
    }

    #[test]
    fn icmp_only_tag_rule_denies_udp_requests_for_same_tag() {
        // Protocol isolation (ICMP variant): the rule grants ONLY
        // ICMP for tag:a. A UDP request for the same tag misses the
        // protocol filter, matches nothing, and must be denied.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:a".to_owned(),
                protocol: Protocol::Icmp,
                action: RuleAction::Allow,
            }],
        };

        let icmp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Icmp,
        };
        assert_eq!(set.evaluate(&icmp_request), Decision::Allow);

        let udp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Udp,
        };
        assert_eq!(
            set.evaluate(&udp_request),
            Decision::Deny,
            "the ICMP-only rule must not admit UDP traffic for tag:a"
        );
    }

    #[test]
    fn composite_selector_never_partially_matches_a_rule() {
        // Real semantics pinned: a request carries EXACTLY ONE src
        // and ONE dst selector, matched by full-string equality.
        // There is no multi-tag/any-tag-match mode, so a composite
        // destination string containing an allowed tag must NOT
        // partially match the rule — it matches nothing and denies.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:a".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };

        // Control: exact selector match admits.
        let exact = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&exact), Decision::Allow);

        // Composite strings never partially match.
        let mut composite = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:a,tag:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&composite),
            Decision::Deny,
            "a composite selector must not partially match 'tag:a'"
        );

        composite.dst = "tag:ab".to_owned();
        assert_eq!(set.evaluate(&composite), Decision::Deny);
    }

    #[test]
    fn single_explicit_deny_rule_denies_matching_request() {
        // Explicit deny holds: a lone DENY rule for a tuple denies
        // the matching request — and, being the only rule, also
        // everything else (fall-through default-deny).
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "tag:secret".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Deny,
            }],
        };

        let matching = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:secret".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&matching), Decision::Deny);

        // Non-matching requests still deny via default-deny.
        let other = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:public".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&other), Decision::Deny);
    }

    #[test]
    fn policy_with_no_rules_denies() {
        let set = PolicySet { rules: vec![] };
        let request = AccessRequest {
            src: "node:n".to_owned(),
            dst: "tag:t".to_owned(),
            protocol: Protocol::Udp,
        };
        assert_eq!(set.evaluate(&request), Decision::Deny);
    }

    #[test]
    fn adding_a_rule_does_not_allow_requests_it_does_not_match() {
        // Growing a policy never widens it beyond its rules: before
        // the rule, everything denies. After adding an allow rule for
        // tag:a, a request for tag:b must STILL deny — the new rule
        // authorizes exactly its own tuple and nothing else.
        let mut set = PolicySet { rules: vec![] };
        let request_b = AccessRequest {
            src: "node:n".to_owned(),
            dst: "tag:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&request_b), Decision::Deny);

        set.rules.push(PolicyRule {
            src: "node:n".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Tcp,
            action: RuleAction::Allow,
        });
        assert_eq!(
            set.evaluate(&request_b),
            Decision::Deny,
            "adding a rule for tag:a must not allow tag:b"
        );

        // The added rule authorizes exactly its own tuple.
        let request_a = AccessRequest {
            src: "node:n".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&request_a), Decision::Allow);
    }

    #[test]
    fn independent_sets_from_same_rules_decide_identically() {
        // Determinism: evaluation is a pure function of (rules,
        // request) — no hidden per-instance state. Two independently
        // built sets from the SAME rule list must decide every
        // request identically.
        let build = || PolicySet {
            rules: vec![
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "tag:open".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                },
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "tag:vault".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Deny,
                },
            ],
        };
        let set_1 = build();
        let set_2 = build();

        let cases = [
            ("node:a", "tag:open", Protocol::Tcp, Decision::Allow),
            ("node:a", "tag:vault", Protocol::Udp, Decision::Deny),
            ("node:b", "tag:open", Protocol::Tcp, Decision::Deny),
            ("node:b", "tag:vault", Protocol::Tcp, Decision::Deny),
        ];
        for (src, dst, protocol, expected) in cases {
            let request = AccessRequest {
                src: src.to_owned(),
                dst: dst.to_owned(),
                protocol,
            };
            let d1 = set_1.evaluate(&request);
            let d2 = set_2.evaluate(&request);
            assert_eq!(d1, d2, "{src:?}→{dst:?} must decide identically");
            assert_eq!(
                d1, expected,
                "{src:?}→{dst:?} must match the pinned decision"
            );
        }
    }

    #[test]
    fn tcp_scoped_rule_does_not_match_udp_request_same_tag_and_dst() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "tag:api".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let tcp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:api".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&tcp_request), Decision::Allow);

        let udp_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:api".to_owned(),
            protocol: Protocol::Udp,
        };
        assert_eq!(
            set.evaluate(&udp_request),
            Decision::Deny,
            "the TCP-scoped rule must not match a UDP request for the same tag+dst"
        );
    }

    #[test]
    fn tcp_allow_rule_for_tag_a_denies_icmp_request_for_tag_a() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:a".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let tcp_request = AccessRequest {
            src: "node:n".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&tcp_request), Decision::Allow);

        let icmp_request = AccessRequest {
            src: "node:n".to_owned(),
            dst: "tag:a".to_owned(),
            protocol: Protocol::Icmp,
        };
        assert_eq!(
            set.evaluate(&icmp_request),
            Decision::Deny,
            "the TCP-only rule must not admit ICMP traffic for tag:a"
        );
    }

    #[test]
    fn two_allow_rules_admit_a_and_b_and_deny_c() {
        let set = PolicySet {
            rules: vec![
                PolicyRule {
                    src: "*".to_owned(),
                    dst: "tag:a".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Allow,
                },
                PolicyRule {
                    src: "*".to_owned(),
                    dst: "tag:b".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Allow,
                },
            ],
        };

        let mk = |dst: &str| AccessRequest {
            src: "node:n".to_owned(),
            dst: dst.to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&mk("tag:a")), Decision::Allow);
        assert_eq!(set.evaluate(&mk("tag:b")), Decision::Allow);
        assert_eq!(
            set.evaluate(&mk("tag:c")),
            Decision::Deny,
            "tag:c is unlisted and must be denied"
        );
    }

    #[test]
    fn cidr_rule_matches_only_its_literal_string_not_contained_addresses() {
        // Pinned real semantics: PolicySet selectors are exact-string
        // matches. A CIDR-form destination ("10.0.0.0/8") is an
        // opaque literal here — it does NOT do address containment,
        // so "10.1.2.3" matches nothing and denies. (CIDR recognition
        // lives in the membership GATE, where a Cidr selector means
        // "explicitly enumerated, no membership lookup" — see
        // SelectorKind::Cidr.) The rule admits only requests whose
        // dst is the literal CIDR string itself.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "10.0.0.0/8".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };

        let contained_address = AccessRequest {
            src: "node:a".to_owned(),
            dst: "10.1.2.3".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&contained_address),
            Decision::Deny,
            "the engine has no CIDR containment: '10.1.2.3' must not match '10.0.0.0/8'"
        );

        let outside_address = AccessRequest {
            src: "node:a".to_owned(),
            dst: "192.168.0.1".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&outside_address), Decision::Deny);

        // Control: the literal CIDR string itself matches.
        let literal = AccessRequest {
            src: "node:a".to_owned(),
            dst: "10.0.0.0/8".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&literal), Decision::Allow);
    }

    #[test]
    fn endpoint_string_with_port_443_does_not_match_port_8443() {
        // This engine has NO port dimension: selectors are opaque
        // strings matched by full equality. Pinned here via
        // port-bearing endpoint strings: a rule naming ":443"
        // admits exactly that string and must not match an ":8443"
        // variant — no prefix/range/substring widening exists.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "svc:web.example:443".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let p443 = AccessRequest {
            src: "node:a".to_owned(),
            dst: "svc:web.example:443".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&p443), Decision::Allow);

        let p8443 = AccessRequest {
            src: "node:a".to_owned(),
            dst: "svc:web.example:8443".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&p8443),
            Decision::Deny,
            "the ':443' rule must not admit the ':8443' endpoint"
        );
    }

    #[test]
    fn source_tag_scoped_rule_denies_request_from_other_source_tag() {
        // Source isolation with TAG-form selectors: a rule scoped to
        // src "tag:team-a" admits only requests FROM that source;
        // "tag:team-b" matches no rule and denies.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "tag:team-a".to_owned(),
                dst: "tag:data".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let from_a = AccessRequest {
            src: "tag:team-a".to_owned(),
            dst: "tag:data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&from_a), Decision::Allow);

        let from_b = AccessRequest {
            src: "tag:team-b".to_owned(),
            dst: "tag:data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&from_b),
            Decision::Deny,
            "a different source tag must not match the team-a rule"
        );
    }

    #[test]
    fn cidr_dst_needs_no_dst_membership_but_src_still_gated() {
        // Adversarial edge of the CIDR pin, corrected after probing:
        // SelectorKind::Cidr exempts ONLY THE DESTINATION side from
        // membership lookup ("explicitly enumerated network, no
        // identity"). The SOURCE is still gated normally:
        //   - empty directory  -> src unresolvable -> DENY (fail closed)
        //   - src node Active  -> admitted despite no dst membership
        //   - src node Revoked -> DENIED
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "10.0.0.0/8".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };
        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "10.0.0.0/8".to_owned(),
            protocol: Protocol::Tcp,
        };

        let empty_directory = MembershipDirectory::default();
        assert_eq!(
            set.evaluate_with_membership(&request, &empty_directory),
            Decision::Deny,
            "an unresolvable source must deny even toward a CIDR destination"
        );

        let mut active = MembershipDirectory::default();
        // DOCUMENTED CONVENTION (probed empirically): a `node:X`
        // selector is resolved against the DIRECTORY KEY X — the
        // `node:` prefix is stripped by selector_node_id before
        // lookup. Callers must therefore register membership under
        // the bare node id.
        active.set_node_status("a", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &active),
            Decision::Allow,
            "an active source is admitted; the CIDR dst needs no dst membership"
        );

        let mut revoked = MembershipDirectory::default();
        revoked.set_node_status("a", MembershipStatus::Revoked);
        assert_eq!(
            set.evaluate_with_membership(&request, &revoked),
            Decision::Deny,
            "a revoked source must be denied even toward a CIDR destination"
        );
    }

    #[test]
    fn partially_revoked_tag_denies_even_when_some_members_are_active() {
        // ALL-members semantics: a tag whose member list contains ANY
        // non-Active node is unresolvable trust state — the whole tag
        // denies. One good node plus one revoked node must NOT admit.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:servers".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let mut membership = MembershipDirectory::default();
        // Request source must itself be an active member (bare-id key
        // convention — see the CIDR gate test).
        membership.set_node_status("client", MembershipStatus::Active);
        membership.set_node_status("node-good", MembershipStatus::Active);
        membership.set_node_status("node-revoked", MembershipStatus::Revoked);
        membership.set_selector_members(
            "tag:servers",
            vec!["node-good".to_owned(), "node-revoked".to_owned()],
        );

        let request = AccessRequest {
            src: "node:client".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "a tag with any revoked member must deny"
        );

        // Control: same tag with BOTH members active admits.
        let mut healthy = MembershipDirectory::default();
        healthy.set_node_status("client", MembershipStatus::Active);
        healthy.set_node_status("node-good", MembershipStatus::Active);
        healthy.set_node_status("node-revoked", MembershipStatus::Active);
        healthy.set_selector_members(
            "tag:servers",
            vec!["node-good".to_owned(), "node-revoked".to_owned()],
        );
        assert_eq!(
            set.evaluate_with_membership(&request, &healthy),
            Decision::Allow
        );
    }

    #[test]
    fn evaluate_with_membership_falls_through_to_terminal_default_deny_when_no_rule_matches() {
        // Terminal default-deny pin: the membership gate ADMITS the
        // request (both endpoints Active) and a rule IS present whose
        // selectors resolve cleanly against the directory — yet nothing
        // matches the request tuple. The only correct outcome is the
        // fall-through Decision::Deny at the end of
        // evaluate_with_membership; flipping it to Allow must fail
        // this test.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:other-servers".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        let mut membership = MembershipDirectory::default();
        // Bare-id key convention (see the CIDR gate test above).
        membership.set_node_status("a", MembershipStatus::Active);
        membership.set_node_status("b", MembershipStatus::Active);
        // The rule's dst tag resolves to an ACTIVE member, so the rule
        // passes its OWN membership gate too — the deny below comes
        // purely from selector non-match, not a trust-state skip.
        membership.set_node_status("member-of-other-tag", MembershipStatus::Active);
        membership
            .set_selector_members("tag:other-servers", vec!["member-of-other-tag".to_owned()]);

        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "an admitted request matched by no rule must fall through to the terminal default-deny"
        );
    }

    #[test]
    fn removing_a_tag_from_the_acl_revokes_previously_allowed_requests() {
        // Revocation takes effect with no stale allow: while
        // tag:ephemeral has an active member, the request admits.
        // Once the ACL entry is REMOVED (empty member list), the
        // same request must deny — removal cannot leave a stale
        // authorization behind.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:ephemeral".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };
        let request = AccessRequest {
            src: "node:client".to_owned(),
            dst: "tag:ephemeral".to_owned(),
            protocol: Protocol::Tcp,
        };

        let mut membership = MembershipDirectory::default();
        membership.set_node_status("client", MembershipStatus::Active);
        membership.set_node_status("node-x", MembershipStatus::Active);
        membership.set_selector_members("tag:ephemeral", vec!["node-x".to_owned()]);
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Allow
        );

        // Remove the ACL entry: overwrite with an empty member list.
        membership.set_selector_members("tag:ephemeral", Vec::<String>::new());
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "a removed ACL entry must revoke previously allowed access"
        );
    }

    #[test]
    fn contextual_engine_revokes_on_acl_removal_like_the_plain_engine() {
        // Cross-engine consistency: ACL removal must revoke in BOTH
        // evaluators. The contextual rule names Mesh explicitly so
        // the only variable across the two phases is the membership
        // entry itself.
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "*".to_owned(),
                dst: "tag:ephemeral".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        let request = AccessRequest {
            src: "node:client".to_owned(),
            dst: "tag:ephemeral".to_owned(),
            protocol: Protocol::Tcp,
        };
        let contextual_request = ContextualAccessRequest {
            src: "node:client".to_owned(),
            dst: "tag:ephemeral".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };

        let mut membership = MembershipDirectory::default();
        membership.set_node_status("client", MembershipStatus::Active);
        membership.set_node_status("node-x", MembershipStatus::Active);
        membership.set_selector_members("tag:ephemeral", vec!["node-x".to_owned()]);

        let plain_set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "tag:ephemeral".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };

        // Phase 1: ACL present — both engines admit.
        assert_eq!(
            plain_set.evaluate_with_membership(&request, &membership),
            Decision::Allow
        );
        assert_eq!(
            set.evaluate_with_membership(&contextual_request, &membership),
            Decision::Allow
        );

        // Phase 2: ACL entry removed — both engines must deny.
        membership.set_selector_members("tag:ephemeral", Vec::<String>::new());
        assert_eq!(
            plain_set.evaluate_with_membership(&request, &membership),
            Decision::Deny
        );
        assert_eq!(
            set.evaluate_with_membership(&contextual_request, &membership),
            Decision::Deny,
            "the contextual engine must revoke on ACL removal like the plain engine"
        );
    }

    #[test]
    fn contextual_policy_defaults_to_deny_in_shared_contexts() {
        let set = ContextualPolicySet::default();
        let request = ContextualAccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::SharedExit,
        };
        assert_eq!(set.evaluate(&request), Decision::Deny);
    }

    #[test]
    fn protocol_filter_is_preserved_for_shared_exit_context() {
        let set = ContextualPolicySet {
            rules: vec![
                ContextualPolicyRule {
                    src: "group:family".to_owned(),
                    dst: "tag:servers".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                    contexts: vec![TrafficContext::SharedExit],
                },
                ContextualPolicyRule {
                    src: "*".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Deny,
                    contexts: vec![
                        TrafficContext::Mesh,
                        TrafficContext::SharedSubnetRouter,
                        TrafficContext::SharedExit,
                    ],
                },
            ],
        };

        let tcp_request = ContextualAccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::SharedExit,
        };
        let udp_request = ContextualAccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Udp,
            context: TrafficContext::SharedExit,
        };

        assert_eq!(set.evaluate(&tcp_request), Decision::Allow);
        assert_eq!(set.evaluate(&udp_request), Decision::Deny);
    }

    #[test]
    fn contextual_policy_does_not_widen_between_shared_router_and_exit() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "group:family".to_owned(),
                dst: "tag:servers".to_owned(),
                protocol: Protocol::Icmp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::SharedSubnetRouter],
            }],
        };

        let router_request = ContextualAccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Icmp,
            context: TrafficContext::SharedSubnetRouter,
        };
        let exit_request = ContextualAccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Icmp,
            context: TrafficContext::SharedExit,
        };

        assert_eq!(set.evaluate(&router_request), Decision::Allow);
        assert_eq!(set.evaluate(&exit_request), Decision::Deny);
    }

    #[test]
    fn rollout_controller_rejects_allow_all_and_supports_rollback() {
        let mut controller = PolicyRolloutController::default();

        let invalid_policy = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "*".to_owned(),
                dst: "*".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![
                    TrafficContext::Mesh,
                    TrafficContext::SharedSubnetRouter,
                    TrafficContext::SharedExit,
                ],
            }],
        };
        let rejected_result = controller.stage_revision("rev-blocked".to_owned(), invalid_policy);
        assert_eq!(rejected_result.err(), Some(RolloutError::UnsafeAllowAll));

        let safe_policy_v1 = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "group:family".to_owned(),
                dst: "tag:servers".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        controller
            .stage_revision("rev-1".to_owned(), safe_policy_v1)
            .expect("safe revision should stage");
        controller.promote_canary().expect("canary should promote");
        assert_eq!(controller.active_revision(), Some("rev-1"));

        let safe_policy_v2 = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "group:family".to_owned(),
                dst: "tag:servers".to_owned(),
                protocol: Protocol::Udp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        controller
            .stage_revision("rev-2".to_owned(), safe_policy_v2)
            .expect("second safe revision should stage");
        controller.promote_canary().expect("canary should promote");
        assert_eq!(controller.active_revision(), Some("rev-2"));

        controller
            .rollback_to("rev-1")
            .expect("rollback should target known revision");
        assert_eq!(controller.active_revision(), Some("rev-1"));
    }

    #[test]
    fn membership_aware_contextual_policy_denies_revoked_and_unknown_nodes() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "user:local".to_owned(),
                dst: "node:node-exit".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::SharedExit],
            }],
        };

        let request = ContextualAccessRequest {
            src: "user:local".to_owned(),
            dst: "node:node-exit".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::SharedExit,
        };

        let unknown_membership = MembershipDirectory::default();
        assert_eq!(
            set.evaluate_with_membership(&request, &unknown_membership),
            Decision::Deny
        );

        let mut revoked_membership = MembershipDirectory::default();
        revoked_membership.set_node_status("local-operator", MembershipStatus::Active);
        revoked_membership.set_node_status("node-exit", MembershipStatus::Revoked);
        revoked_membership.set_selector_members("user:local", ["local-operator"]);
        assert_eq!(
            set.evaluate_with_membership(&request, &revoked_membership),
            Decision::Deny
        );

        let mut active_membership = MembershipDirectory::default();
        active_membership.set_node_status("local-operator", MembershipStatus::Active);
        active_membership.set_node_status("node-exit", MembershipStatus::Active);
        active_membership.set_selector_members("user:local", ["local-operator"]);
        assert_eq!(
            set.evaluate_with_membership(&request, &active_membership),
            Decision::Allow
        );
    }

    #[test]
    fn membership_aware_policy_preserves_protocol_filters() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "user:local".to_owned(),
                dst: "node:node-a".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("local-operator", MembershipStatus::Active);
        membership.set_node_status("node-a", MembershipStatus::Active);
        membership.set_selector_members("user:local", ["local-operator"]);

        let tcp = ContextualAccessRequest {
            src: "user:local".to_owned(),
            dst: "node:node-a".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };
        let udp = ContextualAccessRequest {
            src: "user:local".to_owned(),
            dst: "node:node-a".to_owned(),
            protocol: Protocol::Udp,
            context: TrafficContext::Mesh,
        };

        assert_eq!(
            set.evaluate_with_membership(&tcp, &membership),
            Decision::Allow
        );
        assert_eq!(
            set.evaluate_with_membership(&udp, &membership),
            Decision::Deny
        );
    }

    #[test]
    fn membership_aware_policy_denies_node_selectors_when_directory_empty() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:node-a".to_owned(),
                dst: "node:node-b".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };
        let request = AccessRequest {
            src: "node:node-a".to_owned(),
            dst: "node:node-b".to_owned(),
            protocol: Protocol::Tcp,
        };
        let membership = MembershipDirectory::default();

        assert!(!membership.is_populated());
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny
        );
    }

    #[test]
    fn wildcard_rule_does_not_bypass_revoked_node_request_membership() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "*".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };
        let request = AccessRequest {
            src: "node:revoked-node".to_owned(),
            dst: "node:active-node".to_owned(),
            protocol: Protocol::Tcp,
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("revoked-node", MembershipStatus::Revoked);
        membership.set_node_status("active-node", MembershipStatus::Active);

        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny
        );
    }

    #[test]
    fn non_node_selectors_require_membership_resolution() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "group:family".to_owned(),
                dst: "tag:servers".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };
        let request = AccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
        };

        let mut unresolved = MembershipDirectory::default();
        unresolved.set_node_status("node-a", MembershipStatus::Active);
        unresolved.set_node_status("node-server", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &unresolved),
            Decision::Deny,
            "unmapped non-node selectors must fail closed"
        );

        let mut with_revoked_member = MembershipDirectory::default();
        with_revoked_member.set_node_status("node-a", MembershipStatus::Revoked);
        with_revoked_member.set_node_status("node-server", MembershipStatus::Active);
        with_revoked_member.set_selector_members("group:family", ["node-a"]);
        with_revoked_member.set_selector_members("tag:servers", ["node-server"]);
        assert_eq!(
            set.evaluate_with_membership(&request, &with_revoked_member),
            Decision::Deny,
            "revoked selector member must deny the grouped allow rule"
        );

        let mut active = MembershipDirectory::default();
        active.set_node_status("node-a", MembershipStatus::Active);
        active.set_node_status("node-server", MembershipStatus::Active);
        active.set_selector_members("group:family", ["node-a"]);
        active.set_selector_members("tag:servers", ["node-server"]);
        assert_eq!(
            set.evaluate_with_membership(&request, &active),
            Decision::Allow
        );
    }

    #[test]
    fn literal_route_destinations_do_not_require_membership_resolution() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "user:local".to_owned(),
                dst: "*".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        let request = ContextualAccessRequest {
            src: "user:local".to_owned(),
            dst: "100.64.0.2/32".to_owned(),
            protocol: Protocol::Any,
            context: TrafficContext::Mesh,
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("local-operator", MembershipStatus::Active);
        membership.set_selector_members("user:local", ["local-operator"]);

        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Allow
        );
    }

    /// M5: A revoked node's traffic must be denied even when a permissive ACL
    /// rule would otherwise allow it (revocation check runs before rule eval).
    #[test]
    fn test_revoked_node_acl_denied_before_rule_evaluation() {
        // Wildcard allow-all rule — most permissive possible
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "*".to_owned(),
                dst: "node:revoked-node".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        let request = ContextualAccessRequest {
            src: "user:alice".to_owned(),
            dst: "node:revoked-node".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };

        let mut membership = MembershipDirectory::default();
        membership.set_node_status("revoked-node", MembershipStatus::Revoked);

        // Must deny despite the permissive rule
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "revoked node must be denied even with a permissive allow rule"
        );
    }

    /// D13.b E2: an empty policy set denies service-context access
    /// (the engine's `Decision::Deny` default covers the service
    /// contexts exactly like the dataplane contexts).
    #[test]
    fn service_contexts_default_to_deny_on_empty_policy() {
        let set = ContextualPolicySet::default();
        for context in [TrafficContext::NasService, TrafficContext::LlmService] {
            let request = ContextualAccessRequest {
                src: "node:laptop-1".to_owned(),
                dst: "node:service-host".to_owned(),
                protocol: Protocol::Tcp,
                context,
            };
            assert_eq!(
                set.evaluate(&request),
                Decision::Deny,
                "empty policy must deny {context:?}"
            );
        }
    }

    /// D13.b E2: an explicit (peer → NasService) allow grants exactly
    /// that peer and exactly that service — a different peer stays
    /// denied, and the same peer stays denied for `LlmService`
    /// (no cross-service widening).
    #[test]
    fn service_allow_is_scoped_to_peer_and_service() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "node:laptop-1".to_owned(),
                dst: "node:nas-host".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::NasService],
            }],
        };

        let allowed_peer = ContextualAccessRequest {
            src: "node:laptop-1".to_owned(),
            dst: "node:nas-host".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::NasService,
        };
        let other_peer = ContextualAccessRequest {
            src: "node:laptop-2".to_owned(),
            ..allowed_peer.clone()
        };
        let other_service = ContextualAccessRequest {
            context: TrafficContext::LlmService,
            ..allowed_peer.clone()
        };

        assert_eq!(set.evaluate(&allowed_peer), Decision::Allow);
        assert_eq!(
            set.evaluate(&other_peer),
            Decision::Deny,
            "allow for laptop-1 must not leak to laptop-2"
        );
        assert_eq!(
            set.evaluate(&other_service),
            Decision::Deny,
            "NasService allow must not widen to LlmService"
        );
    }

    /// D13.b hazard pin: a rule with an EMPTY `contexts` list is the
    /// legacy "all dataplane contexts" form. It matches
    /// Mesh/SharedSubnetRouter/SharedExit but deliberately does NOT
    /// match the service contexts — a pre-D13 wildcard-context rule
    /// must never silently start granting NAS/LLM application access
    /// (see `context_matches`).
    #[test]
    fn empty_contexts_rule_matches_dataplane_but_never_service_contexts() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "group:family".to_owned(),
                dst: "tag:servers".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![],
            }],
        };

        let request_in = |context| ContextualAccessRequest {
            src: "group:family".to_owned(),
            dst: "tag:servers".to_owned(),
            protocol: Protocol::Tcp,
            context,
        };

        for dataplane_context in [
            TrafficContext::Mesh,
            TrafficContext::SharedSubnetRouter,
            TrafficContext::SharedExit,
        ] {
            assert_eq!(
                set.evaluate(&request_in(dataplane_context)),
                Decision::Allow,
                "legacy empty-contexts rule must keep matching {dataplane_context:?}"
            );
        }
        for service_context in [TrafficContext::NasService, TrafficContext::LlmService] {
            assert_eq!(
                set.evaluate(&request_in(service_context)),
                Decision::Deny,
                "legacy empty-contexts rule must never match {service_context:?}"
            );
        }
    }

    /// D13.b E2: the membership gate runs for service contexts too —
    /// a revoked or unknown `node:*` selector is denied even when a
    /// permissive allow rule names the service context.
    #[test]
    fn service_context_membership_gate_denies_revoked_and_unknown_peers() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "*".to_owned(),
                dst: "node:nas-host".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::NasService],
            }],
        };
        let request = ContextualAccessRequest {
            src: "node:peer-1".to_owned(),
            dst: "node:nas-host".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::NasService,
        };

        let mut revoked_membership = MembershipDirectory::default();
        revoked_membership.set_node_status("peer-1", MembershipStatus::Revoked);
        revoked_membership.set_node_status("nas-host", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &revoked_membership),
            Decision::Deny,
            "revoked peer must be denied service access despite the allow rule"
        );

        let mut unknown_membership = MembershipDirectory::default();
        unknown_membership.set_node_status("nas-host", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &unknown_membership),
            Decision::Deny,
            "unknown peer must be denied service access despite the allow rule"
        );

        let mut active_membership = MembershipDirectory::default();
        active_membership.set_node_status("peer-1", MembershipStatus::Active);
        active_membership.set_node_status("nas-host", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &active_membership),
            Decision::Allow,
            "active peer proceeds to rule evaluation"
        );
    }

    #[test]
    fn is_service_context_truth_table() {
        assert!(!TrafficContext::Mesh.is_service_context());
        assert!(!TrafficContext::SharedSubnetRouter.is_service_context());
        assert!(!TrafficContext::SharedExit.is_service_context());
        assert!(TrafficContext::NasService.is_service_context());
        assert!(TrafficContext::LlmService.is_service_context());
    }

    /// D13.b: scope model-restriction truth table — deny-on-absent.
    /// `Default` (a bare selector line) denies every model; the
    /// explicit `unrestricted` marker permits any model;
    /// `Some(list)` permits only the listed models, and
    /// `Some(empty)` permits none.
    #[test]
    fn llm_access_scope_permits_model_truth_table() {
        let deny_all = LlmAccessScope::default();
        assert!(!deny_all.unrestricted);
        assert!(
            !deny_all.permits_model("any-model"),
            "deny-on-absent: a scope with no model list and no marker denies"
        );

        let marker = LlmAccessScope::unrestricted();
        assert!(marker.permits_model("any-model"));
        assert!(marker.permits_model("another-model"));

        let listed = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned(), "code-model".to_owned()]),
            ..LlmAccessScope::default()
        };
        assert!(listed.permits_model("small-model"));
        assert!(listed.permits_model("code-model"));
        assert!(!listed.permits_model("big-model"));

        let none_allowed = LlmAccessScope {
            allowed_models: Some(vec![]),
            ..LlmAccessScope::default()
        };
        assert!(
            !none_allowed.permits_model("small-model"),
            "an explicit empty model list must deny every model"
        );
    }

    /// Deny-on-absent: the explicit `unrestricted` marker is the only
    /// full-access scope, and the mid-stream narrowing check treats
    /// losing the marker, dropping a model, or lowering a limit as a
    /// narrowing (sever), while an equal-or-wider scope is not one.
    #[test]
    fn llm_access_scope_unrestricted_marker_and_narrowing_detection() {
        let marker = LlmAccessScope::unrestricted();
        assert!(marker.is_at_least_as_permissive_as(&marker));
        // Losing the marker is a narrowing, whatever replaces it.
        assert!(
            !LlmAccessScope::default().is_at_least_as_permissive_as(&marker),
            "replacing `unrestricted` with any scoped scope must count as a narrowing"
        );
        let scoped = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned()]),
            max_tokens_per_window: Some(100),
            max_requests_per_minute: Some(5),
            unrestricted: false,
        };
        // Equal scope is not a narrowing.
        assert!(scoped.is_at_least_as_permissive_as(&scoped));
        // Widening is not a narrowing.
        let wider = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned(), "big-model".to_owned()]),
            max_tokens_per_window: Some(200),
            max_requests_per_minute: Some(10),
            unrestricted: false,
        };
        assert!(wider.is_at_least_as_permissive_as(&scoped));
        // Dropping a model, lowering a quota, or lowering the rate
        // each narrow on their own axis.
        let fewer_models = LlmAccessScope {
            allowed_models: Some(vec![]),
            ..scoped.clone()
        };
        assert!(!fewer_models.is_at_least_as_permissive_as(&scoped));
        let lower_quota = LlmAccessScope {
            max_tokens_per_window: Some(99),
            ..scoped.clone()
        };
        assert!(!lower_quota.is_at_least_as_permissive_as(&scoped));
        let lower_rate = LlmAccessScope {
            max_requests_per_minute: Some(4),
            ..scoped.clone()
        };
        assert!(!lower_rate.is_at_least_as_permissive_as(&scoped));
        // Dropping a limit altogether removes a ceiling: wider, not
        // narrower, on that axis.
        let no_limits = LlmAccessScope {
            max_tokens_per_window: None,
            max_requests_per_minute: None,
            ..scoped.clone()
        };
        assert!(no_limits.is_at_least_as_permissive_as(&scoped));
        // A deny-all baseline is trivially matched by anything
        // equally scoped (no model grant to lose).
        let deny_all = LlmAccessScope::default();
        assert!(deny_all.is_at_least_as_permissive_as(&deny_all));
    }

    /// D13.b: scope lookup follows the peer's selector specificity —
    /// the FIRST selector in `peer_selectors` that has an entry wins
    /// (node beats group because the caller lists node first), and a
    /// peer with no entry keeps the unrestricted grant (`None`).
    #[test]
    fn llm_scope_policy_scope_for_prefers_most_specific_selector() {
        let node_scope = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned()]),
            ..LlmAccessScope::default()
        };
        let group_scope = LlmAccessScope {
            allowed_models: Some(vec!["small-model".to_owned(), "big-model".to_owned()]),
            ..LlmAccessScope::default()
        };
        let policy = LlmScopePolicy {
            entries: vec![
                ("group:family".to_owned(), group_scope.clone()),
                ("node:laptop-1".to_owned(), node_scope.clone()),
            ],
        };

        let node_selectors = vec!["node:laptop-1".to_owned(), "group:family".to_owned()];
        assert_eq!(
            policy.scope_for(&node_selectors),
            Some(&node_scope),
            "node entry must win even though the group entry is listed first"
        );

        let group_only_selectors = vec!["node:laptop-2".to_owned(), "group:family".to_owned()];
        assert_eq!(policy.scope_for(&group_only_selectors), Some(&group_scope));

        let unmatched_selectors = vec!["node:laptop-3".to_owned(), "group:guests".to_owned()];
        assert_eq!(
            policy.scope_for(&unmatched_selectors),
            None,
            "no entry resolves to None, which the gateway denies (deny-on-absent)"
        );
    }

    /// M5: An active node's traffic proceeds to rule evaluation normally.
    #[test]
    fn test_active_node_acl_proceeds_to_rule_evaluation() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "user:alice".to_owned(),
                dst: "node:active-node".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        let request = ContextualAccessRequest {
            src: "user:alice".to_owned(),
            dst: "node:active-node".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };

        let mut membership = MembershipDirectory::default();
        membership.set_node_status("alice-node", MembershipStatus::Active);
        membership.set_node_status("active-node", MembershipStatus::Active);
        membership.set_selector_members("user:alice", ["alice-node"]);

        // Active node — rule evaluation runs and the allow rule fires
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Allow,
            "active node must proceed to rule evaluation"
        );
    }

    /// POL-03: an empty identity must never be admitted.
    ///
    /// Pre-fix `selector_matches("*", "")` was true and
    /// the former `selector_requires_membership("")` was false, so a request carrying an empty
    /// src or dst skipped the revocation gate entirely and was then admitted by any
    /// wildcard allow rule — a fail-open on absent trust state, which
    /// `CLAUDE.md` §10.4 explicitly forbids ("empty/missing/malformed → deny").
    #[test]
    fn empty_identity_is_never_allowed_pol03() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "*".to_owned(),
                dst: "*".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };

        for (src, dst, label) in [
            ("", "node:b", "empty src"),
            ("node:a", "", "empty dst"),
            ("", "", "both empty"),
        ] {
            let request = AccessRequest {
                src: src.to_owned(),
                dst: dst.to_owned(),
                protocol: Protocol::Tcp,
            };
            assert_eq!(
                set.evaluate(&request),
                Decision::Deny,
                "{label} must be denied even under a wildcard allow rule"
            );

            // And with the membership gate engaged, for the same reason.
            let mut membership = MembershipDirectory::default();
            membership.set_node_status("a", MembershipStatus::Active);
            membership.set_node_status("b", MembershipStatus::Active);
            assert_eq!(
                set.evaluate_with_membership(&request, &membership),
                Decision::Deny,
                "{label} must be denied on the membership-aware path too"
            );
        }
    }

    /// The rule-side half of the empty-selector guard is behaviourally
    /// redundant under equality matching (documented at the function), so no
    /// behavioral test can distinguish its removal. Source-grep pins it the
    /// way CRY-11 pins the seed wipe: if matching ever gains glob/prefix
    /// semantics, this guard becomes load-bearing and must still be present.
    #[test]
    fn selector_matches_keeps_its_local_empty_guard() {
        let body = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"))
            .expect("policy source readable");
        let start = body
            .find("fn selector_matches(")
            .expect("selector_matches must exist");
        let window = &body[start..(start + 4_000).min(body.len())];
        assert!(
            window.contains("if rule_value.is_empty() || candidate.is_empty() {"),
            "selector_matches must keep its local both-sides-empty guard"
        );
        let guard = window
            .find("if rule_value.is_empty() || candidate.is_empty() {")
            .expect("guard present");
        let closing = window[guard..]
            .find("return false;")
            .expect("guard must return false");
        // The false return must be INSIDE the guard, not after it.
        assert!(
            guard + closing < guard + 120,
            "the empty guard must return false directly"
        );
    }

    /// Per-variant classification pin for `is_service_context`: the
    /// three dataplane contexts are NOT service contexts and both
    /// D13 hosting contexts ARE. Pins the predicate directly so an
    /// inversion or missed variant is caught at the classifier, not
    /// only through downstream rule matching.
    #[test]
    fn is_service_context_classifies_every_variant() {
        assert!(!TrafficContext::Mesh.is_service_context());
        assert!(!TrafficContext::SharedSubnetRouter.is_service_context());
        assert!(!TrafficContext::SharedExit.is_service_context());
        assert!(TrafficContext::NasService.is_service_context());
        assert!(TrafficContext::LlmService.is_service_context());
    }

    /// POL-03: a rule whose selector is accidentally empty must be inert, not
    /// dangerously permissive — it must not match an empty request field.
    #[test]
    fn empty_rule_selector_matches_nothing_pol03() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: String::new(),
                dst: String::new(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            }],
        };

        // Both-empty: covered by either half of the guard.
        assert_eq!(
            set.evaluate(&AccessRequest {
                src: String::new(),
                dst: String::new(),
                protocol: Protocol::Tcp,
            }),
            Decision::Deny,
            "an empty rule selector must not match an empty request field"
        );

        // Empty RULE against a NON-empty request. Note this does NOT pin the
        // rule-side guard: an empty rule value fails equality anyway, so a
        // candidate-only guard passes this too (verified by mutation). It is kept
        // as a behavioural assertion of the outcome, not as coverage of that
        // branch — see `selector_matches` for why the branch is retained.
        assert_eq!(
            set.evaluate(&AccessRequest {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol: Protocol::Tcp,
            }),
            Decision::Deny,
            "an empty rule selector must not match a real identity"
        );
    }

    /// POL-03: the membership gate must independently refuse an empty selector.
    ///
    /// Tested directly because no public path reaches it without
    /// `selector_matches` having already rejected the request — the guard exists so
    /// that a future evaluator which consults membership on its own cannot
    /// reintroduce the fail-open. Removing it left every other test green.
    #[test]
    fn membership_gate_refuses_an_empty_selector_pol03() {
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("a", MembershipStatus::Active);
        assert!(
            !selector_membership_allowed("", &membership),
            "an empty selector is absent trust state and must not pass the gate"
        );
        // A wildcard still passes, so the guard has not broken the normal path.
        assert!(selector_membership_allowed("*", &membership));
    }

    #[test]
    fn selector_matching_is_case_sensitive_in_the_evaluator() {
        // Fail-closed on case folding: a rule scoped to lowercase
        // `node:a` must NOT admit a request whose selector differs
        // only by case (`NODE:A`). Case-folding would widen what a
        // rule matches; mismatch means no-match means deny.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "tag:data".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node:a", MembershipStatus::Active);

        let control = AccessRequest {
            src: "node:a".to_owned(),
            dst: "tag:data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&control), Decision::Allow);

        let upper_src = AccessRequest {
            src: "NODE:A".to_owned(),
            dst: "tag:data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate(&upper_src),
            Decision::Deny,
            "case-folded source must not match the lowercase rule"
        );
        assert_eq!(
            set.evaluate_with_membership(&upper_src, &membership),
            Decision::Deny
        );

        let mixed_dst = AccessRequest {
            src: "node:a".to_owned(),
            dst: "TAG:Data".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(set.evaluate(&mixed_dst), Decision::Deny);
    }

    #[test]
    fn revoked_destination_denied_in_gated_plain_evaluation() {
        // Revocation takes effect on the DESTINATION side: an allow
        // rule matching both src and dst is overridden when the dst
        // node has been revoked in the membership directory. The
        // active-pair control proves the rule itself is valid.
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };
        let mut membership = MembershipDirectory::default();
        // Bare-id key convention: selectors are stripped to their id
        // before the status lookup.
        membership.set_node_status("a", MembershipStatus::Active);
        membership.set_node_status("b", MembershipStatus::Revoked);

        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            set.evaluate_with_membership(&request, &membership),
            Decision::Deny,
            "a revoked destination must deny even with a matching allow rule"
        );

        // Control: same rule with both nodes active admits.
        let mut healthy = MembershipDirectory::default();
        healthy.set_node_status("a", MembershipStatus::Active);
        healthy.set_node_status("b", MembershipStatus::Active);
        assert_eq!(
            set.evaluate_with_membership(&request, &healthy),
            Decision::Allow
        );
    }

    /// Precedence edge: `PolicySet`/`ContextualPolicySet` are FIRST-MATCH
    /// engines — rule ORDER decides, rule SPECIFICITY does not. A broad
    /// wildcard ALLOW placed before a narrower DENY for the same tuple
    /// admits the traffic; the narrower deny later in the list never gets
    /// to speak. Reversing the order denies.
    //
    // NOTE: the Allow verdict here is the engine's documented by-design
    // first-match semantics (see `policy_respects_first_match`), not a
    // fail-open: the operator ordering contract is that deny rules must be
    // listed before the broader allows they are meant to constrain. This
    // test pins that contract so a future change to specificity-based
    // resolution cannot happen silently.
    #[test]
    fn first_match_ordering_outranks_specificity_in_both_engines() {
        // Plain engine: wildcard Allow FIRST, specific Deny SECOND.
        let allow_first = PolicySet {
            rules: vec![
                PolicyRule {
                    src: "*".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Allow,
                },
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Deny,
                },
            ],
        };
        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            allow_first.evaluate(&request),
            Decision::Allow,
            "the first matching rule decides; the later narrower deny is shadowed"
        );

        // Same rules, deny listed first: deny wins.
        let deny_first = PolicySet {
            rules: allow_first.rules.iter().rev().cloned().collect(),
        };
        assert_eq!(deny_first.evaluate(&request), Decision::Deny);

        // Contextual engine: same ordering precedence.
        let contextual_allow_first = ContextualPolicySet {
            rules: vec![
                ContextualPolicyRule {
                    src: "*".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Allow,
                    contexts: vec![TrafficContext::Mesh],
                },
                ContextualPolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Deny,
                    contexts: vec![TrafficContext::Mesh],
                },
            ],
        };
        let contextual_request = ContextualAccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::Mesh,
        };
        assert_eq!(
            contextual_allow_first.evaluate(&contextual_request),
            Decision::Allow,
            "contextual engine is also first-match, not most-specific-match"
        );
        let contextual_deny_first = ContextualPolicySet {
            rules: contextual_allow_first.rules.iter().rev().cloned().collect(),
        };
        assert_eq!(
            contextual_deny_first.evaluate(&contextual_request),
            Decision::Deny
        );
    }

    /// Default-deny edge: a request carrying `Protocol::Any` is NEVER
    /// admitted by a protocol-scoped ALLOW rule, even with an exact
    /// selector match — `rule.protocol != Any && rule.protocol !=
    /// request.protocol` fails the protocol gate for both sides. An
    /// under-specified request cannot ride a narrow allow.
    #[test]
    fn any_protocol_request_is_never_admitted_by_a_protocol_scoped_allow_rule() {
        let set = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("node-a", MembershipStatus::Active);
        membership.set_node_status("node-b", MembershipStatus::Active);

        let underspecified = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Any,
        };
        assert_eq!(
            set.evaluate(&underspecified),
            Decision::Deny,
            "an Any-protocol request must not match a Tcp-only allow rule"
        );
        assert_eq!(
            set.evaluate_with_membership(&underspecified, &membership),
            Decision::Deny,
            "the protocol gate must hold under the membership engine too"
        );

        // Same edge in the contextual engine.
        let contextual_set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::Mesh],
            }],
        };
        let contextual_request = ContextualAccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Any,
            context: TrafficContext::Mesh,
        };
        assert_eq!(
            contextual_set.evaluate(&contextual_request),
            Decision::Deny,
            "an Any-protocol request must not match a Tcp-only contextual allow"
        );
    }

    /// Precedence edge: a protocol-scoped DENY rule does not shadow a
    /// request carrying `Protocol::Any` — exact protocol matching means
    /// the deny is skipped and a later protocol-unrestricted allow
    /// decides.
    //
    // NOTE: the Allow verdict is the engine's documented exact-match
    // protocol semantics, not a fail-open: the deny rule only ever applied
    // to Tcp, and the request is not provably Tcp. Pinning the actual
    // behaviour so the interaction between protocol scoping and
    // first-match ordering cannot drift silently.
    #[test]
    fn protocol_scoped_deny_rule_does_not_shadow_an_any_protocol_request() {
        let set = PolicySet {
            rules: vec![
                PolicyRule {
                    src: "node:a".to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Deny,
                },
                PolicyRule {
                    src: "*".to_owned(),
                    dst: "*".to_owned(),
                    protocol: Protocol::Any,
                    action: RuleAction::Allow,
                },
            ],
        };
        let any_protocol_request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Any,
        };
        assert_eq!(
            set.evaluate(&any_protocol_request),
            Decision::Allow,
            "the Tcp-scoped deny must not match an Any-protocol request; \
             the unrestricted allow that follows decides"
        );

        // Control: the same Tcp request IS stopped by the scoped deny.
        let tcp_request = AccessRequest {
            protocol: Protocol::Tcp,
            ..any_protocol_request.clone()
        };
        assert_eq!(set.evaluate(&tcp_request), Decision::Deny);
    }

    /// Default-deny edge: a rule whose selector is MALFORMED — a `node:`
    /// prefix with an empty body, or a non-canonical casing an operator
    /// mistyped — is INERT. The plain engine's equality match never
    /// fires, and the membership engine's gate refuses to resolve the
    /// selector, so the rule is skipped entirely instead of widening.
    #[test]
    fn malformed_rule_selectors_are_inert_in_both_engines() {
        let malformed_variants = ["node:", "NODE:a", " svc:a"];
        for selector in malformed_variants {
            let set = PolicySet {
                rules: vec![PolicyRule {
                    src: selector.to_owned(),
                    dst: "node:b".to_owned(),
                    protocol: Protocol::Tcp,
                    action: RuleAction::Allow,
                }],
            };
            let mut membership = MembershipDirectory::default();
            membership.set_node_status("node-a", MembershipStatus::Active);
            membership.set_node_status("node-b", MembershipStatus::Active);

            let request = AccessRequest {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol: Protocol::Tcp,
            };
            assert_eq!(
                set.evaluate(&request),
                Decision::Deny,
                "malformed rule selector {selector:?} must never match a real identity"
            );
            assert_eq!(
                set.evaluate_with_membership(&request, &membership),
                Decision::Deny,
                "the membership gate must skip a rule with unresolvable selector {selector:?} \
                 even for a fully-active pair"
            );
        }

        // Control: the canonical spelling of the same grant works.
        let canonical = PolicySet {
            rules: vec![PolicyRule {
                src: "node:a".to_owned(),
                dst: "node:b".to_owned(),
                protocol: Protocol::Tcp,
                action: RuleAction::Allow,
            }],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("a", MembershipStatus::Active);
        membership.set_node_status("b", MembershipStatus::Active);
        let request = AccessRequest {
            src: "node:a".to_owned(),
            dst: "node:b".to_owned(),
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            canonical.evaluate_with_membership(&request, &membership),
            Decision::Allow,
            "the canonical selector must still resolve, proving the deny is selector-specific"
        );
    }

    /// Default-deny edge: a rule that names exactly one context admits
    /// ONLY that context. Every OTHER `TrafficContext` variant — the two
    /// dataplane contexts it does not list, and BOTH service-hosting
    /// contexts — stays denied, in the plain and membership engines.
    #[test]
    fn unlisted_context_variants_stay_denied_when_rule_names_one_context() {
        let set = ContextualPolicySet {
            rules: vec![ContextualPolicyRule {
                src: "*".to_owned(),
                dst: "node:host".to_owned(),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
                contexts: vec![TrafficContext::SharedExit],
            }],
        };
        let mut membership = MembershipDirectory::default();
        membership.set_node_status("host", MembershipStatus::Active);
        membership.set_node_status("peer", MembershipStatus::Active);

        for context in [
            TrafficContext::Mesh,
            TrafficContext::SharedSubnetRouter,
            TrafficContext::NasService,
            TrafficContext::LlmService,
        ] {
            let request = ContextualAccessRequest {
                src: "node:peer".to_owned(),
                dst: "node:host".to_owned(),
                protocol: Protocol::Tcp,
                context,
            };
            assert_eq!(
                set.evaluate(&request),
                Decision::Deny,
                "{context:?} is not listed by the rule and must stay denied"
            );
            assert_eq!(
                set.evaluate_with_membership(&request, &membership),
                Decision::Deny,
                "{context:?} must stay denied under the membership engine too"
            );
        }

        // Control: the listed context is admitted for the active pair.
        let listed = ContextualAccessRequest {
            src: "node:peer".to_owned(),
            dst: "node:host".to_owned(),
            protocol: Protocol::Tcp,
            context: TrafficContext::SharedExit,
        };
        assert_eq!(set.evaluate(&listed), Decision::Allow);
        assert_eq!(
            set.evaluate_with_membership(&listed, &membership),
            Decision::Allow
        );
    }

    // ── RN-28 (X48 first half): direct-ingestion allow-all guard ──────────

    fn plain_rule(src: &str, dst: &str, protocol: Protocol, action: RuleAction) -> PolicyRule {
        PolicyRule {
            src: src.to_owned(),
            dst: dst.to_owned(),
            protocol,
            action,
        }
    }

    fn contextual_rule(
        src: &str,
        dst: &str,
        protocol: Protocol,
        action: RuleAction,
        contexts: Vec<TrafficContext>,
    ) -> ContextualPolicyRule {
        ContextualPolicyRule {
            src: src.to_owned(),
            dst: dst.to_owned(),
            protocol,
            action,
            contexts,
        }
    }

    #[test]
    fn rn28_plain_validate_safety_refuses_every_allow_all_shape() {
        let shapes = [
            vec![plain_rule("*", "*", Protocol::Any, RuleAction::Allow)],
            vec![plain_rule("*", "*", Protocol::Tcp, RuleAction::Allow)],
            vec![plain_rule("*", "*", Protocol::Icmp, RuleAction::Allow)],
            // Behind a carve-out Deny: still allow-all for everyone else.
            vec![
                plain_rule("node:a", "*", Protocol::Any, RuleAction::Deny),
                plain_rule("*", "*", Protocol::Any, RuleAction::Allow),
            ],
            // Behind a `*`/`*` Deny: refused too. The guard is a shape rule,
            // not a reachability analysis; an operator never needs this rule.
            vec![
                plain_rule("*", "*", Protocol::Any, RuleAction::Deny),
                plain_rule("*", "*", Protocol::Any, RuleAction::Allow),
            ],
        ];
        for rules in shapes {
            let policy = PolicySet {
                rules: rules.clone(),
            };
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAll),
                "must refuse {rules:?}"
            );
        }
    }

    #[test]
    fn rn28_plain_validate_safety_accepts_narrow_and_literal_selectors() {
        let accepted = [
            Vec::new(),
            vec![plain_rule(
                "node:a",
                "node:b",
                Protocol::Any,
                RuleAction::Allow,
            )],
            vec![plain_rule(
                "user:local",
                "*",
                Protocol::Any,
                RuleAction::Allow,
            )],
            vec![plain_rule("*", "*", Protocol::Any, RuleAction::Deny)],
            // Only the exact spelling `*` is the everything-selector.
            vec![plain_rule("**", "*", Protocol::Any, RuleAction::Allow)],
            vec![plain_rule(" *", "*", Protocol::Any, RuleAction::Allow)],
            vec![plain_rule("node:*", "*", Protocol::Any, RuleAction::Allow)],
        ];
        for rules in accepted {
            let policy = PolicySet {
                rules: rules.clone(),
            };
            assert_eq!(policy.validate_safety(), Ok(()), "must accept {rules:?}");
        }
    }

    #[test]
    fn rn28_contextual_validate_safety_refuses_allow_all_in_every_context() {
        let contexts = [
            Vec::new(),
            vec![TrafficContext::Mesh],
            vec![TrafficContext::SharedExit],
            vec![TrafficContext::NasService],
            vec![TrafficContext::LlmService],
        ];
        for context in contexts {
            for protocol in [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
                let policy = ContextualPolicySet {
                    rules: vec![contextual_rule(
                        "*",
                        "*",
                        protocol,
                        RuleAction::Allow,
                        context.clone(),
                    )],
                };
                assert_eq!(
                    policy.validate_safety(),
                    Err(PolicySafetyError::UnsafeAllowAll),
                    "must refuse */* Allow {protocol:?} in {context:?}"
                );
            }
        }
    }

    #[test]
    fn rn28_contextual_validate_safety_accepts_the_daemon_local_policy_shape() {
        let policy = ContextualPolicySet {
            rules: vec![contextual_rule(
                "user:local",
                "*",
                Protocol::Any,
                RuleAction::Allow,
                vec![TrafficContext::Mesh, TrafficContext::SharedExit],
            )],
        };
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    #[test]
    fn rn28_rollout_and_direct_ingestion_agree() {
        let refused = ContextualPolicySet {
            rules: vec![
                contextual_rule("node:a", "*", Protocol::Any, RuleAction::Deny, Vec::new()),
                contextual_rule("*", "*", Protocol::Udp, RuleAction::Allow, Vec::new()),
            ],
        };
        let accepted = ContextualPolicySet {
            rules: vec![contextual_rule(
                "node:a",
                "node:b",
                Protocol::Any,
                RuleAction::Allow,
                Vec::new(),
            )],
        };
        assert_eq!(
            refused.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAll)
        );
        assert_eq!(
            super::validate_policy_safety(&refused),
            Err(RolloutError::UnsafeAllowAll)
        );
        assert_eq!(accepted.validate_safety(), Ok(()));
        assert_eq!(super::validate_policy_safety(&accepted), Ok(()));
    }

    #[test]
    fn rn28_policy_safety_error_names_allow_all() {
        let text = PolicySafetyError::UnsafeAllowAll.to_string();
        assert!(text.contains("allow-all"), "{text}");
    }

    /// RN-28 review LOW-3: an allow-all in FIRST position is refused like one
    /// behind a carve-out: the guard looks at every rule, not at the tail.
    /// MUTANT: inspect only the last rule.
    #[test]
    fn rn28_plain_validate_safety_refuses_an_allow_all_in_first_position() {
        let shapes = [
            vec![
                plain_rule("*", "*", Protocol::Any, RuleAction::Allow),
                plain_rule("node:a", "node:b", Protocol::Any, RuleAction::Deny),
            ],
            vec![
                plain_rule("*", "*", Protocol::Tcp, RuleAction::Allow),
                plain_rule("node:a", "*", Protocol::Any, RuleAction::Allow),
                plain_rule("*", "*", Protocol::Any, RuleAction::Deny),
            ],
        ];
        for rules in shapes {
            let policy = PolicySet {
                rules: rules.clone(),
            };
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAll),
                "must refuse {rules:?}"
            );
        }
    }

    /// RN-28 review LOW-3: a `*` to `*` Deny is not an allow-all, in any
    /// context or protocol, alone or beside a narrow Allow in either order:
    /// the guard must keep accepting it (a default-deny line is a legitimate
    /// rule). MUTANT: the contextual guard ignores the action.
    #[test]
    fn rn28_contextual_validate_safety_accepts_a_deny_all_in_every_context() {
        let contexts = [
            Vec::new(),
            vec![TrafficContext::Mesh],
            vec![TrafficContext::SharedExit],
            vec![TrafficContext::NasService],
            vec![TrafficContext::LlmService],
        ];
        for context in contexts {
            for protocol in [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
                let deny_all =
                    || contextual_rule("*", "*", protocol, RuleAction::Deny, context.clone());
                let narrow_allow = || {
                    contextual_rule(
                        "node:a",
                        "node:b",
                        Protocol::Any,
                        RuleAction::Allow,
                        context.clone(),
                    )
                };
                for rules in [
                    vec![deny_all()],
                    vec![narrow_allow(), deny_all()],
                    vec![deny_all(), narrow_allow()],
                ] {
                    let policy = ContextualPolicySet {
                        rules: rules.clone(),
                    };
                    assert_eq!(
                        policy.validate_safety(),
                        Ok(()),
                        "must accept */* Deny {protocol:?} in {context:?}: {rules:?}"
                    );
                }
            }
        }
    }

    // ── RN-28 (second half): effective allow-all coverage ─────────────────

    /// T-POS-1: one named selector opposite a wildcard is a scope the
    /// operator chose. Pins the >= 2 threshold.
    /// MUTANT: `cell_analysis` exhausts on a single selector.
    #[test]
    fn rn28_coverage_accepts_single_named_selector_opposite_wildcard() {
        for rules in [
            vec![plain_rule(
                "*",
                "group:family",
                Protocol::Any,
                RuleAction::Allow,
            )],
            vec![plain_rule(
                "user:local",
                "*",
                Protocol::Any,
                RuleAction::Allow,
            )],
        ] {
            let policy = PolicySet {
                rules: rules.clone(),
            };
            assert_eq!(policy.validate_safety(), Ok(()), "must accept {rules:?}");
        }
    }

    /// T-UNION-DST: the finding's direct-load case. Two named destinations
    /// opposite a wildcard union to "everyone to everywhere".
    /// MUTANT: `PolicySet::validate_safety` runs the shape check only.
    #[test]
    fn rn28_coverage_refuses_dst_enumeration_opposite_wildcard() {
        let policy = PolicySet {
            rules: vec![
                plain_rule("*", "group:a", Protocol::Any, RuleAction::Allow),
                plain_rule("*", "group:b", Protocol::Any, RuleAction::Allow),
            ],
        };
        assert_eq!(
            policy.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
    }

    // Shared helpers, batteries and generators for the coverage tests.

    use std::collections::BTreeSet;

    type PlainBattery = Vec<Vec<PolicyRule>>;
    type ContextualBattery = Vec<Vec<ContextualPolicyRule>>;

    const RN28_SELECTORS: [&str; 13] = [
        "*",
        "node:a",
        "node:b",
        "group:g1",
        "group:g2",
        "tag:t",
        "",
        "NODE:a",
        "10.0.0.0/8",
        "**",
        " *",
        "NODE:A",
        "10.1.2.3",
    ];
    const RN28_PROTOCOLS: [Protocol; 4] =
        [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Icmp];
    const RN28_ACTIONS: [RuleAction; 2] = [RuleAction::Allow, RuleAction::Deny];
    /// A union-prone selector pool: every second generated policy draws from
    /// it, so the generated sets contain refused policies, not only safe ones.
    const RN28_UNION_SELECTORS: [&str; 6] = ["*", "*", "node:a", "", "group:g1", "**"];
    /// The fresh sentinels of the property tests. They are not in the selector
    /// pool, so no generated policy can name them (T-FRESH pins it).
    const RN28_FRESH_SRC: &str = "node:rn28-fresh-src";
    const RN28_FRESH_DST: &str = "node:rn28-fresh-dst";

    fn rn28_allow(src: &str, dst: &str, protocol: Protocol) -> PolicyRule {
        plain_rule(src, dst, protocol, RuleAction::Allow)
    }

    fn rn28_contextual_allow(
        src: &str,
        dst: &str,
        protocol: Protocol,
        contexts: Vec<TrafficContext>,
    ) -> ContextualPolicyRule {
        contextual_rule(src, dst, protocol, RuleAction::Allow, contexts)
    }

    fn rn28_plain_set(rules: Vec<PolicyRule>) -> PolicySet {
        PolicySet { rules }
    }

    fn rn28_contextual_set(rules: Vec<ContextualPolicyRule>) -> ContextualPolicySet {
        ContextualPolicySet { rules }
    }

    /// Plain rule lists that union to an effective allow-all.
    fn rn28_plain_union_battery() -> PlainBattery {
        let mut battery: PlainBattery = vec![
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:b", Protocol::Any),
                rn28_allow("*", "group:a", Protocol::Any),
            ],
            vec![
                rn28_allow("node:a", "*", Protocol::Any),
                rn28_allow("node:b", "*", Protocol::Any),
            ],
            vec![
                rn28_allow("node:b", "*", Protocol::Any),
                rn28_allow("node:a", "*", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Tcp),
                rn28_allow("*", "group:b", Protocol::Tcp),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Tcp),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Tcp),
                rn28_allow("*", "group:b", Protocol::Any),
            ],
            // The Deny sits after the first Allow, so it exempts nobody.
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                plain_rule("node:x", "group:a", Protocol::Any, RuleAction::Deny),
                rn28_allow("*", "group:b", Protocol::Any),
            ],
        ];
        for protocol in [Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
            battery.push(vec![
                rn28_allow("*", "group:a", protocol),
                rn28_allow("*", "group:b", protocol),
            ]);
        }
        battery
    }

    /// Plain rule lists that are not an effective allow-all and must keep
    /// loading.
    fn rn28_plain_accept_battery() -> PlainBattery {
        vec![
            vec![rn28_allow("*", "group:family", Protocol::Any)],
            vec![rn28_allow("user:local", "*", Protocol::Any)],
            vec![
                rn28_allow("node:a", "group:x", Protocol::Any),
                rn28_allow("node:b", "group:y", Protocol::Any),
            ],
            vec![
                rn28_allow("node:x", "*", Protocol::Any),
                rn28_allow("node:y", "group:a", Protocol::Any),
                rn28_allow("node:z", "group:b", Protocol::Any),
            ],
            vec![rn28_allow("*", "group:a", Protocol::Any); 2],
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Any),
                rn28_allow("node:x", "group:c", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Any),
                plain_rule("*", "group:c", Protocol::Any, RuleAction::Deny),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Tcp),
                rn28_allow("*", "group:b", Protocol::Tcp),
                rn28_allow("node:x", "group:c", Protocol::Udp),
            ],
            vec![
                plain_rule("node:x", "group:a", Protocol::Any, RuleAction::Deny),
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("node:b", "*", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Tcp),
                rn28_allow("*", "group:b", Protocol::Udp),
            ],
            vec![
                rn28_allow("node:a", "group:x", Protocol::Any),
                rn28_allow("node:b", "group:x", Protocol::Any),
                rn28_allow("*", "group:y", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Tcp),
                rn28_allow("*", "group:b", Protocol::Tcp),
                plain_rule("node:q", "group:x", Protocol::Udp, RuleAction::Deny),
            ],
            vec![
                plain_rule("node:q", "group:a", Protocol::Any, RuleAction::Deny),
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Any),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("node:a", "group:y", Protocol::Any),
                rn28_allow("node:b", "group:y", Protocol::Any),
                rn28_allow("", "*", Protocol::Any),
            ],
            vec![rn28_allow("", "*", Protocol::Any)],
            vec![rn28_allow("*", "", Protocol::Any)],
            // `group:c` is reachable on Icmp only, so it is denied on Udp.
            vec![
                rn28_allow("*", "group:a", Protocol::Udp),
                rn28_allow("*", "group:b", Protocol::Udp),
                rn28_allow("*", "group:c", Protocol::Icmp),
            ],
        ]
    }

    /// Contextual rule lists that union to an effective allow-all in at least
    /// one (protocol, context) cell.
    fn rn28_contextual_union_battery() -> ContextualBattery {
        let context_lists: [&[TrafficContext]; 5] = [
            &[],
            &[TrafficContext::Mesh],
            &[TrafficContext::SharedExit],
            &[TrafficContext::NasService],
            &[TrafficContext::LlmService],
        ];
        let mut battery: ContextualBattery = Vec::new();
        for contexts in context_lists {
            for protocol in RN28_PROTOCOLS {
                battery.push(vec![
                    rn28_contextual_allow("*", "group:a", protocol, contexts.to_vec()),
                    rn28_contextual_allow("*", "group:b", protocol, contexts.to_vec()),
                ]);
            }
        }
        // Different context lists that share one context.
        battery.push(vec![
            rn28_contextual_allow(
                "*",
                "group:a",
                Protocol::Any,
                vec![TrafficContext::Mesh, TrafficContext::SharedExit],
            ),
            rn28_contextual_allow(
                "*",
                "group:b",
                Protocol::Any,
                vec![TrafficContext::SharedExit, TrafficContext::NasService],
            ),
        ]);
        for contexts in [vec![TrafficContext::Mesh], vec![TrafficContext::LlmService]] {
            battery.push(vec![
                rn28_contextual_allow("*", "group:a", Protocol::Tcp, contexts.clone()),
                rn28_contextual_allow("*", "group:b", Protocol::Any, contexts),
            ]);
        }
        battery
    }

    /// Contextual rule lists that are not an effective allow-all.
    fn rn28_contextual_accept_battery() -> ContextualBattery {
        vec![
            vec![rn28_contextual_allow(
                "user:local",
                "*",
                Protocol::Any,
                vec![TrafficContext::Mesh, TrafficContext::SharedExit],
            )],
            vec![
                rn28_contextual_allow("*", "group:a", Protocol::Any, vec![TrafficContext::Mesh]),
                rn28_contextual_allow(
                    "*",
                    "group:b",
                    Protocol::Any,
                    vec![TrafficContext::SharedExit],
                ),
            ],
            vec![
                rn28_contextual_allow("*", "group:a", Protocol::Tcp, vec![TrafficContext::Mesh]),
                rn28_contextual_allow("*", "group:b", Protocol::Udp, vec![TrafficContext::Mesh]),
            ],
            vec![
                contextual_rule(
                    "node:q",
                    "group:a",
                    Protocol::Any,
                    RuleAction::Deny,
                    vec![TrafficContext::Mesh],
                ),
                rn28_contextual_allow("*", "group:a", Protocol::Any, vec![TrafficContext::Mesh]),
                rn28_contextual_allow("*", "group:b", Protocol::Any, vec![TrafficContext::Mesh]),
            ],
            vec![
                rn28_contextual_allow("*", "group:a", Protocol::Any, Vec::new()),
                rn28_contextual_allow(
                    "*",
                    "group:b",
                    Protocol::Any,
                    vec![TrafficContext::NasService],
                ),
            ],
            vec![
                rn28_contextual_allow("*", "group:a", Protocol::Any, vec![TrafficContext::Mesh]),
                rn28_contextual_allow("*", "group:b", Protocol::Any, vec![TrafficContext::Mesh]),
                rn28_contextual_allow(
                    "node:q",
                    "group:c",
                    Protocol::Any,
                    vec![TrafficContext::Mesh],
                ),
            ],
            vec![
                rn28_contextual_allow(
                    "*",
                    "group:a",
                    Protocol::Any,
                    vec![TrafficContext::NasService],
                ),
                rn28_contextual_allow(
                    "*",
                    "group:b",
                    Protocol::Any,
                    vec![TrafficContext::LlmService],
                ),
            ],
        ]
    }

    /// Rules the engine can never apply, in both actions.
    fn rn28_dead_rules() -> Vec<PolicyRule> {
        let forms = [("", "*"), ("", "group:z"), ("node:z", ""), ("*", "")];
        let mut dead = Vec::new();
        for (src, dst) in forms {
            for action in RN28_ACTIONS {
                dead.push(plain_rule(src, dst, Protocol::Any, action));
            }
        }
        dead
    }

    fn rn28_dead_contextual_rules() -> Vec<ContextualPolicyRule> {
        rn28_dead_rules()
            .into_iter()
            .map(|rule| {
                contextual_rule(
                    &rule.src,
                    &rule.dst,
                    rule.protocol,
                    rule.action,
                    vec![TrafficContext::Mesh],
                )
            })
            .collect()
    }

    /// Deterministic generator for the coverage properties: an inline LCG,
    /// no dependency, fixed seed, reproducible failure messages.
    struct PolicyRng(u64);

    impl PolicyRng {
        /// The next value reduced below `bound`. The reduction takes the HIGH
        /// bits of the state: the low bits of an LCG repeat with a short
        /// period, and a `% bound` on them gives every rule of a policy the
        /// same action and protocol.
        fn below(&mut self, bound: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) as usize) % bound
        }

        fn pick<'a, T>(&mut self, pool: &'a [T]) -> &'a T {
            &pool[self.below(pool.len())]
        }

        fn pick_copy<T: Copy>(&mut self, pool: &[T]) -> T {
            pool[self.below(pool.len())]
        }
    }

    fn rn28_selector_pool(index: usize) -> &'static [&'static str] {
        if index % 2 == 0 {
            &RN28_SELECTORS
        } else {
            &RN28_UNION_SELECTORS
        }
    }

    fn rn28_generated_plain_policies(seed: u64, count: usize, max_rules: usize) -> PlainBattery {
        let mut rng = PolicyRng(seed);
        (0..count)
            .map(|index| {
                let selectors = rn28_selector_pool(index);
                (0..rng.below(max_rules + 1))
                    .map(|_| {
                        plain_rule(
                            rng.pick_copy(selectors),
                            rng.pick_copy(selectors),
                            rng.pick_copy(&RN28_PROTOCOLS),
                            rng.pick_copy(&RN28_ACTIONS),
                        )
                    })
                    .collect()
            })
            .collect()
    }

    fn rn28_generated_contextual_policies(
        seed: u64,
        count: usize,
        max_rules: usize,
    ) -> ContextualBattery {
        let context_pool: [&[TrafficContext]; 6] = [
            &[],
            &[TrafficContext::Mesh],
            &[TrafficContext::SharedExit],
            &[TrafficContext::NasService],
            &[TrafficContext::LlmService],
            &[TrafficContext::Mesh, TrafficContext::SharedExit],
        ];
        let mut rng = PolicyRng(seed);
        (0..count)
            .map(|index| {
                let selectors = rn28_selector_pool(index);
                (0..rng.below(max_rules + 1))
                    .map(|_| {
                        contextual_rule(
                            rng.pick_copy(selectors),
                            rng.pick_copy(selectors),
                            rng.pick_copy(&RN28_PROTOCOLS),
                            rng.pick_copy(&RN28_ACTIONS),
                            rng.pick(&context_pool).to_vec(),
                        )
                    })
                    .collect()
            })
            .collect()
    }

    /// The probing universe of one side: every named selector the policy uses,
    /// plus the fresh sentinel.
    fn rn28_universe<'a>(vocabulary: &BTreeSet<&'a str>, sentinel: &'a str) -> Vec<&'a str> {
        assert!(
            !vocabulary.contains(sentinel),
            "the sentinel {sentinel} must not be a named selector"
        );
        let mut universe: Vec<&str> = vocabulary.iter().copied().collect();
        universe.push(sentinel);
        universe
    }

    fn rn28_decide_plain(policy: &PolicySet, src: &str, dst: &str, protocol: Protocol) -> Decision {
        policy.evaluate(&AccessRequest {
            src: src.to_owned(),
            dst: dst.to_owned(),
            protocol,
        })
    }

    fn rn28_decide_contextual(
        policy: &ContextualPolicySet,
        src: &str,
        dst: &str,
        protocol: Protocol,
        context: TrafficContext,
    ) -> Decision {
        policy.evaluate(&ContextualAccessRequest {
            src: src.to_owned(),
            dst: dst.to_owned(),
            protocol,
            context,
        })
    }

    fn rn28_as_contextual(rules: &[PolicyRule]) -> Vec<ContextualPolicyRule> {
        rules
            .iter()
            .map(|rule| {
                contextual_rule(&rule.src, &rule.dst, rule.protocol, rule.action, Vec::new())
            })
            .collect()
    }

    /// T-POS-2: both sides named is a set of point-to-point grants, however
    /// many. The third list is accepted because `node:y` cannot reach
    /// `group:b`.
    /// MUTANT: exhaustion drops the opposite-side-wildcard requirement.
    #[test]
    fn rn28_coverage_accepts_both_sides_named_enumeration() {
        for rules in [
            vec![
                rn28_allow("node:a", "group:x", Protocol::Any),
                rn28_allow("node:b", "group:y", Protocol::Any),
            ],
            vec![
                rn28_allow("node:x", "*", Protocol::Any),
                rn28_allow("node:y", "group:a", Protocol::Any),
                rn28_allow("node:z", "group:b", Protocol::Any),
            ],
        ] {
            let policy = rn28_plain_set(rules.clone());
            assert_eq!(policy.validate_safety(), Ok(()), "must accept {rules:?}");
        }
    }

    /// T-POS-3: a repeated selector is one destination.
    #[test]
    fn rn28_coverage_accepts_duplicate_selector_enumeration() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:a", Protocol::Any),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// T-POS-4: the third destination belongs to one named source, so a
    /// fresh source still cannot reach it.
    #[test]
    fn rn28_coverage_accepts_carve_out_third_destination() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
            rn28_allow("node:x", "group:c", Protocol::Any),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// T-POS-5: a Deny rule on the third destination is a real exemption.
    #[test]
    fn rn28_coverage_accepts_deny_named_third_destination() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
            plain_rule("*", "group:c", Protocol::Any, RuleAction::Deny),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// T-POS-6: the third destination is allowed on another protocol only.
    /// MUTANT: `side_vocabularies` reads only the rules that apply to the
    /// cell.
    #[test]
    fn rn28_coverage_accepts_partial_protocol_enumeration() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Tcp),
            rn28_allow("*", "group:b", Protocol::Tcp),
            rn28_allow("node:x", "group:c", Protocol::Udp),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// T-POS-7: a union that exists in no single context is not a union.
    /// MUTANT: `rule_applies_to_cell` drops the context filter.
    #[test]
    fn rn28_coverage_accepts_cross_context_split() {
        let policy = rn28_contextual_set(vec![
            rn28_contextual_allow("*", "group:a", Protocol::Any, vec![TrafficContext::Mesh]),
            rn28_contextual_allow(
                "*",
                "group:b",
                Protocol::Any,
                vec![TrafficContext::SharedExit],
            ),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// T-POS-8: a Deny ahead of the enumeration exempts `node:x`, so the pair
    /// (`node:x`, `group:a`) is really denied.
    /// MUTANT: `side_vocabularies` reads only the Allow rules.
    #[test]
    fn rn28_coverage_accepts_deny_shadowed_enumeration() {
        let policy = rn28_plain_set(vec![
            plain_rule("node:x", "group:a", Protocol::Any, RuleAction::Deny),
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
        assert_eq!(
            rn28_decide_plain(&policy, "node:x", "group:a", Protocol::Tcp),
            Decision::Deny
        );
        assert_eq!(
            rn28_decide_plain(&policy, "node:x", "group:b", Protocol::Tcp),
            Decision::Allow
        );
        assert_eq!(
            rn28_decide_plain(&policy, RN28_FRESH_SRC, "group:a", Protocol::Tcp),
            Decision::Allow
        );
    }

    /// T-POS-9: wildcards on opposite sides of different rules. The
    /// (fresh, fresh) pair matches neither rule.
    /// MUTANT: `cell_is_fully_allowed` tests each side on its own.
    #[test]
    fn rn28_coverage_accepts_wildcards_on_opposite_sides_of_different_rules() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("node:b", "*", Protocol::Any),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// T-POS-10: the union is per protocol.
    /// MUTANT: `rule_applies_to_cell` drops the protocol filter.
    #[test]
    fn rn28_coverage_protocol_scoped_union_does_not_leak() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Tcp),
            rn28_allow("*", "group:b", Protocol::Udp),
        ]);
        assert_eq!(policy.validate_safety(), Ok(()));
    }

    /// A destination that nothing reaches on this protocol is still a
    /// destination: the universe spans every protocol.
    /// MUTANT: `side_vocabularies` reads only the rules that apply to the
    /// cell.
    #[test]
    fn rn28_coverage_universe_spans_every_protocol_and_context() {
        let plain = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Tcp),
            rn28_allow("*", "group:b", Protocol::Tcp),
            plain_rule("node:q", "group:x", Protocol::Udp, RuleAction::Deny),
        ]);
        assert_eq!(plain.validate_safety(), Ok(()));
        let contextual = rn28_contextual_set(vec![
            rn28_contextual_allow("*", "group:a", Protocol::Any, vec![TrafficContext::Mesh]),
            rn28_contextual_allow("*", "group:b", Protocol::Any, vec![TrafficContext::Mesh]),
            contextual_rule(
                "node:q",
                "group:x",
                Protocol::Any,
                RuleAction::Deny,
                vec![TrafficContext::SharedExit],
            ),
        ]);
        assert_eq!(contextual.validate_safety(), Ok(()));
    }

    /// T-UNION-SRC: the source-side mirror of the finding's case.
    /// MUTANT: `cell_analysis` exhausts the destination side only.
    #[test]
    fn rn28_coverage_refuses_src_enumeration_opposite_wildcard() {
        let policy = rn28_plain_set(vec![
            rn28_allow("node:a", "*", Protocol::Any),
            rn28_allow("node:b", "*", Protocol::Any),
        ]);
        assert_eq!(
            policy.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
    }

    /// T-UNION-DST-TCP: the finding's union on one concrete protocol only.
    /// MUTANT: `CONCRETE_PROTOCOLS` holds `Any` / Tcp is not a cell.
    #[test]
    fn rn28_coverage_refuses_single_protocol_enumeration() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Tcp),
            rn28_allow("*", "group:b", Protocol::Tcp),
        ]);
        assert_eq!(
            policy.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
    }

    /// T-UNION-PROTO: the union counts in every concrete protocol.
    /// MUTANT: `CONCRETE_PROTOCOLS` lists Tcp only.
    #[test]
    fn rn28_coverage_refuses_per_protocol_union() {
        for protocol in [Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
            let policy = rn28_plain_set(vec![
                rn28_allow("*", "group:a", protocol),
                rn28_allow("*", "group:b", protocol),
            ]);
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAllCoverage),
                "must refuse the {protocol:?} union"
            );
        }
    }

    /// T-UNION-ANY-MIX: a wildcard-protocol rule unions with a concrete one
    /// in the concrete protocol's cell.
    #[test]
    fn rn28_coverage_refuses_mixed_any_and_concrete_union() {
        for rules in [
            vec![
                rn28_allow("*", "group:a", Protocol::Any),
                rn28_allow("*", "group:b", Protocol::Tcp),
            ],
            vec![
                rn28_allow("*", "group:a", Protocol::Tcp),
                rn28_allow("*", "group:b", Protocol::Any),
            ],
        ] {
            let policy = rn28_plain_set(rules.clone());
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAllCoverage),
                "must refuse {rules:?}"
            );
        }
    }

    /// T-UNION-ORDER: rule order does not hide the union.
    #[test]
    fn rn28_coverage_refuses_union_in_every_order() {
        let first = rn28_allow("*", "group:a", Protocol::Any);
        let second = rn28_allow("*", "group:b", Protocol::Any);
        for rules in [vec![first.clone(), second.clone()], vec![second, first]] {
            let policy = rn28_plain_set(rules.clone());
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAllCoverage),
                "must refuse {rules:?}"
            );
        }
    }

    /// T-UNION-CONTEXT: one context is enough, service contexts included.
    /// MUTANT: `contextual_coverage_cells` lists Mesh only / Tcp only.
    #[test]
    fn rn28_coverage_refuses_contextual_union_in_any_single_context() {
        let context_lists: [&[TrafficContext]; 5] = [
            &[],
            &[TrafficContext::Mesh],
            &[TrafficContext::SharedExit],
            &[TrafficContext::NasService],
            &[TrafficContext::LlmService],
        ];
        for contexts in context_lists {
            for protocol in RN28_PROTOCOLS {
                let policy = rn28_contextual_set(vec![
                    rn28_contextual_allow("*", "group:a", protocol, contexts.to_vec()),
                    rn28_contextual_allow("*", "group:b", protocol, contexts.to_vec()),
                ]);
                assert_eq!(
                    policy.validate_safety(),
                    Err(PolicySafetyError::UnsafeAllowAllCoverage),
                    "must refuse the {protocol:?} union in {contexts:?}"
                );
            }
        }
    }

    /// A Deny that the first Allow already shadowed exempts nobody.
    #[test]
    fn rn28_coverage_refuses_a_shadowed_deny_carve_out() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
            plain_rule("node:q", "group:a", Protocol::Any, RuleAction::Deny),
        ]);
        assert_eq!(
            policy.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
        assert_eq!(
            rn28_decide_plain(&policy, "node:q", "group:a", Protocol::Tcp),
            Decision::Allow
        );
    }

    /// A dead rule cannot stand in for the missing third destination: the
    /// finding's union stays refused wherever an inert rule is inserted.
    /// MUTANT: `side_vocabularies` includes inert rules.
    #[test]
    fn rn28_coverage_refuses_a_union_next_to_a_dead_rule() {
        let union = [
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
        ];
        for position in 0..=union.len() {
            for dead in rn28_dead_rules() {
                let mut rules = union.to_vec();
                rules.insert(position, dead);
                let policy = rn28_plain_set(rules.clone());
                assert_eq!(
                    policy.validate_safety(),
                    Err(PolicySafetyError::UnsafeAllowAllCoverage),
                    "must refuse {rules:?}"
                );
            }
            for dead in rn28_dead_contextual_rules() {
                let mut rules = rn28_as_contextual(&union);
                rules.insert(position, dead);
                let policy = rn28_contextual_set(rules.clone());
                assert_eq!(
                    policy.validate_safety(),
                    Err(PolicySafetyError::UnsafeAllowAllCoverage),
                    "must refuse {rules:?}"
                );
            }
        }
    }

    #[test]
    fn rn28_coverage_refuses_every_union_battery_policy() {
        for rules in rn28_plain_union_battery() {
            let policy = rn28_plain_set(rules.clone());
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAllCoverage),
                "must refuse {rules:?}"
            );
        }
        for rules in rn28_contextual_union_battery() {
            let policy = rn28_contextual_set(rules.clone());
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAllCoverage),
                "must refuse {rules:?}"
            );
        }
    }

    #[test]
    fn rn28_coverage_accepts_every_accept_battery_policy() {
        for rules in rn28_plain_accept_battery() {
            let policy = rn28_plain_set(rules.clone());
            assert_eq!(policy.validate_safety(), Ok(()), "must accept {rules:?}");
        }
        for rules in rn28_contextual_accept_battery() {
            let policy = rn28_contextual_set(rules.clone());
            assert_eq!(policy.validate_safety(), Ok(()), "must accept {rules:?}");
        }
    }

    /// T-ROLLOUT: the rollout gate refuses the union with its own variant and
    /// stores nothing.
    /// MUTANT: `validate_policy_safety` runs the shape check only.
    #[test]
    fn rn28_coverage_rollout_refuses_union_and_stores_nothing() {
        let mut controller = PolicyRolloutController::default();
        let policy = rn28_contextual_set(vec![
            rn28_contextual_allow("*", "group:a", Protocol::Any, Vec::new()),
            rn28_contextual_allow("*", "group:b", Protocol::Any, Vec::new()),
        ]);
        assert_eq!(
            controller.stage_revision("rev-union".to_owned(), policy),
            Err(RolloutError::UnsafeAllowAllCoverage)
        );
        assert_eq!(controller.active_revision(), None);
        assert_eq!(
            controller.rollback_to("rev-union"),
            Err(RolloutError::UnknownRevision)
        );
    }

    /// T-AGREE: the rollout gate and direct ingestion refuse the same
    /// policies with the matching variant, a refusal stores nothing, and
    /// both accept the same policies.
    /// MUTANT: `validate_policy_safety` maps the coverage refusal to
    /// `UnsafeAllowAll`.
    #[test]
    fn rn28_coverage_rollout_and_direct_agree_on_union() {
        for (index, rules) in rn28_contextual_union_battery().into_iter().enumerate() {
            let revision = format!("rev-union-{index}");
            let policy = rn28_contextual_set(rules.clone());
            let mut controller = PolicyRolloutController::default();
            let staged = controller.stage_revision(revision.clone(), policy.clone());
            match (policy.validate_safety(), staged) {
                (
                    Err(PolicySafetyError::UnsafeAllowAllCoverage),
                    Err(RolloutError::UnsafeAllowAllCoverage),
                ) => {}
                (direct, staged) => {
                    panic!("direct {direct:?} vs rollout {staged:?} for {rules:?}")
                }
            }
            assert_eq!(
                controller.active_revision(),
                None,
                "a refused revision must not become active: {rules:?}"
            );
            assert_eq!(
                controller.rollback_to(&revision),
                Err(RolloutError::UnknownRevision),
                "a refused revision must not be stored: {rules:?}"
            );
        }
        for rules in rn28_contextual_accept_battery() {
            let policy = rn28_contextual_set(rules.clone());
            assert_eq!(policy.validate_safety(), Ok(()), "{rules:?}");
            assert_eq!(super::validate_policy_safety(&policy), Ok(()), "{rules:?}");
        }
        let shape = rn28_contextual_set(rn28_as_contextual(&[
            plain_rule("*", "*", Protocol::Any, RuleAction::Allow),
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
        ]));
        assert_eq!(
            shape.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAll)
        );
        assert_eq!(
            super::validate_policy_safety(&shape),
            Err(RolloutError::UnsafeAllowAll)
        );
    }

    /// T-ERROR: an operator can tell the two allow-all refusals apart.
    /// MUTANT: the coverage variant displays the shape text / is the shape
    /// variant.
    #[test]
    fn rn28_coverage_error_names_allow_all_coverage() {
        let text = PolicySafetyError::UnsafeAllowAllCoverage.to_string();
        assert!(text.contains("allow-all"), "{text}");
        assert!(text.contains("coverage"), "{text}");
        assert_ne!(
            PolicySafetyError::UnsafeAllowAllCoverage,
            PolicySafetyError::UnsafeAllowAll
        );
        assert_ne!(
            PolicySafetyError::UnsafeAllowAllCoverage.to_string(),
            PolicySafetyError::UnsafeAllowAll.to_string()
        );
        assert_ne!(
            RolloutError::UnsafeAllowAllCoverage,
            RolloutError::UnsafeAllowAll
        );
        assert!(format!("{:?}", RolloutError::UnsafeAllowAllCoverage).contains("Coverage"));
    }

    /// T-SHAPE-FIRST: with both causes present the literal shape is what the
    /// operator is told, on both paths.
    /// MUTANT: the coverage check runs before the shape check.
    #[test]
    fn rn28_coverage_shape_variant_preserved_when_both_causes_present() {
        let shape = plain_rule("*", "*", Protocol::Any, RuleAction::Allow);
        let enumeration = [
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
        ];
        for rules in [
            vec![
                shape.clone(),
                enumeration[0].clone(),
                enumeration[1].clone(),
            ],
            vec![
                enumeration[0].clone(),
                shape.clone(),
                enumeration[1].clone(),
            ],
            vec![enumeration[0].clone(), enumeration[1].clone(), shape],
        ] {
            assert_eq!(
                rn28_plain_set(rules.clone()).validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAll),
                "must report the shape for {rules:?}"
            );
            let policy = rn28_contextual_set(rn28_as_contextual(&rules));
            assert_eq!(
                policy.validate_safety(),
                Err(PolicySafetyError::UnsafeAllowAll),
                "must report the shape for {rules:?}"
            );
            assert_eq!(
                PolicyRolloutController::default().stage_revision("rev-shape".to_owned(), policy),
                Err(RolloutError::UnsafeAllowAll),
                "must report the shape for {rules:?}"
            );
        }
    }

    /// A rule the engine can never apply never changes the verdict, wherever
    /// it sits and whatever it says: accepted policies stay accepted (a dead
    /// wildcard causes no refusal) and refused policies stay refused (a dead
    /// rule masks no refusal).
    /// MUTANT: `cell_analysis` lets an inert rule contribute a wildcard.
    #[test]
    fn rn28_coverage_inert_rule_never_changes_the_verdict() {
        let mut plain: PlainBattery = rn28_plain_union_battery();
        plain.extend(rn28_plain_accept_battery());
        plain.extend(rn28_generated_plain_policies(0x7281_0002, 300, 4));
        for rules in plain {
            let baseline = rn28_plain_set(rules.clone()).validate_safety();
            for position in 0..=rules.len() {
                for dead in rn28_dead_rules() {
                    let mut with_dead = rules.clone();
                    with_dead.insert(position, dead);
                    assert_eq!(
                        rn28_plain_set(with_dead.clone()).validate_safety(),
                        baseline,
                        "an inert rule changed the verdict of {rules:?}: {with_dead:?}"
                    );
                }
            }
        }

        let mut contextual: ContextualBattery = rn28_contextual_union_battery();
        contextual.extend(rn28_contextual_accept_battery());
        contextual.extend(rn28_generated_contextual_policies(0x7281_0003, 300, 4));
        for rules in contextual {
            let baseline = rn28_contextual_set(rules.clone()).validate_safety();
            for position in 0..=rules.len() {
                for dead in rn28_dead_contextual_rules() {
                    let mut with_dead = rules.clone();
                    with_dead.insert(position, dead);
                    assert_eq!(
                        rn28_contextual_set(with_dead.clone()).validate_safety(),
                        baseline,
                        "an inert rule changed the verdict of {rules:?}: {with_dead:?}"
                    );
                }
            }
        }
    }

    /// T-DIFF: on every named pair (the empty string included) the abstract
    /// mirror IS the engine, in every cell, for the batteries and for
    /// generated policies.
    #[test]
    fn rn28_coverage_abstract_mirror_matches_evaluate_on_every_named_pair() {
        let mut pairs_checked = 0usize;

        let mut plain: PlainBattery = rn28_plain_union_battery();
        plain.extend(rn28_plain_accept_battery());
        plain.extend(rn28_generated_plain_policies(0x7281_0001, 800, 8));
        for rules in plain {
            let views = super::plain_rule_views(&rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            let mut sources: Vec<&str> = v_src.into_iter().collect();
            sources.push("");
            let mut destinations: Vec<&str> = v_dst.into_iter().collect();
            destinations.push("");
            let policy = rn28_plain_set(rules.clone());
            for cell in super::plain_coverage_cells() {
                let analysis = super::cell_analysis(&views, cell);
                for src in &sources {
                    for dst in &destinations {
                        let mirror = super::coverage_decision(
                            &views,
                            &analysis,
                            cell,
                            super::AbsId::Named(src),
                            super::AbsId::Named(dst),
                        );
                        let engine = rn28_decide_plain(&policy, src, dst, cell.protocol);
                        assert_eq!(
                            mirror, engine,
                            "mirror != engine for {rules:?} on ({src:?}, {dst:?}) in {:?}",
                            cell.protocol
                        );
                        pairs_checked += 1;
                    }
                }
            }
        }

        let mut contextual: ContextualBattery = rn28_contextual_union_battery();
        contextual.extend(rn28_contextual_accept_battery());
        contextual.extend(rn28_generated_contextual_policies(0x7281_0004, 800, 8));
        for rules in contextual {
            let views = super::contextual_rule_views(&rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            let mut sources: Vec<&str> = v_src.into_iter().collect();
            sources.push("");
            let mut destinations: Vec<&str> = v_dst.into_iter().collect();
            destinations.push("");
            let policy = rn28_contextual_set(rules.clone());
            for cell in super::contextual_coverage_cells() {
                let analysis = super::cell_analysis(&views, cell);
                for src in &sources {
                    for dst in &destinations {
                        let mirror = super::coverage_decision(
                            &views,
                            &analysis,
                            cell,
                            super::AbsId::Named(src),
                            super::AbsId::Named(dst),
                        );
                        let engine = rn28_decide_contextual(
                            &policy,
                            src,
                            dst,
                            cell.protocol,
                            cell.context.unwrap_or(TrafficContext::Mesh),
                        );
                        assert_eq!(
                            mirror, engine,
                            "mirror != engine for {rules:?} on ({src:?}, {dst:?}) in {:?} {:?}",
                            cell.protocol, cell.context
                        );
                        pairs_checked += 1;
                    }
                }
            }
        }

        assert!(
            pairs_checked > 100_000,
            "only {pairs_checked} pairs checked"
        );
    }

    /// T-PROP: whenever a cell is not fully allowed abstractly, the ENGINE
    /// denies at least one request of the probing universe in that cell; so a
    /// policy the analysis calls safe has a denied request in every protocol
    /// and context. Plain policies.
    #[test]
    fn rn28_coverage_safe_implies_a_denied_request_exists() {
        let mut policies = rn28_plain_union_battery();
        policies.extend(rn28_generated_plain_policies(0x524e_3238, 600, 5));
        let battery_len = policies.len();
        policies.extend(rn28_generated_plain_policies(0x524e_3239, 4000, 8));
        let total = policies.len();
        assert!(total >= 200, "only {total} policies");
        let (mut accepted, mut refused, mut refused_generated) = (0usize, 0usize, 0usize);
        let (mut shape_refused, mut denied_cells) = (0usize, 0usize);
        for (index, rules) in policies.into_iter().enumerate() {
            let policy = rn28_plain_set(rules.clone());
            let views = super::plain_rule_views(&policy.rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            let sources = rn28_universe(&v_src, RN28_FRESH_SRC);
            let destinations = rn28_universe(&v_dst, RN28_FRESH_DST);
            let full = super::effective_allow_all_cell(&views, &super::plain_coverage_cells());
            match (policy.validate_safety(), full) {
                (Ok(()), None) => accepted += 1,
                (Err(PolicySafetyError::UnsafeAllowAllCoverage), Some(_)) => {
                    refused += 1;
                    if index >= battery_len {
                        refused_generated += 1;
                    }
                }
                (Err(PolicySafetyError::UnsafeAllowAll), _) => shape_refused += 1,
                (verdict, _) => panic!(
                    "verdict {verdict:?} but the analyzer reports a full cell: {} for {rules:?}",
                    full.is_some()
                ),
            }
            for cell in super::plain_coverage_cells() {
                if super::cell_is_fully_allowed(&views, cell, &v_src, &v_dst) {
                    continue;
                }
                let all_allowed = sources.iter().all(|src| {
                    destinations.iter().all(|dst| {
                        rn28_decide_plain(&policy, src, dst, cell.protocol) == Decision::Allow
                    })
                });
                assert!(
                    !all_allowed,
                    "cell {:?} is not fully allowed yet every universe request is allowed: {rules:?}",
                    cell.protocol
                );
                denied_cells += 1;
            }
        }
        assert!(accepted > 0, "no accepted policy");
        assert!(
            refused_generated > 0,
            "no generated coverage-refused policy"
        );
        assert_eq!(
            accepted + refused + shape_refused,
            total,
            "every policy is classified once"
        );
        assert!(denied_cells > accepted, "only {denied_cells} cells");
    }

    /// T-PROP, contextual policies: every (protocol, context) cell.
    #[test]
    fn rn28_coverage_safe_contextual_policy_has_a_denied_request_in_every_cell() {
        let mut policies = rn28_contextual_union_battery();
        policies.extend(rn28_generated_contextual_policies(0x524e_3238, 2000, 5));
        let battery_len = policies.len();
        policies.extend(rn28_generated_contextual_policies(0x524e_3239, 4000, 8));
        let total = policies.len();
        assert!(total >= 200, "only {total} policies");
        let (mut accepted, mut refused, mut refused_generated) = (0usize, 0usize, 0usize);
        let (mut shape_refused, mut denied_cells) = (0usize, 0usize);
        for (index, rules) in policies.into_iter().enumerate() {
            let policy = rn28_contextual_set(rules.clone());
            let views = super::contextual_rule_views(&policy.rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            let sources = rn28_universe(&v_src, RN28_FRESH_SRC);
            let destinations = rn28_universe(&v_dst, RN28_FRESH_DST);
            let full = super::effective_allow_all_cell(&views, &super::contextual_coverage_cells());
            match (policy.validate_safety(), full) {
                (Ok(()), None) => accepted += 1,
                (Err(PolicySafetyError::UnsafeAllowAllCoverage), Some(_)) => {
                    refused += 1;
                    if index >= battery_len {
                        refused_generated += 1;
                    }
                }
                (Err(PolicySafetyError::UnsafeAllowAll), _) => shape_refused += 1,
                (verdict, _) => panic!(
                    "verdict {verdict:?} but the analyzer reports a full cell: {} for {rules:?}",
                    full.is_some()
                ),
            }
            for cell in super::contextual_coverage_cells() {
                if super::cell_is_fully_allowed(&views, cell, &v_src, &v_dst) {
                    continue;
                }
                let all_allowed = sources.iter().all(|src| {
                    destinations.iter().all(|dst| {
                        rn28_decide_contextual(
                            &policy,
                            src,
                            dst,
                            cell.protocol,
                            cell.context.unwrap_or(TrafficContext::Mesh),
                        ) == Decision::Allow
                    })
                });
                assert!(
                    !all_allowed,
                    "cell {:?}/{:?} is not fully allowed yet every universe request is allowed: {rules:?}",
                    cell.protocol, cell.context
                );
                denied_cells += 1;
            }
        }
        assert!(accepted > 0, "no accepted policy");
        assert!(
            refused_generated > 0,
            "no generated coverage-refused policy"
        );
        assert_eq!(
            accepted + refused + shape_refused,
            total,
            "every policy is classified once"
        );
        assert!(denied_cells > accepted, "only {denied_cells} cells");
    }

    /// T-PROP2: a cell the analysis calls fully allowed really allows every
    /// named pair in the engine: the refusal is never a wrong claim about
    /// the policy's own names.
    #[test]
    fn rn28_coverage_full_cell_implies_every_named_pair_allowed() {
        let mut certificates = 0usize;

        let mut plain: PlainBattery = rn28_plain_union_battery();
        plain.extend(rn28_generated_plain_policies(0x524e_3238, 600, 5));
        for rules in plain {
            let views = super::plain_rule_views(&rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            let Some(cell) =
                super::effective_allow_all_cell(&views, &super::plain_coverage_cells())
            else {
                continue;
            };
            let policy = rn28_plain_set(rules.clone());
            for src in &v_src {
                for dst in &v_dst {
                    assert_eq!(
                        rn28_decide_plain(&policy, src, dst, cell.protocol),
                        Decision::Allow,
                        "the {:?} cell of {rules:?} is not fully allowed",
                        cell.protocol
                    );
                }
            }
            assert_ne!(policy.validate_safety(), Ok(()), "{rules:?}");
            certificates += 1;
        }

        let mut contextual: ContextualBattery = rn28_contextual_union_battery();
        contextual.extend(rn28_generated_contextual_policies(0x524e_3238, 600, 5));
        for rules in contextual {
            let views = super::contextual_rule_views(&rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            let Some(cell) =
                super::effective_allow_all_cell(&views, &super::contextual_coverage_cells())
            else {
                continue;
            };
            let policy = rn28_contextual_set(rules.clone());
            for src in &v_src {
                for dst in &v_dst {
                    assert_eq!(
                        rn28_decide_contextual(
                            &policy,
                            src,
                            dst,
                            cell.protocol,
                            cell.context.unwrap_or(TrafficContext::Mesh)
                        ),
                        Decision::Allow,
                        "the {:?}/{:?} cell of {rules:?} is not fully allowed",
                        cell.protocol,
                        cell.context
                    );
                }
            }
            assert_ne!(policy.validate_safety(), Ok(()), "{rules:?}");
            certificates += 1;
        }

        assert!(certificates > 0, "no full cell was checked");
    }

    /// T-FRESH: the sentinels T-PROP probes with are really fresh: no pool
    /// entry equals them and no generated policy names them.
    #[test]
    fn rn28_coverage_property_sentinel_is_fresh() {
        for selector in RN28_SELECTORS.into_iter().chain(RN28_UNION_SELECTORS) {
            assert_ne!(selector, RN28_FRESH_SRC);
            assert_ne!(selector, RN28_FRESH_DST);
            assert!(!selector.starts_with("node:rn28-fresh-"), "{selector:?}");
        }
        let plain = rn28_generated_plain_policies(0x524e_3238, 600, 5);
        let contextual = rn28_generated_contextual_policies(0x524e_3238, 600, 5);
        for rules in &plain {
            let views = super::plain_rule_views(rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            assert!(!v_src.contains(RN28_FRESH_SRC) && !v_src.contains(RN28_FRESH_DST));
            assert!(!v_dst.contains(RN28_FRESH_SRC) && !v_dst.contains(RN28_FRESH_DST));
        }
        for rules in &contextual {
            let views = super::contextual_rule_views(rules);
            let (v_src, v_dst) = super::side_vocabularies(&views);
            assert!(!v_src.contains(RN28_FRESH_SRC) && !v_src.contains(RN28_FRESH_DST));
            assert!(!v_dst.contains(RN28_FRESH_SRC) && !v_dst.contains(RN28_FRESH_DST));
        }
    }

    /// Only the exact spelling `*` is a wildcard in the analysis. `**` is a
    /// literal: it names one identity, so it cannot stand in for the fleet.
    /// MUTANT: `cell_analysis` treats `**` as the wildcard.
    #[test]
    fn rn28_coverage_only_the_exact_star_spelling_is_a_wildcard() {
        let literal_only = rn28_plain_set(vec![
            rn28_allow("**", "group:a", Protocol::Any),
            rn28_allow("**", "group:b", Protocol::Any),
        ]);
        let opposite_wildcards = rn28_plain_set(vec![
            rn28_allow("node:a", "*", Protocol::Any),
            rn28_allow("node:c", "*", Protocol::Any),
            rn28_allow("**", "group:b", Protocol::Any),
            rn28_allow("**", "group:d", Protocol::Any),
        ]);
        for policy in [&literal_only, &opposite_wildcards] {
            assert_eq!(policy.validate_safety(), Ok(()));
            assert_eq!(
                rn28_decide_plain(policy, RN28_FRESH_SRC, RN28_FRESH_DST, Protocol::Tcp),
                Decision::Deny
            );
            assert_eq!(
                rn28_decide_plain(policy, "**", RN28_FRESH_DST, Protocol::Tcp),
                Decision::Deny
            );
        }
    }

    /// A Deny rule adds no wildcard and no enumeration to the cell
    /// bookkeeping. The literal `*` → `*` Deny rule at the end would supply
    /// both wildcards if it were counted, which turns the two named sources
    /// into an "exhausting" enumeration and refuses a policy that still
    /// denies (fresh, group:b) and (node:a, anything else).
    /// MUTANT: `cell_analysis` counts Deny rules.
    #[test]
    fn rn28_coverage_deny_rules_do_not_count_toward_exhaustion() {
        let rules = vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("node:a", "group:b", Protocol::Any),
            rn28_allow("node:b", "group:b", Protocol::Any),
            plain_rule("*", "*", Protocol::Any, RuleAction::Deny),
        ];
        let contextual = rules
            .iter()
            .map(|rule| {
                contextual_rule(&rule.src, &rule.dst, rule.protocol, rule.action, Vec::new())
            })
            .collect();
        let plain = rn28_plain_set(rules);
        assert_eq!(plain.validate_safety(), Ok(()));
        assert_eq!(rn28_contextual_set(contextual).validate_safety(), Ok(()));
        for protocol in RN28_PROTOCOLS {
            assert_eq!(
                rn28_decide_plain(&plain, RN28_FRESH_SRC, "group:b", protocol),
                Decision::Deny
            );
            assert_eq!(
                rn28_decide_plain(&plain, "node:a", RN28_FRESH_DST, protocol),
                Decision::Deny
            );
        }
    }

    /// Same carve-out with a wildcard on the Deny's destination side: the
    /// shadowed Deny exempts nobody, and a `*` in a rule is not an identity
    /// of the universe (it is the wildcard itself).
    /// MUTANT: `is_named_selector` counts `*` as a named selector.
    #[test]
    fn rn28_coverage_refuses_a_shadowed_wildcard_deny_carve_out() {
        let policy = rn28_plain_set(vec![
            rn28_allow("*", "group:a", Protocol::Any),
            rn28_allow("*", "group:b", Protocol::Any),
            plain_rule("node:q", "*", Protocol::Any, RuleAction::Deny),
        ]);
        assert_eq!(
            policy.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
        assert_eq!(
            rn28_decide_plain(&policy, "node:q", "group:a", Protocol::Tcp),
            Decision::Allow
        );
    }

    /// The safety refusal wins over the duplicate-revision refusal: an
    /// operator re-staging an unsafe policy under an existing revision id
    /// learns about the policy, not about the id.
    /// MUTANT: `stage_revision` checks for a duplicate before validating.
    #[test]
    fn rn28_coverage_rollout_safety_error_wins_over_a_duplicate_revision() {
        let mut controller = PolicyRolloutController::default();
        let sound = rn28_contextual_set(vec![rn28_contextual_allow(
            "node:a",
            "group:x",
            Protocol::Any,
            vec![TrafficContext::Mesh],
        )]);
        assert_eq!(controller.stage_revision("rev-1".to_owned(), sound), Ok(()));
        assert_eq!(controller.promote_canary(), Ok(()));
        let union = rn28_contextual_set(vec![
            rn28_contextual_allow("*", "group:a", Protocol::Any, Vec::new()),
            rn28_contextual_allow("*", "group:b", Protocol::Any, Vec::new()),
        ]);
        assert_eq!(
            controller.stage_revision("rev-1".to_owned(), union),
            Err(RolloutError::UnsafeAllowAllCoverage)
        );
        let shape = rn28_contextual_set(vec![rn28_contextual_allow(
            "*",
            "*",
            Protocol::Any,
            Vec::new(),
        )]);
        assert_eq!(
            controller.stage_revision("rev-1".to_owned(), shape),
            Err(RolloutError::UnsafeAllowAll)
        );
    }

    /// The `Any` request class is a coverage cell of its own. The engine
    /// answers an `Any` request with `Any` rules only, so the union below is
    /// complete for `Any` requests while every concrete protocol keeps a
    /// protocol-specific deny hole.
    /// MUTANT: `coverage_protocols` lists the concrete protocols only.
    #[test]
    fn rn28_coverage_covers_the_any_protocol_request_class() {
        let rules = vec![
            plain_rule("*", "group:x", Protocol::Tcp, RuleAction::Deny),
            plain_rule("*", "group:y", Protocol::Udp, RuleAction::Deny),
            plain_rule("*", "group:z", Protocol::Icmp, RuleAction::Deny),
            rn28_allow("node:a", "*", Protocol::Any),
            rn28_allow("node:b", "*", Protocol::Any),
        ];
        let policy = rn28_plain_set(rules.clone());
        assert_eq!(
            policy.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
        assert_eq!(
            rn28_decide_plain(&policy, "node:a", "group:x", Protocol::Any),
            Decision::Allow
        );
        assert_eq!(
            rn28_decide_plain(&policy, "node:b", RN28_FRESH_DST, Protocol::Any),
            Decision::Allow
        );
        assert_eq!(
            rn28_decide_plain(&policy, RN28_FRESH_SRC, RN28_FRESH_DST, Protocol::Any),
            Decision::Deny
        );
        assert_eq!(
            rn28_decide_plain(&policy, "node:a", "group:x", Protocol::Tcp),
            Decision::Deny
        );

        let mesh = TrafficContext::Mesh;
        let contextual = rn28_contextual_set(
            rules
                .into_iter()
                .map(|rule| {
                    contextual_rule(&rule.src, &rule.dst, rule.protocol, rule.action, vec![mesh])
                })
                .collect(),
        );
        assert_eq!(
            contextual.validate_safety(),
            Err(PolicySafetyError::UnsafeAllowAllCoverage)
        );
        assert_eq!(
            rn28_decide_contextual(&contextual, "node:a", "group:x", Protocol::Any, mesh),
            Decision::Allow
        );
        assert_eq!(
            rn28_decide_contextual(&contextual, "node:a", "group:x", Protocol::Tcp, mesh),
            Decision::Deny
        );

        let single = rn28_plain_set(vec![
            plain_rule("*", "group:x", Protocol::Tcp, RuleAction::Deny),
            plain_rule("*", "group:y", Protocol::Udp, RuleAction::Deny),
            plain_rule("*", "group:z", Protocol::Icmp, RuleAction::Deny),
            rn28_allow("node:a", "*", Protocol::Any),
        ]);
        assert_eq!(single.validate_safety(), Ok(()));
    }

    // ── RN-28 performance lane ─────────────────────────────────────────────
    //
    // The production analyzer is made faster WITHOUT changing a verdict. The
    // proof is differential: `crate::coverage_reference` is the analyzer as the
    // RN-28 patch shipped it, and the tests below run both on the same policies
    // and require identical answers: per side vocabulary, per cell, per abstract
    // pair, the first full cell, and the `validate_safety` verdict including its
    // error variant.

    use crate::coverage_reference as reference;

    /// What one analyzer concludes about one rule list.
    type AnalyzerAnswers = reference::Answers;

    /// The selectors of the seeded random policies: the wildcard and four
    /// named identities.
    const PERF_SELECTORS: [&str; 5] = ["*", "a", "b", "c", "d"];
    /// A wider pool for the larger random policies: repeated spellings, the
    /// empty and the `**` forms, mixed case, tag-like names.
    const PERF_WIDE_SELECTORS: [&str; 16] = [
        "*", "a", "b", "c", "d", "aa", "ab", "ba", "node:x", "group:g", "**", "", "A", "*", "a",
        "b",
    ];
    const PERF_PROTOCOLS: [Protocol; 4] =
        [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Icmp];
    const PERF_ACTIONS: [RuleAction; 2] = [RuleAction::Allow, RuleAction::Deny];

    /// The bound of a cost probe: `release_secs` in a release build,
    /// `debug_secs` in an unoptimized one (`cargo test`), which runs the
    /// same passes many times slower.
    const fn perf_bound(release_secs: u64, debug_secs: u64) -> std::time::Duration {
        std::time::Duration::from_secs(if cfg!(debug_assertions) {
            debug_secs
        } else {
            release_secs
        })
    }

    /// Upper bounds for the cost probes: the pair enumeration that
    /// `crate::coverage_reference` keeps took 28.9 s and 34.5 s in release for
    /// shape B with 2001 rules in two runs (measured 2026-11-24 on the
    /// analyzer of the RN-28 patch). The one-pass analyzer is bound to 1 s for
    /// the 2001-rule shape and 5 s for the ~5000-rule shapes in release
    /// (10 s and 20 s unoptimized).
    const PERF_BOUND_2001: std::time::Duration = perf_bound(1, 10);
    const PERF_BOUND_5000: std::time::Duration = perf_bound(5, 20);

    /// Every policy of a differential run is compared on its verdict, error
    /// variant included. Every Nth policy of the 200k runs is also compared on
    /// vocabularies, per-cell fullness, the first full cell and the decision of
    /// every abstract pair (`deep` mode), which costs several times more; the
    /// smaller runs are deep throughout.
    const PERF_DEEP_EVERY_PLAIN: usize = 8;
    const PERF_DEEP_EVERY_CONTEXTUAL: usize = 40;

    /// Every subset of the five contexts is reachable, the empty subset (the
    /// form that applies to the non-service contexts) included.
    fn perf_random_contexts(rng: &mut PolicyRng) -> Vec<TrafficContext> {
        let mask = rng.below(32);
        super::ALL_TRAFFIC_CONTEXTS
            .iter()
            .copied()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .map(|(_, context)| context)
            .collect()
    }

    fn perf_random_plain(rng: &mut PolicyRng, max_rules: usize, pool: &[&str]) -> Vec<PolicyRule> {
        (0..rng.below(max_rules + 1))
            .map(|_| {
                plain_rule(
                    rng.pick_copy(pool),
                    rng.pick_copy(pool),
                    rng.pick_copy(&PERF_PROTOCOLS),
                    rng.pick_copy(&PERF_ACTIONS),
                )
            })
            .collect()
    }

    fn perf_random_contextual(
        rng: &mut PolicyRng,
        max_rules: usize,
        pool: &[&str],
    ) -> Vec<ContextualPolicyRule> {
        (0..rng.below(max_rules + 1))
            .map(|_| {
                contextual_rule(
                    rng.pick_copy(pool),
                    rng.pick_copy(pool),
                    rng.pick_copy(&PERF_PROTOCOLS),
                    rng.pick_copy(&PERF_ACTIONS),
                    perf_random_contexts(rng),
                )
            })
            .collect()
    }

    /// What the production analyzer concludes about a view list, in the shape
    /// the reference module reports its own conclusions in.
    fn perf_production_answers(
        views: &[super::RuleView<'_>],
        cells: &[super::CoverageCell],
        deep: bool,
    ) -> AnalyzerAnswers {
        let (v_src, v_dst) = super::side_vocabularies(views);
        let pair_decisions = deep.then(|| {
            let sources: Vec<super::AbsId<'_>> = v_src
                .iter()
                .map(|src| super::AbsId::Named(src))
                .chain(std::iter::once(super::AbsId::Fresh))
                .collect();
            let destinations: Vec<super::AbsId<'_>> = v_dst
                .iter()
                .map(|dst| super::AbsId::Named(dst))
                .chain(std::iter::once(super::AbsId::Fresh))
                .collect();
            cells
                .iter()
                .map(|cell| {
                    let analysis = super::cell_analysis(views, *cell);
                    sources
                        .iter()
                        .flat_map(|src| destinations.iter().map(move |dst| (*src, *dst)))
                        .map(|(src, dst)| {
                            super::coverage_decision(views, &analysis, *cell, src, dst)
                        })
                        .collect()
                })
                .collect()
        });
        AnalyzerAnswers {
            src_vocabulary: v_src.iter().map(|src| (*src).to_owned()).collect(),
            dst_vocabulary: v_dst.iter().map(|dst| (*dst).to_owned()).collect(),
            full_cells: cells
                .iter()
                .map(|cell| super::cell_is_fully_allowed(views, *cell, &v_src, &v_dst))
                .collect(),
            first_full_cell: super::effective_allow_all_cell(views, cells)
                .map(|cell| (cell.protocol, cell.context)),
            pair_decisions,
        }
    }

    /// The two analyzers must give the same verdict for one plain policy, and
    /// in `deep` mode the same answer on every cell and pair as well.
    fn perf_diff_plain(rules: &[PolicyRule], deep: bool) {
        let verdict = rn28_plain_set(rules.to_vec()).validate_safety();
        assert_eq!(
            verdict,
            reference::verdict_plain(rules),
            "plain verdict differs for {rules:#?}"
        );
        if deep {
            let views = super::plain_rule_views(rules);
            let cells = super::plain_coverage_cells();
            assert_eq!(
                perf_production_answers(&views, &cells, true),
                reference::answers_plain(rules, true),
                "plain analyzer answers differ for {rules:#?}"
            );
        }
    }

    /// The two analyzers must give the same verdict for one contextual policy,
    /// and in `deep` mode the same answer on every cell and pair as well.
    fn perf_diff_contextual(rules: &[ContextualPolicyRule], deep: bool) {
        let verdict = rn28_contextual_set(rules.to_vec()).validate_safety();
        assert_eq!(
            verdict,
            reference::verdict_contextual(rules),
            "contextual verdict differs for {rules:#?}"
        );
        if deep {
            let views = super::contextual_rule_views(rules);
            let cells = super::contextual_coverage_cells();
            assert_eq!(
                perf_production_answers(&views, &cells, true),
                reference::answers_contextual(rules, true),
                "contextual analyzer answers differ for {rules:#?}"
            );
        }
    }

    /// The two rule blocks of the RN-28 review's cost shapes: `n` rules
    /// `*` -> node:d{i}` and `n` rules `node:s{j}` -> *`, all `Allow`.
    fn perf_shape_blocks(
        n: usize,
        transposed: bool,
        protocol: Protocol,
        contexts: &[TrafficContext],
    ) -> Vec<ContextualPolicyRule> {
        let wildcard_src: Vec<ContextualPolicyRule> = (0..n)
            .map(|i| {
                contextual_rule(
                    "*",
                    &format!("node:d{i:05}"),
                    protocol,
                    RuleAction::Allow,
                    contexts.to_vec(),
                )
            })
            .collect();
        let wildcard_dst: Vec<ContextualPolicyRule> = (0..n)
            .map(|j| {
                contextual_rule(
                    &format!("node:s{j:05}"),
                    "*",
                    protocol,
                    RuleAction::Allow,
                    contexts.to_vec(),
                )
            })
            .collect();
        if transposed {
            wildcard_dst.into_iter().chain(wildcard_src).collect()
        } else {
            wildcard_src.into_iter().chain(wildcard_dst).collect()
        }
    }

    /// Shape A of the RN-28 review's cost probe: the two wildcard blocks alone,
    /// all five contexts. Every abstract pair is allowed, so the policy is
    /// refused at the first cell.
    fn perf_shape_a(n: usize) -> Vec<ContextualPolicyRule> {
        perf_shape_blocks(n, false, Protocol::Any, &super::ALL_TRAFFIC_CONTEXTS)
    }

    /// Shape B of the probe: shape A behind a `Deny node:zzz -> *`. One row of
    /// every cell is denied, so no cell is full, every cell is scanned in full,
    /// and the policy is accepted.
    fn perf_shape_b(n: usize) -> Vec<ContextualPolicyRule> {
        let mut rules = vec![contextual_rule(
            "node:zzz",
            "*",
            Protocol::Any,
            RuleAction::Deny,
            super::ALL_TRAFFIC_CONTEXTS.to_vec(),
        )];
        rules.extend(perf_shape_a(n));
        rules
    }

    /// The third probe shape of the review, both ways: `n * n` rules, every
    /// named source to every named destination, `Allow`. No wildcard names
    /// `Fresh`, so `Fresh` is denied in every cell and the policy is accepted
    /// either way: with `holes == 0` every named pair is allowed; with a
    /// hole, one pair `node:s0 -> node:d0` is denied instead. On the pair
    /// enumeration every cell is scanned in full and each of the `n * n`
    /// pairs costs a scan of the `n * n` rules.
    fn perf_shape_mesh(n: usize, holes: bool) -> Vec<ContextualPolicyRule> {
        (0..n)
            .flat_map(|i| {
                (0..n).map(move |j| {
                    if holes && i == 0 && j == 0 {
                        contextual_rule(
                            "node:s0",
                            "node:d0",
                            Protocol::Any,
                            RuleAction::Deny,
                            super::ALL_TRAFFIC_CONTEXTS.to_vec(),
                        )
                    } else {
                        contextual_rule(
                            &format!("node:s{i:04}"),
                            &format!("node:d{j:04}"),
                            Protocol::Any,
                            RuleAction::Allow,
                            super::ALL_TRAFFIC_CONTEXTS.to_vec(),
                        )
                    }
                })
            })
            .collect()
    }

    /// Small structured policies: the review's cost shapes and their neighbours
    /// (transposed, split by protocol or context, each kind of carve-out deny in
    /// front and at the end), at sizes the shipped analyzer handles quickly.
    fn perf_structured_policies() -> ContextualBattery {
        let all: Vec<TrafficContext> = super::ALL_TRAFFIC_CONTEXTS.to_vec();
        let mesh_only = vec![TrafficContext::Mesh];
        let splits: [&[TrafficContext]; 4] = [&[], &mesh_only, &all[..4], &all];
        let mut policies = Vec::new();
        for n in 1..=5 {
            for transposed in [false, true] {
                for protocol in [Protocol::Any, Protocol::Tcp, Protocol::Udp] {
                    for contexts in splits {
                        policies.push(perf_shape_blocks(n, transposed, protocol, contexts));
                        for carve_out in 0..7 {
                            let deny = |src: &str, dst: &str| {
                                contextual_rule(
                                    src,
                                    dst,
                                    protocol,
                                    RuleAction::Deny,
                                    contexts.to_vec(),
                                )
                            };
                            let rule = match carve_out {
                                0 => deny("node:zzz", "*"),
                                1 => deny("*", "node:d00000"),
                                2 => deny("node:s00000", "node:d00000"),
                                3 => deny("node:d00000", "*"),
                                4 => deny("", "*"),
                                5 => contextual_rule(
                                    "node:zzz",
                                    "*",
                                    Protocol::Udp,
                                    RuleAction::Deny,
                                    all.to_vec(),
                                ),
                                _ => contextual_rule(
                                    "node:zzz",
                                    "*",
                                    Protocol::Any,
                                    RuleAction::Allow,
                                    all.to_vec(),
                                ),
                            };
                            let mut rules = perf_shape_blocks(n, transposed, protocol, contexts);
                            rules.insert(0, rule.clone());
                            policies.push(rules.clone());
                            rules.remove(0);
                            rules.push(rule);
                            policies.push(rules);
                        }
                    }
                }
            }
        }
        for n in 1..=6 {
            policies.push(perf_shape_mesh(n, false));
            policies.push(perf_shape_mesh(n, true));
        }
        policies
    }

    /// Times `validate_safety` of one contextual policy: (verdict, elapsed).
    fn perf_time(
        rules: Vec<ContextualPolicyRule>,
    ) -> (Result<(), PolicySafetyError>, std::time::Duration) {
        let policy = rn28_contextual_set(rules);
        let started = std::time::Instant::now();
        let verdict = policy.validate_safety();
        (verdict, started.elapsed())
    }

    #[test]
    fn rn28_perf_differential_on_rn28_property_generators() {
        let mut plain = rn28_plain_union_battery();
        plain.extend(rn28_plain_accept_battery());
        plain.push(rn28_dead_rules());
        plain.extend(rn28_generated_plain_policies(0x7281_0001, 800, 8));
        plain.extend(rn28_generated_plain_policies(0x524e_3238, 600, 5));
        plain.extend(rn28_generated_plain_policies(0x524e_3239, 4000, 8));
        plain.extend(rn28_generated_plain_policies(0x7065_7266_0010, 4000, 8));
        for rules in &plain {
            perf_diff_plain(rules, true);
        }

        let mut contextual = rn28_contextual_union_battery();
        contextual.extend(rn28_contextual_accept_battery());
        contextual.push(rn28_dead_contextual_rules());
        contextual.extend(rn28_generated_contextual_policies(0x7281_0003, 300, 4));
        contextual.extend(rn28_generated_contextual_policies(0x7281_0004, 800, 8));
        contextual.extend(rn28_generated_contextual_policies(0x524e_3238, 600, 5));
        contextual.extend(rn28_generated_contextual_policies(0x524e_3239, 4000, 8));
        contextual.extend(rn28_generated_contextual_policies(
            0x7065_7266_0011,
            4000,
            8,
        ));
        for rules in &contextual {
            perf_diff_contextual(rules, true);
        }
    }

    #[test]
    fn rn28_perf_differential_on_200k_seeded_random_policies() {
        let mut rng = PolicyRng(0x7065_7266_2001);
        for index in 0..200_000 {
            perf_diff_plain(
                &perf_random_plain(&mut rng, 8, &PERF_SELECTORS),
                index % PERF_DEEP_EVERY_PLAIN == 0,
            );
        }
        let mut rng = PolicyRng(0x7065_7266_2002);
        for index in 0..200_000 {
            perf_diff_contextual(
                &perf_random_contextual(&mut rng, 8, &PERF_SELECTORS),
                index % PERF_DEEP_EVERY_CONTEXTUAL == 0,
            );
        }
    }

    #[test]
    fn rn28_perf_differential_on_large_random_policies() {
        let mut rng = PolicyRng(0x7065_7266_2003);
        for _ in 0..2000 {
            perf_diff_plain(&perf_random_plain(&mut rng, 40, &PERF_WIDE_SELECTORS), true);
        }
        let mut rng = PolicyRng(0x7065_7266_2004);
        for _ in 0..2000 {
            perf_diff_contextual(
                &perf_random_contextual(&mut rng, 40, &PERF_WIDE_SELECTORS),
                true,
            );
        }
    }

    #[test]
    fn rn28_perf_differential_on_structured_shapes() {
        for rules in &perf_structured_policies() {
            perf_diff_contextual(rules, true);
        }
    }

    /// RN-28 review MEDIUM-2, cost probe 1: shape A with 2000 rules (refused)
    /// and shape B with 2001 rules (accepted), each under
    /// [`PERF_BOUND_2001`].
    #[test]
    fn rn28_perf_cost_probe_shape_b_2001_rules() {
        let (verdict, shape_a) = perf_time(perf_shape_a(1000));
        assert_eq!(verdict, Err(PolicySafetyError::UnsafeAllowAllCoverage));
        let (verdict, shape_b) = perf_time(perf_shape_b(1000));
        assert_eq!(verdict, Ok(()));
        eprintln!(
            "rn28_perf cost probe: shape A 2000 rules {shape_a:?}, shape B 2001 rules {shape_b:?}"
        );
        assert!(
            shape_a <= PERF_BOUND_2001 && shape_b <= PERF_BOUND_2001,
            "cost probe over its bound: shape A 2000 rules {shape_a:?}, shape B 2001 rules {shape_b:?}"
        );
    }

    /// Cost probe 2: 5000 rules in each shape (shape A 5000, shape B 5001,
    /// the full mesh 4900, the mesh with a hole 4900), each under
    /// [`PERF_BOUND_5000`].
    #[test]
    fn rn28_perf_cost_probe_5000_rules() {
        let (verdict, shape_a) = perf_time(perf_shape_a(2500));
        assert_eq!(verdict, Err(PolicySafetyError::UnsafeAllowAllCoverage));
        let (verdict, shape_b) = perf_time(perf_shape_b(2500));
        assert_eq!(verdict, Ok(()));
        let (verdict, mesh) = perf_time(perf_shape_mesh(70, false));
        assert_eq!(verdict, Ok(()));
        let (verdict, mesh_hole) = perf_time(perf_shape_mesh(70, true));
        assert_eq!(verdict, Ok(()));
        eprintln!(
            "rn28_perf cost probe: shape A 5000 rules {shape_a:?}, shape B 5001 rules {shape_b:?}, mesh 4900 rules {mesh:?}, mesh with a hole 4900 rules {mesh_hole:?}"
        );
        assert!(
            shape_a <= PERF_BOUND_5000
                && shape_b <= PERF_BOUND_5000
                && mesh <= PERF_BOUND_5000
                && mesh_hole <= PERF_BOUND_5000,
            "cost probe over its bound: shape A 5000 rules {shape_a:?}, shape B 5001 rules {shape_b:?}, mesh 4900 rules {mesh:?}, mesh with a hole 4900 rules {mesh_hole:?}"
        );
    }
}
