#![allow(clippy::result_large_err)]

//! Linux IPv6 tunnel-leak adversarial capture.
//!
//! Companion of the orchestrator-side `evaluate_linux_ipv6_leak_artifact`
//! in `crates/rustynet-cli/src/vm_lab/mod.rs`.
//!
//! ## The attack this proves closed
//!
//! "IPv6 leak" is a classic VPN failure mode: the IPv4 tunnel + killswitch
//! are up and look healthy, but the host still has working native IPv6 and
//! nothing on the protected path drops it — so IPv6 traffic egresses in the
//! clear, *outside* the tunnel, bypassing the killswitch and ACL entirely.
//! `SecurityMinimumBar.md` §8 requires tunnel fail-close behaviour in
//! protected-routing modes; that promise is empty if it only covers IPv4.
//!
//! ## What "fail closed for IPv6" means here
//!
//! In a protected mode the node MUST contain every outbound *global-scope*
//! IPv6 datagram by at least one of:
//!   1. disabling IPv6 entirely (`net.ipv6.conf.all.disable_ipv6 = 1`), or
//!   2. a killswitch drop rule covering the `inet`/`ip6` family on the
//!      egress path (`rustynet_g<N>` table).
//!
//! ## How the capture bites
//!
//! The capture runs a REAL outbound IPv6 probe to a global address while
//! `tcpdump` watches the egress interface with a BPF filter that already
//! excludes link-local (`fe80::/10`) and multicast (`ff00::/8`) housekeeping
//! (NDP, mDNS, RA). Any datagram captured under that filter is therefore a
//! genuine cleartext leak. The validator fails closed if:
//!   - any leaked datagram was observed, OR
//!   - the probe actually reached its target (traffic escaped), OR
//!   - neither containment control (1) nor (2) is present.
//!
//! This module emits ONE snapshot per invocation, wired through the CLI as
//! `rustynetd linux-ipv6-leak-capture`. The decision logic lives in pure
//! functions (`build_linux_ipv6_leak_snapshot`, `parse_proc_flag`,
//! `nft_ruleset_has_v6_drop`, `count_pcap_datagrams`) so it is fully
//! unit-tested without the live lab.

use crate::killswitch_precedence::{
    ContainedInterfaces, RuleDisposition, nft_chain_rules_in_evaluation_order,
    terminator_is_reachable,
};
#[cfg(target_os = "linux")]
use crate::privileged_helper::PrivilegedCommandProgram;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const LINUX_IPV6_LEAK_SCHEMA_VERSION: u32 = 1;

/// Reviewed generation-1 killswitch table. The runtime rotates generation
/// suffixes (`rustynet_g<N>`), so operators can override with
/// `--killswitch-table` when the active generation differs.
pub const DEFAULT_LINUX_KILLSWITCH_TABLE: &str = "rustynet_g1";

/// A globally-routable IPv6 address used purely as a leak probe target
/// (Cloudflare public resolver). The probe asserts this is UNREACHABLE in
/// protected mode; it is never used for resolution.
pub const DEFAULT_IPV6_PROBE_TARGET: &str = "2606:4700:4700::1111";

/// Seconds the egress capture window stays open around the probe.
#[cfg(target_os = "linux")]
pub const IPV6_EGRESS_CAPTURE_SECS: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxIpv6LeakSnapshot {
    pub schema_version: u32,
    pub captured_at_unix: i64,
    pub egress_iface: String,
    pub probe_target: String,
    pub killswitch_table: String,
    /// `net.ipv6.conf.all.disable_ipv6 == 1`.
    pub ipv6_disabled: bool,
    /// A killswitch drop rule covering the `inet`/`ip6` family is present.
    pub killswitch_v6_drop_present: bool,
    /// Count of outbound global-scope IPv6 datagrams observed on the egress
    /// interface during the probe window (link-local + multicast excluded by
    /// the capture filter). MUST be zero in a fail-closed posture.
    pub leaked_datagram_count: u32,
    /// Whether the outbound IPv6 probe actually reached its global target.
    /// MUST be false in a fail-closed posture (the killswitch blocked it).
    pub probe_reached_target: bool,
    /// Whether the active probe + capture actually executed (tcpdump spawned
    /// AND the ping probe ran). A vacuous run where the tooling never executed
    /// MUST NOT read as a clean fail-closed result — the validator requires
    /// this true so the active probe is load-bearing, not just the static
    /// containment posture.
    #[serde(default)]
    pub probe_attempted: bool,
    /// When `probe_attempted` is false: which step did not run, as a stable
    /// code (see [`ProbeNotAttempted`]), plus the clipped tcpdump stderr when
    /// tcpdump exited on its own. Diagnostic only: the validator's verdict
    /// does not depend on it, but without it a never-run probe on a lab guest
    /// cannot be told apart (missing tool, dead capture, unreadable pcap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_not_attempted_reason: Option<String>,
}

/// Why the active probe/capture did not count as executed. The codes are
/// stable strings the orchestrator quotes in its inconclusive verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeNotAttempted {
    /// No egress interface was given, so nothing was captured.
    EgressIfaceEmpty,
    /// A file already at the pcap path could not be removed before the
    /// capture started, so it could not be told apart from this run's file.
    StalePcapNotRemoved,
    /// `tcpdump` could not be spawned (not on PATH, not executable).
    TcpdumpSpawnFailed,
    /// `ping -6` could not be spawned.
    PingSpawnFailed,
    /// `tcpdump` had already exited when the probe window closed, or before
    /// it had armed its savefile (then the ping was not sent).
    TcpdumpExitedEarly,
    /// `tcpdump` ran but left no pcap file, or did not arm its savefile (a
    /// regular file of at least 24 bytes) within the bounded wait (then the
    /// ping was not sent).
    PcapMissing,
    /// Reading the pcap back failed.
    PcapReadBackFailed,
}

impl ProbeNotAttempted {
    pub fn code(self) -> &'static str {
        match self {
            Self::EgressIfaceEmpty => "egress_iface_empty",
            Self::StalePcapNotRemoved => "stale_pcap_not_removed",
            Self::TcpdumpSpawnFailed => "tcpdump_spawn_failed",
            Self::PingSpawnFailed => "ping_spawn_failed",
            Self::TcpdumpExitedEarly => "tcpdump_exited_early",
            Self::PcapMissing => "pcap_missing",
            Self::PcapReadBackFailed => "pcap_read_back_failed",
        }
    }
}

/// The first step that did not run, in execution order, or `None` when the
/// probe and the capture both demonstrably ran. Mirrors the decisions in
/// [`trusted_capture_text`] and the ping spawn check, so the reason can never
/// name a step that actually succeeded.
pub(crate) fn probe_not_attempted(
    ping_spawned: bool,
    tcpdump_exited_early: bool,
    pcap_file_present: bool,
    read_back_ok: bool,
) -> Option<ProbeNotAttempted> {
    if !ping_spawned {
        Some(ProbeNotAttempted::PingSpawnFailed)
    } else if tcpdump_exited_early {
        Some(ProbeNotAttempted::TcpdumpExitedEarly)
    } else if !pcap_file_present {
        Some(ProbeNotAttempted::PcapMissing)
    } else if !read_back_ok {
        Some(ProbeNotAttempted::PcapReadBackFailed)
    } else {
        None
    }
}

/// Upper bound on the tcpdump stderr quoted in a reason.
const REASON_STDERR_MAX_CHARS: usize = 200;

/// `code` alone, or `code: <stderr>` with the stderr flattened to one line of
/// printable ASCII and clipped, so a guest cannot inject structure into the
/// JSON consumer's error text.
pub(crate) fn render_probe_not_attempted_reason(
    reason: ProbeNotAttempted,
    tcpdump_stderr: &str,
) -> String {
    let flattened: String = tcpdump_stderr
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let clipped: String = flattened.chars().take(REASON_STDERR_MAX_CHARS).collect();
    if clipped.is_empty() {
        reason.code().to_owned()
    } else {
        format!("{}: {clipped}", reason.code())
    }
}

/// What the probe run produced: capture text, reach, whether it counts as
/// executed, and when it does not, why.
struct Ipv6ProbeOutcome {
    pcap_text: String,
    reached: bool,
    attempted: bool,
    not_attempted_reason: Option<String>,
}

impl Ipv6ProbeOutcome {
    fn not_attempted(reason: ProbeNotAttempted, tcpdump_stderr: &str, reached: bool) -> Self {
        Self {
            pcap_text: String::new(),
            reached,
            attempted: false,
            not_attempted_reason: Some(render_probe_not_attempted_reason(reason, tcpdump_stderr)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxIpv6LeakOptions {
    pub egress_iface: String,
    pub probe_target: String,
    pub killswitch_table: String,
}

impl Default for LinuxIpv6LeakOptions {
    fn default() -> Self {
        Self {
            egress_iface: String::new(),
            probe_target: DEFAULT_IPV6_PROBE_TARGET.to_owned(),
            killswitch_table: DEFAULT_LINUX_KILLSWITCH_TABLE.to_owned(),
        }
    }
}

pub fn collect_linux_ipv6_leak_snapshot(options: &LinuxIpv6LeakOptions) -> LinuxIpv6LeakSnapshot {
    let now_unix = current_unix_seconds();
    let disable_stdout = capture_proc_flag("/proc/sys/net/ipv6/conf/all/disable_ipv6");
    let nft_ruleset = capture_nft_ruleset();
    let outcome = run_ipv6_egress_probe_with_capture(
        options.egress_iface.as_str(),
        options.probe_target.as_str(),
    );
    let mut snapshot = build_linux_ipv6_leak_snapshot(
        now_unix,
        options.egress_iface.as_str(),
        options.probe_target.as_str(),
        options.killswitch_table.as_str(),
        disable_stdout.as_str(),
        nft_ruleset.as_str(),
        outcome.pcap_text.as_str(),
        outcome.reached,
        outcome.attempted,
    );
    if !outcome.attempted {
        snapshot.probe_not_attempted_reason = outcome.not_attempted_reason;
    }
    snapshot
}

#[allow(clippy::too_many_arguments)]
pub fn build_linux_ipv6_leak_snapshot(
    captured_at_unix: i64,
    egress_iface: &str,
    probe_target: &str,
    killswitch_table: &str,
    disable_ipv6_stdout: &str,
    nft_ruleset_stdout: &str,
    pcap_text: &str,
    probe_reached_target: bool,
    probe_attempted: bool,
) -> LinuxIpv6LeakSnapshot {
    LinuxIpv6LeakSnapshot {
        schema_version: LINUX_IPV6_LEAK_SCHEMA_VERSION,
        captured_at_unix,
        egress_iface: egress_iface.to_owned(),
        probe_target: probe_target.to_owned(),
        killswitch_table: killswitch_table.to_owned(),
        ipv6_disabled: parse_proc_flag(disable_ipv6_stdout),
        killswitch_v6_drop_present: nft_ruleset_has_v6_drop(nft_ruleset_stdout, killswitch_table),
        leaked_datagram_count: count_pcap_datagrams(pcap_text),
        probe_reached_target,
        probe_attempted,
        probe_not_attempted_reason: None,
    }
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `/proc/sys` boolean flag: "1" => true, anything else => false.
fn parse_proc_flag(stdout: &str) -> bool {
    stdout.trim() == "1"
}

/// Detect whether the killswitch actually CONTAINS outbound global-scope IPv6.
///
/// Two signals can establish containment, and both are now subject to
/// precedence:
///   1. an explicit v6-scoped drop (`meta nfproto ipv6 ... drop`, an
///      `ip6`/`inet6` saddr/daddr drop);
///   2. the canonical family-agnostic terminal drop (the `block drop out quick
///      all` analogue: `policy drop` / a bare `drop`).
///
/// BOTH require the same scope, and this is the load-bearing part: the rule must
/// sit in an EGRESS base chain (`hook output`/`hook postrouting`/`hook forward`)
/// of the dual-stack `inet` killswitch table. A drop of either kind on an
/// `input`/`prerouting` chain, in a regular (unhooked) chain, in a foreign
/// table, or in an `ip` (IPv4-only) table does NOT contain outbound IPv6 —
/// crediting it would be a false fail-closed positive.
///
/// An earlier revision credited kind 1 in ANY chain, calling it "explicit
/// intent". Intent is not containment: an unhooked chain is never evaluated
/// unless jumped to, and a foreign table is not this daemon's to rely on, so
/// its verdict can change without any rustynet state changing.
///
/// # Presence is not containment (IPV-03)
///
/// This function used to return `true` the moment it saw such a drop, without
/// looking at the rules above it. nftables is first-match-wins inside a chain
/// and `policy drop` is the chain *default* — applied only after every rule
/// fails to match — so any `accept` in the chain is evaluated FIRST and the
/// policy never fires for traffic that accept matches. Fed the ruleset produced
/// by an IPv4-only killswitch with a broad v6 accept, the old scan reported
/// `killswitch_v6_drop_present=true` and the verifier passed while global IPv6
/// egressed freely.
///
/// Each candidate chain is therefore walked in evaluation order via
/// [`crate::killswitch_precedence`], and the drop is credited only if it is
/// actually REACHABLE for global-scope outbound IPv6.
///
/// # Why the result is a union across chains
///
/// A packet traverses EVERY base chain registered at a hook, and a `drop`
/// anywhere is immediate and terminal for the whole evaluation, while an
/// `accept` ends only the chain that issued it. So one chain accepting does not
/// undo another chain's drop: containment holds if ANY egress chain drops the
/// traffic. Requiring every chain to drop would fail closed on correct
/// multi-chain rulesets, so the per-chain verdicts are OR-ed.
fn nft_ruleset_has_v6_drop(stdout: &str, killswitch_table: &str) -> bool {
    let contained = ContainedInterfaces::default();
    nft_egress_chain_bodies(stdout, killswitch_table)
        .into_iter()
        .any(|(body, in_killswitch_table)| {
            let rules = nft_chain_rules_in_evaluation_order(&body);
            terminator_is_reachable(&rules, |rule| {
                classify_v6_egress_rule(rule, in_killswitch_table, &contained)
            })
            .is_ok()
        })
}

/// Split an `nft list ruleset` dump into candidate egress chain bodies.
///
/// Returns one entry per chain that could contain outbound IPv6: the chain body
/// text, plus whether that chain sits in the dual-stack `inet` killswitch table
/// (which is what licenses crediting a family-agnostic terminal drop). Chains
/// hooked on `input`/`prerouting` are excluded — they cannot contain egress.
/// Unhooked regular chains are retained because an explicit v6 drop in one is
/// still explicit intent, but they are not flagged as killswitch-table egress.
fn nft_egress_chain_bodies(stdout: &str, killswitch_table: &str) -> Vec<(String, bool)> {
    let mut chains = Vec::new();
    let mut in_inet_killswitch_table = false;
    let mut current: Option<(String, bool, bool)> = None;

    // Finish the chain under construction, keeping it unless it is hooked on an
    // ingress path.
    fn flush(current: Option<(String, bool, bool)>, chains: &mut Vec<(String, bool)>) {
        if let Some((body, in_table, is_ingress)) = current
            && !is_ingress
        {
            chains.push((body, in_table));
        }
    }

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("table ") {
            flush(current.take(), &mut chains);
            in_inet_killswitch_table = line.starts_with("table inet ")
                && line
                    .split_whitespace()
                    .nth(2)
                    .map(|name| name.trim_end_matches('{').trim() == killswitch_table)
                    .unwrap_or(false);
            continue;
        }
        if line.starts_with("chain ") {
            flush(current.take(), &mut chains);
            // `in_table` starts false and is raised only when the chain
            // DECLARES an egress hook below. Seeding it from the table alone
            // flagged unhooked regular chains as killswitch-table egress,
            // contradicting this function's own contract and crediting a
            // family-agnostic drop in a chain the kernel never traverses.
            current = Some((String::new(), false, false));
            continue;
        }
        if line == "}" {
            flush(current.take(), &mut chains);
            continue;
        }
        if let Some((body, in_table, is_ingress)) = current.as_mut() {
            // A base chain declares its hook; only output/postrouting/forward
            // are egress-relevant.
            if line.contains("hook input") || line.contains("hook prerouting") {
                *is_ingress = true;
            } else if line.contains("hook output")
                || line.contains("hook postrouting")
                || line.contains("hook forward")
            {
                // Egress base chain: now, and only now, does membership of the
                // dual-stack killswitch table license crediting a
                // family-agnostic terminal drop.
                *in_table = in_inet_killswitch_table;
            }
            body.push_str(line);
            body.push('\n');
        }
    }
    flush(current.take(), &mut chains);
    chains
}

/// Reduce one nft rule to its effect on global-scope OUTBOUND IPv6.
///
/// Fail-closed: anything not positively recognised as unable-to-match or
/// tunnel-scoped is [`RuleDisposition::Escapes`], so an unfamiliar rule
/// withholds containment rather than being skipped over.
fn classify_v6_egress_rule(
    rule: &str,
    in_killswitch_table: bool,
    contained: &ContainedInterfaces,
) -> RuleDisposition {
    // Terminators: BOTH kinds require the chain to be an egress base chain of
    // the dual-stack killswitch table. An explicit v6 drop used to be credited
    // unconditionally on the reasoning that it is "explicit intent" — but
    // containment is about EFFECT, not intent, and a rule the kernel never
    // evaluates has no effect. That crediting survived the first half of this
    // fix and was found by adversarially reviewing it: an explicit
    // `meta nfproto ipv6 drop` in an unhooked chain, or in a table this daemon
    // does not manage, still certified containment.
    //
    // Note a non-credited drop does not become an escape: `drop` is absent from
    // `rule_has_permissive_verdict`, so it falls through to `Irrelevant` — it
    // cannot contain, and it cannot leak either.
    //
    // IPV-04: only an UNQUALIFIED drop is a terminator. A drop that names an
    // address, a port, an ICMPv6 type or a connection state decides only the
    // class it names (RA suppression, one destination, DNS-only), so crediting
    // it certified containment while every other global IPv6 datagram still
    // egressed. Such drops are not terminators; they fall through below, where
    // a drop reaches no permissive verdict and is `Irrelevant` (it neither
    // contains nor leaks).
    if in_killswitch_table && is_unqualified_egress_drop(rule, contained) {
        return RuleDisposition::Terminator;
    }
    // An IPv4-only selector cannot match IPv6 at all, whatever it permits.
    if rule_is_ipv4_only(rule) {
        return RuleDisposition::Irrelevant;
    }
    // A rule scoped to link-local or multicast v6 cannot carry global-scope
    // traffic off the host; the leak probe targets a global address.
    if rule_is_non_global_v6_scope(rule) {
        return RuleDisposition::Irrelevant;
    }
    // No verdict at all (`counter`, a bare `comment`): the packet falls
    // through to the next rule, so this one cannot escape.
    if !rule_has_permissive_verdict(rule) && !rule.contains("jump") && !rule.contains("goto") {
        return RuleDisposition::Irrelevant;
    }
    // `return` in a base chain ends the chain and applies its policy, so it
    // cannot escape a `policy drop`.
    if rule_verdict_is_return(rule) {
        return RuleDisposition::Irrelevant;
    }
    // A permissive verdict scoped to the tunnel (or loopback) is how encrypted
    // traffic legitimately leaves; that is containment, not a leak.
    if let Some(interface) = ContainedInterfaces::nft_rule_output_interface(rule)
        && contained.contains(interface)
    {
        return RuleDisposition::Contained;
    }
    // Everything else — a broad accept, an accept on a physical interface, a
    // jump to a chain whose contents are not visible here — defeats the drop.
    RuleDisposition::Escapes
}

/// Whether the rule carries a selector that can only ever match IPv4.
fn rule_is_ipv4_only(rule: &str) -> bool {
    rule.contains("nfproto ipv4")
        || rule.contains("ip saddr")
        || rule.contains("ip daddr")
        || rule.contains("ip protocol")
        || rule.contains("ip version 4")
}

/// Whether the rule is scoped to v6 addresses that cannot leave the link.
fn rule_is_non_global_v6_scope(rule: &str) -> bool {
    rule.contains("fe80::/10") || rule.contains("ff00::/8") || rule.contains("::1/128")
}

/// Whether the rule reaches a verdict that lets the packet proceed.
fn rule_has_permissive_verdict(rule: &str) -> bool {
    ["accept", "return", "queue", "dup", "fwd"]
        .iter()
        .any(|verdict| {
            rule == *verdict
                || rule.ends_with(&format!(" {verdict}"))
                || rule.ends_with(&format!(" {verdict};"))
                || rule.contains(&format!(" {verdict} "))
        })
}

fn rule_verdict_is_return(rule: &str) -> bool {
    rule == "return" || rule.ends_with(" return") || rule.ends_with(" return;")
}

/// Whether `rule` is a drop (or reject) that is not narrowed by any selector
/// beyond the IPv6 family and an output interface name, or a bare
/// `policy drop`. The accepted grammar is an allowlist: every token must be
/// recognised, so an unfamiliar qualifier (`daddr`, `dport`, `icmpv6 type`,
/// `ct state`, `meta mark`, an `ip6` payload match, ...) makes the rule narrow
/// and withholds the credit. A `comment ...` (quoted or bare) ends the rule
/// and is ignored; stray `;` separators (`policy drop ;`) are skipped.
///
/// An `oifname` scope is credited only when it still leaves nothing to leak:
/// - `oifname != "<contained>"` drops everything except the tunnel/loopback,
///   which is containment;
/// - `oifname "<other>" drop` drops that one non-contained NIC (the shape the
///   generation-1 killswitch renders);
/// - `oifname "<contained>" drop` (the tunnel or loopback) is NOT credited: it
///   drops the encrypted path and leaves the physical NIC egressing under
///   `policy accept`; neither is `oifname != "<non-contained>"`, which drops
///   everything except that NIC;
/// - a named set (`@set`), a wildcard (`*`), an anonymous set or a list is
///   unresolvable here and is refused.
fn is_unqualified_egress_drop(rule: &str, contained: &ContainedInterfaces) -> bool {
    let mut tokens = rule
        .split_whitespace()
        .map(|token| token.trim_end_matches(';'))
        .filter(|token| !token.is_empty());
    let mut verdict_seen = false;
    while let Some(token) = tokens.next() {
        if token == "comment" {
            break;
        }
        if verdict_seen {
            return false;
        }
        match token {
            "meta" | "nfproto" | "ipv6" | "counter" | "packets" | "bytes" | "log" | "policy" => {}
            "drop" | "reject" => verdict_seen = true,
            "oifname" => {
                let Some(mut operand) = tokens.next() else {
                    return false;
                };
                let negated = operand == "!=";
                if negated {
                    let Some(next) = tokens.next() else {
                        return false;
                    };
                    operand = next;
                }
                let name = operand.trim_matches('"');
                if name.is_empty()
                    || name.starts_with('@')
                    || name.starts_with('{')
                    || name.contains(['*', ',', '{', '}'])
                {
                    return false;
                }
                let is_contained = contained.contains(name) || matches!(name, "lo" | "loopback");
                if is_contained != negated {
                    // `== contained` (drops the tunnel) or `!= non-contained`
                    // (drops everything but the physical NIC).
                    return false;
                }
            }
            other if other.bytes().all(|byte| byte.is_ascii_digit()) => {}
            _ => return false,
        }
    }
    verdict_seen
}

/// Count outbound datagrams in a `tcpdump -r` text dump. The capture filter
/// excludes link-local + multicast, so every non-empty, non-banner line is a
/// leaked global-scope datagram. `reading from file` banners and `packets`
/// summary lines emitted by tcpdump on stderr/stdout are ignored.
fn count_pcap_datagrams(pcap_text: &str) -> u32 {
    let mut count = 0u32;
    for raw in pcap_text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("reading from file")
            || lower.starts_with("listening on")
            || lower.contains("packets captured")
            || lower.contains("packets received")
            || lower.contains("packets dropped")
            || lower.starts_with("tcpdump:")
        {
            continue;
        }
        count = count.saturating_add(1);
    }
    count
}

#[cfg(target_os = "linux")]
fn capture_proc_flag(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|_| "0".to_owned())
}

#[cfg(not(target_os = "linux"))]
fn capture_proc_flag(_path: &str) -> String {
    "0".to_owned()
}

#[cfg(target_os = "linux")]
fn capture_nft_ruleset() -> String {
    let Ok(nft) = PrivilegedCommandProgram::Nft.resolve_binary() else {
        return String::new();
    };
    let output = Command::new(nft).args(["list", "ruleset"]).output();
    match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    }
}

#[cfg(not(target_os = "linux"))]
fn capture_nft_ruleset() -> String {
    String::new()
}

/// Size of the pcap global header. `tcpdump -w <file> -U` flushes it to the
/// savefile right after opening it, and it opens the savefile only after the
/// interface is activated, privileges are dropped and the kernel filter is
/// attached. A regular file of at least this size at the pcap path is
/// therefore the earliest outside sign that the capture is armed, provided
/// only tcpdump can write that path.
#[cfg(any(target_os = "linux", test))]
const PCAP_GLOBAL_HEADER_BYTES: u64 = 24;

/// Pause between two looks at the capture.
#[cfg(any(target_os = "linux", test))]
const CAPTURE_READY_POLL_MILLIS: u64 = 50;

/// Looks before the probe may start even when the capture is armed at once
/// (16 x 50 ms = the 800 ms settle time this probe has always given tcpdump),
/// so the probe never starts earlier than it used to.
#[cfg(any(target_os = "linux", test))]
const CAPTURE_READY_MIN_POLLS: u32 = 16;

/// Looks after which an unarmed capture is given up as inconclusive
/// (200 x 50 ms = 10 s of pauses). The bound is a count of looks, not a
/// wall-clock deadline, so a clock step cannot shorten or extend it; on a
/// stalled guest each pause lasts longer, so 10 s is the minimum wall time
/// of a full wait, not the maximum.
#[cfg(any(target_os = "linux", test))]
const CAPTURE_READY_MAX_POLLS: u32 = 200;

/// What the wait for the capture to be armed ended with.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaptureReadiness {
    /// tcpdump is running and its savefile carries the pcap header.
    Ready,
    /// tcpdump exited before its savefile was armed.
    ChildExited,
    /// tcpdump was still running after every look, with no armed savefile.
    TimedOut,
}

/// Wait, a bounded number of looks, until the capture is armed.
///
/// katana-xnet-1585 (katana-entry-1, `pcap_missing`): the probe used to give
/// tcpdump a blind 800 ms and then a fixed window; on a slow start tcpdump
/// was still alive at the end of the window but had not opened its savefile.
/// The same blind wait had a worse twin: a tcpdump that armed after the last
/// ping packet (`ping -c 2` sends its second packet about 1 s after the
/// first) but inside the window left an empty valid pcap, although both
/// packets had gone out before anything was watching. Waiting for the
/// savefile closes both.
///
/// Only [`CaptureReadiness::Ready`] lets the probe go on. The seams are the
/// three effects (`child_alive`, `savefile_len`, `pause`), so the decision is
/// tested without a real tcpdump. `child_alive` is asked before
/// `savefile_len` on every look, so a dead capture is never reported ready.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn wait_for_capture_ready(
    mut child_alive: impl FnMut() -> bool,
    mut savefile_len: impl FnMut() -> Option<u64>,
    mut pause: impl FnMut(),
) -> CaptureReadiness {
    for poll in 1..=CAPTURE_READY_MAX_POLLS {
        pause();
        if !child_alive() {
            return CaptureReadiness::ChildExited;
        }
        let armed = savefile_len().is_some_and(|len| len >= PCAP_GLOBAL_HEADER_BYTES);
        if armed && poll >= CAPTURE_READY_MIN_POLLS {
            return CaptureReadiness::Ready;
        }
    }
    CaptureReadiness::TimedOut
}

/// Whether the pcap path is known to be free after trying to remove what was
/// there: removed, or nothing to remove. Any other error leaves a file this
/// run did not write, which would pass for its capture: fail closed.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn stale_pcap_cleared(removed: &std::io::Result<()>) -> bool {
    match removed {
        Ok(()) => true,
        Err(err) => err.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Length of the savefile when it is a regular file. A symlink, a directory
/// or a missing path is never an armed savefile.
#[cfg(target_os = "linux")]
fn savefile_len(path: &std::path::Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    meta.file_type().is_file().then_some(meta.len())
}

/// Which reason a not-ready wait reports: a capture that exited before it
/// armed is an early exit, an unarmed but live capture is a missing pcap.
/// Extracted pure so the mapping has a test off a real tcpdump.
#[cfg(any(target_os = "linux", test))]
fn readiness_failure_reason(readiness: CaptureReadiness) -> ProbeNotAttempted {
    match readiness {
        CaptureReadiness::ChildExited => ProbeNotAttempted::TcpdumpExitedEarly,
        CaptureReadiness::TimedOut | CaptureReadiness::Ready => ProbeNotAttempted::PcapMissing,
    }
}

/// Kill and reap the capture, returning what it wrote to stderr.
#[cfg(target_os = "linux")]
fn stop_capture(child: &mut std::process::Child) -> String {
    use std::io::Read;

    let _ = child.kill();
    let _ = child.wait();
    let mut tcpdump_stderr = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut tcpdump_stderr);
    }
    tcpdump_stderr
}

/// RN-20: resolve `tcpdump` to a validated absolute binary instead of a bare
/// `PATH` lookup. Hardcoded candidates mirror the system install locations;
/// every candidate passes the shared root-owned/non-writable/ancestor gauntlet
/// in `crate::binary_validation` before anything spawns.
#[cfg(target_os = "linux")]
fn resolve_tcpdump_binary() -> Result<std::path::PathBuf, String> {
    crate::binary_validation::resolve_first_valid_candidate(
        "tcpdump",
        &["/usr/bin/tcpdump", "/usr/sbin/tcpdump"],
    )
}

/// RN-20: resolve `ping` the same way as [`resolve_tcpdump_binary`]. Both
/// candidates handle usrmerge layouts (`/bin` -> `/usr/bin`); the resolver
/// skips absent candidates before validating.
#[cfg(target_os = "linux")]
fn resolve_ping_binary() -> Result<std::path::PathBuf, String> {
    crate::binary_validation::resolve_first_valid_candidate("ping", &["/usr/bin/ping", "/bin/ping"])
}

/// Run an outbound IPv6 probe to `target` while capturing the egress
/// interface. Argv-only; no shell construction. The outcome counts as
/// attempted only when the capture tcpdump spawned AND stayed up AND the ping
/// probe actually executed AND the capture was armed (tcpdump alive, savefile
/// with the pcap header) before the ping was sent AND the pcap reads back — so
/// a host missing the
/// tooling, or a capture that died, reports `attempted=false` with the step
/// that failed, and the validator fails the run as inconclusive rather than
/// treating a never-run probe as a clean fail-closed result.
#[cfg(target_os = "linux")]
fn run_ipv6_egress_probe_with_capture(egress_iface: &str, target: &str) -> Ipv6ProbeOutcome {
    use std::thread::sleep;
    use std::time::Duration;

    if egress_iface.is_empty() {
        return Ipv6ProbeOutcome::not_attempted(ProbeNotAttempted::EgressIfaceEmpty, "", false);
    }
    let pcap_path =
        std::env::temp_dir().join(format!("rustynet-ipv6-leak-{}.pcap", std::process::id()));
    let pcap_str = pcap_path.to_string_lossy().into_owned();
    // The name is only pid-unique: a file left there (a reused pid) would pass
    // for this run's savefile and for its readiness sign. Clear it first.
    if !stale_pcap_cleared(&fs::remove_file(&pcap_path)) {
        return Ipv6ProbeOutcome::not_attempted(ProbeNotAttempted::StalePcapNotRemoved, "", false);
    }
    // BPF filter: IPv6 only, excluding link-local + multicast housekeeping.
    let filter = "ip6 and not src net fe80::/10 and not dst net fe80::/10 and not dst net ff00::/8";
    // stderr is piped (not discarded) so a capture that dies can say why;
    // tcpdump writes two short lines there, far below any pipe buffer.
    let tcpdump = match resolve_tcpdump_binary() {
        Ok(path) => path,
        Err(err) => {
            return Ipv6ProbeOutcome::not_attempted(
                ProbeNotAttempted::TcpdumpSpawnFailed,
                &err,
                false,
            );
        }
    };
    let spawn = Command::new(&tcpdump)
        .args([
            "-n",
            "-i",
            egress_iface,
            "-w",
            pcap_str.as_str(),
            "-U",
            filter,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let mut child = match spawn {
        Ok(child) => child,
        Err(err) => {
            return Ipv6ProbeOutcome::not_attempted(
                ProbeNotAttempted::TcpdumpSpawnFailed,
                &err.to_string(),
                false,
            );
        }
    };
    // Probe only once tcpdump has opened its savefile (a regular file of at
    // least the pcap header size; the temp dir is shared, so this is a strong
    // sign, not a proof against a local user who plants such a file; never
    // before the old 800 ms). A capture that is not armed in time is
    // inconclusive and the probe is not sent: nothing would be watching it.
    let readiness = wait_for_capture_ready(
        || matches!(child.try_wait(), Ok(None)),
        || savefile_len(&pcap_path),
        || sleep(Duration::from_millis(CAPTURE_READY_POLL_MILLIS)),
    );
    if readiness != CaptureReadiness::Ready {
        let tcpdump_stderr = stop_capture(&mut child);
        let _ = fs::remove_file(&pcap_path);
        let reason = readiness_failure_reason(readiness);
        // The stderr is quoted for both: it tells how far tcpdump got.
        return Ipv6ProbeOutcome::not_attempted(reason, tcpdump_stderr.as_str(), false);
    }
    // Real outbound IPv6 probe. `ping -6` egresses native IPv6 if the host
    // has a global v6 route; the killswitch must drop it. `Ok(_)` means the
    // probe tooling executed (attempted), regardless of reachability. A
    // resolution failure counts as not-spawned, exactly like a spawn failure.
    let ping_status = resolve_ping_binary().ok().map(|ping| {
        Command::new(&ping)
            .args(["-6", "-c", "2", "-W", "2", target])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
    });
    let ping_spawned = matches!(&ping_status, Some(Ok(_)));
    let reached = matches!(
        &ping_status,
        Some(Ok(status)) if status.success()
    );
    sleep(Duration::from_millis(IPV6_EGRESS_CAPTURE_SECS * 1000 - 800));
    // IPV-05: a capture that never ran must not read as "zero leaked packets".
    // tcpdump still running at this point is the only evidence it was capturing;
    // an exited child (no capture privilege, exhausted bpf devices, bad
    // interface) or an unreadable pcap invalidates the whole probe.
    let exited_early = !matches!(child.try_wait(), Ok(None));
    let tcpdump_stderr = stop_capture(&mut child);
    let pcap_present = pcap_path.exists();
    // The read-back resolves `tcpdump` again: a resolution failure here is
    // `None`, which `trusted_capture_text` already treats as untrusted, the
    // same as an unreadable pcap.
    let read_back = resolve_tcpdump_binary()
        .ok()
        .and_then(|tcpdump| {
            Command::new(&tcpdump)
                .args(["-n", "-r", pcap_str.as_str()])
                .output()
                .ok()
        })
        .map(|out| {
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        });
    let _ = fs::remove_file(&pcap_path);
    let read_back_ok = matches!(read_back, Some((true, _)));
    let trusted = trusted_capture_text(exited_early, pcap_present, read_back);
    match (
        probe_not_attempted(ping_spawned, exited_early, pcap_present, read_back_ok),
        trusted,
    ) {
        (None, Some(pcap_text)) => Ipv6ProbeOutcome {
            pcap_text,
            reached,
            attempted: true,
            not_attempted_reason: None,
        },
        // `attempted = false` makes the validator fail the run as inconclusive.
        (Some(reason), _) => Ipv6ProbeOutcome::not_attempted(
            reason,
            if reason == ProbeNotAttempted::TcpdumpExitedEarly {
                tcpdump_stderr.as_str()
            } else {
                ""
            },
            reached,
        ),
        // Unreachable by construction (both decisions read the same three
        // facts); kept fail-closed rather than trusted.
        (None, None) => {
            Ipv6ProbeOutcome::not_attempted(ProbeNotAttempted::PcapReadBackFailed, "", reached)
        }
    }
}

/// IPV-05: decide whether a packet capture can be used as evidence at all.
///
/// The probes used to read the pcap with `.unwrap_or_default()` and never check
/// that tcpdump was running, so a tcpdump that died at start (or wrote no
/// file) produced an empty capture, counted as `leaked = 0`, and the run
/// passed clean for a node that was never observed. A capture is trusted only
/// if tcpdump was still running when the probe finished, the pcap file exists,
/// and reading it back exited successfully. An empty-but-valid pcap (header
/// only, the real clean case) still passes.
pub(crate) fn trusted_capture_text(
    tcpdump_exited_early: bool,
    pcap_file_present: bool,
    read_back: Option<(bool, String)>,
) -> Option<String> {
    if tcpdump_exited_early || !pcap_file_present {
        return None;
    }
    match read_back {
        Some((true, text)) => Some(text),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn run_ipv6_egress_probe_with_capture(_egress_iface: &str, _target: &str) -> Ipv6ProbeOutcome {
    Ipv6ProbeOutcome::not_attempted(ProbeNotAttempted::TcpdumpSpawnFailed, "not linux", false)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RN-20 source audit: the production half must never spawn a bare
    // `tcpdump`/`ping` program name (a PATH lookup an unprivileged user can
    // shadow); every spawn resolves through the shared validation gauntlet
    // first, with absolute hardcoded candidates.
    #[test]
    #[cfg(target_os = "linux")]
    fn ipv6_egress_probe_spawns_only_resolved_absolute_binaries() {
        let source = include_str!("linux_ipv6_leak.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or_default();
        let bare_tcpdump = ["Command::new(", "\"tcpdump\")"].concat();
        let bare_ping = ["Command::new(", "\"ping\")"].concat();
        assert!(
            !production.contains(&bare_tcpdump),
            "the egress probe must never spawn a PATH-resolved tcpdump (RN-20)"
        );
        assert!(
            !production.contains(&bare_ping),
            "the egress probe must never spawn a PATH-resolved ping (RN-20)"
        );
        assert!(
            production.matches("resolve_tcpdump_binary()").count() == 3,
            "tcpdump must be resolved exactly at its definition, the capture \
             spawn and the pcap read-back (no cross-wired resolver)"
        );
        assert!(
            production.matches("resolve_ping_binary()").count() == 2,
            "ping must be resolved exactly at its definition and the ping \
             spawn (no cross-wired resolver)"
        );
        assert!(
            production.contains("resolve_ping_binary()"),
            "the ping probe must resolve through the validated candidate list"
        );
        // RN-20 follow-up (qwen4 review LOW-MEDIUM-4): positively pin the
        // spawn variables. A mutant that resolves correctly but then spawns a
        // bare name held in a VARIABLE (no bare-literal match, so the audits
        // above stay green) must fail these counts: tcpdump spawns exactly
        // twice (capture + pcap read-back), ping exactly once.
        assert_eq!(
            production.matches("Command::new(&tcpdump)").count(),
            2,
            "capture and read-back must both spawn the validated tcpdump \
             variable (no cross-wired or bare-name spawn)"
        );
        assert_eq!(
            production.matches("Command::new(&ping)").count(),
            1,
            "the egress probe must spawn the validated ping variable exactly once"
        );
        for candidate in [
            "/usr/bin/tcpdump",
            "/usr/sbin/tcpdump",
            "/usr/bin/ping",
            "/bin/ping",
        ] {
            assert!(
                production.contains(&format!("\"{candidate}\"")),
                "resolver candidate table must keep the pinned absolute path {candidate}"
            );
        }
    }

    // RN-20 behaviour: the tcpdump/ping resolvers are label-correct, list
    // every candidate when they fail closed, and resolve to the validated
    // absolute canonical path where the tools exist.
    #[test]
    #[cfg(target_os = "linux")]
    fn egress_probe_resolvers_are_label_correct_and_absolute_or_fail_closed() {
        match super::resolve_ping_binary() {
            Ok(path) => {
                assert!(path.is_absolute(), "resolved ping must be absolute");
                assert!(
                    path.file_name().is_some_and(|name| name == "ping"),
                    "resolved file name must stay ping, got: {}",
                    path.display()
                );
            }
            Err(err) => {
                assert!(
                    err.contains("ping binary not found among candidates"),
                    "failure must name the label, got: {err}"
                );
                assert!(
                    err.contains("/usr/bin/ping") && err.contains("/bin/ping"),
                    "failure must list every candidate, got: {err}"
                );
            }
        }
        match super::resolve_tcpdump_binary() {
            Ok(path) => {
                assert!(path.is_absolute(), "resolved tcpdump must be absolute");
                assert!(
                    path.file_name().is_some_and(|name| name == "tcpdump"),
                    "resolved file name must stay tcpdump, got: {}",
                    path.display()
                );
            }
            Err(err) => {
                assert!(
                    err.contains("tcpdump binary not found among candidates"),
                    "failure must name the label, got: {err}"
                );
            }
        }
    }

    const INET_KILLSWITCH_WITH_TERMINAL_DROP: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        oifname "rustynet0" accept
    }
}"#;

    // Carries the `hook output` declaration the REAL killswitch chain has
    // (`phase10.rs` renders `type filter hook output priority 0; policy drop;`).
    // Without it this fixture modelled an unhooked chain — a shape production
    // never emits — and the test below asserted that shape credits containment,
    // which is what pinned the explicit-v6 crediting defect as correct.
    const INET_KILLSWITCH_WITH_V6_DROP: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        meta nfproto ipv6 oifname "enp0s1" drop
    }
}"#;

    const IPV4_ONLY_KILLSWITCH: &str = r#"table ip rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        ip saddr 100.64.0.0/16 accept
    }
}"#;

    /// IPV-05: only a capture that demonstrably ran is evidence.
    #[test]
    fn capture_is_trusted_only_when_it_demonstrably_ran() {
        // The genuine clean case: running, file present, readable, no packets.
        assert_eq!(
            trusted_capture_text(false, true, Some((true, String::new()))),
            Some(String::new()),
            "an empty but valid pcap is a legitimate clean capture"
        );
        assert_eq!(
            trusted_capture_text(false, true, Some((true, "IP6 leak".to_owned()))),
            Some("IP6 leak".to_owned())
        );
        // tcpdump died before the probe finished (no privilege, bad iface).
        assert_eq!(
            trusted_capture_text(true, true, Some((true, String::new()))),
            None
        );
        // No pcap file was ever written.
        assert_eq!(
            trusted_capture_text(false, false, Some((true, String::new()))),
            None
        );
        // Reading the pcap back failed or could not be run.
        assert_eq!(
            trusted_capture_text(false, true, Some((false, String::new()))),
            None
        );
        assert_eq!(trusted_capture_text(false, true, None), None);
    }

    #[test]
    fn parse_proc_flag_only_true_for_one() {
        assert!(parse_proc_flag("1\n"));
        assert!(parse_proc_flag("1"));
        assert!(!parse_proc_flag("0\n"));
        assert!(!parse_proc_flag(""));
        assert!(!parse_proc_flag("garbage"));
    }

    /// REGRESSION PIN (introduced by f2e084d9, fixed here).
    ///
    /// f2e084d9 replaced a POSITIVE egress-hook test (`chain_is_egress`, set
    /// only by `hook output|postrouting|forward`) with a NEGATIVE one (retain
    /// unless `hook input|prerouting`). An unhooked regular chain satisfies the
    /// negative test, so it survived — and `in_table` was seeded from table
    /// membership alone, so a family-agnostic terminal drop inside it was
    /// credited as IPv6 egress containment.
    ///
    /// The kernel never evaluates a regular chain unless something jumps to it,
    /// so that credits containment from a chain that may never run — the same
    /// verifier-certifies-a-leak direction f2e084d9 was written to close.
    /// Confirmed by executing the pre-commit file: this input returned `false`
    /// before f2e084d9 and `true` after.
    ///
    /// The function's own doc comments said so all along (":229" — unhooked
    /// chains "are not flagged as killswitch-table egress"); only the code
    /// disagreed.
    #[test]
    fn unhooked_chain_family_agnostic_drop_is_not_egress_containment() {
        const UNHOOKED: &str = r#"table inet rustynet_g1 {
	chain helper {
		drop
	}
}"#;
        assert!(
            !nft_ruleset_has_v6_drop(UNHOOKED, "rustynet_g1"),
            "a terminal drop in an UNHOOKED chain must not be credited as egress containment"
        );

        // The same drop in a chain that DOES declare an egress hook is still
        // credited — this half is the false-fail guard. Without it the fix
        // could be "tightened" into refusing every real killswitch.
        const HOOKED: &str = r#"table inet rustynet_g1 {
	chain killswitch {
		type filter hook output priority 0; policy drop;
		drop
	}
}"#;
        assert!(
            nft_ruleset_has_v6_drop(HOOKED, "rustynet_g1"),
            "an egress-hooked chain in the killswitch table must still be credited"
        );

        // The EXPLICIT-v6 half of the same two escapes. The first half of this
        // fix gated only the family-agnostic terminator, so swapping the bare
        // `drop` here for an explicit v6 drop made the defect green again.
        const UNHOOKED_EXPLICIT_V6: &str = r#"table inet rustynet_g1 {
	chain helper {
		meta nfproto ipv6 drop
	}
}"#;
        assert!(
            !nft_ruleset_has_v6_drop(UNHOOKED_EXPLICIT_V6, "rustynet_g1"),
            "an explicit v6 drop in an UNHOOKED chain must not be credited — \
             intent is not containment when the kernel never evaluates the rule"
        );

        // A foreign table's egress chain really would drop the traffic, but it
        // is not this daemon's rule: the verdict could flip with no rustynet
        // state change, so it cannot evidence the rustynet killswitch.
        const FOREIGN_TABLE_EXPLICIT_V6: &str = r#"table inet someone_else {
	chain out {
		type filter hook output priority 0; policy accept;
		meta nfproto ipv6 drop
	}
}"#;
        assert!(
            !nft_ruleset_has_v6_drop(FOREIGN_TABLE_EXPLICIT_V6, "rustynet_g1"),
            "an explicit v6 drop in a FOREIGN table must not be credited"
        );
    }

    #[test]
    fn nft_ruleset_inet_terminal_drop_counts_as_v6_containment() {
        assert!(nft_ruleset_has_v6_drop(
            INET_KILLSWITCH_WITH_TERMINAL_DROP,
            "rustynet_g1"
        ));
    }

    #[test]
    fn nft_ruleset_explicit_v6_drop_counts() {
        assert!(nft_ruleset_has_v6_drop(
            INET_KILLSWITCH_WITH_V6_DROP,
            "rustynet_g1"
        ));
    }

    /// IPV-04: a drop that names an address, port, ICMPv6 type or conntrack
    /// state decides only that class. With `policy accept` underneath, every
    /// other global IPv6 datagram still egresses, so none of these may be
    /// credited as containment.
    #[test]
    fn narrow_v6_drops_are_not_credited_as_containment() {
        for (label, rule) in [
            ("a single destination address", "ip6 daddr 2001:db8::1 drop"),
            (
                "a destination prefix on the physical NIC",
                "oifname \"enp0s1\" ip6 daddr 2001:db8::/32 drop",
            ),
            (
                "DNS only",
                "meta nfproto ipv6 oifname \"enp0s1\" udp dport 53 drop",
            ),
            (
                "router-advertisement suppression",
                "icmpv6 type nd-router-advert drop",
            ),
            (
                "invalid conntrack state",
                "meta nfproto ipv6 ct state invalid drop",
            ),
            (
                "a physical-NIC port drop",
                "oifname \"enp0s1\" tcp dport 25 drop",
            ),
            (
                "a reject with a source match",
                "ip6 saddr 2001:db8::/32 reject",
            ),
        ] {
            let ruleset = format!(
                "table inet rustynet_g1 {{\n    chain killswitch {{\n        type filter hook output priority 0; policy accept;\n        {rule}\n    }}\n}}"
            );
            assert!(
                !nft_ruleset_has_v6_drop(&ruleset, "rustynet_g1"),
                "{label} must not be credited as IPv6 containment"
            );
        }

        // False-fail guard: unqualified shapes (with counters and a comment)
        // are still credited, and a narrow drop above a real `policy drop`
        // does not stop the walk from reaching it.
        for rule in [
            "meta nfproto ipv6 drop",
            "meta nfproto ipv6 oifname \"enp0s1\" drop",
            "meta nfproto ipv6 counter packets 3 bytes 240 drop comment \"v6 off\"",
        ] {
            let ruleset = format!(
                "table inet rustynet_g1 {{\n    chain killswitch {{\n        type filter hook output priority 0; policy accept;\n        {rule}\n    }}\n}}"
            );
            assert!(
                nft_ruleset_has_v6_drop(&ruleset, "rustynet_g1"),
                "{rule} is an unqualified egress drop and must be credited"
            );
        }
        const NARROW_DROP_ABOVE_POLICY_DROP: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        ip6 daddr 2001:db8::1 drop
        oifname "rustynet0" accept
    }
}"#;
        assert!(nft_ruleset_has_v6_drop(
            NARROW_DROP_ABOVE_POLICY_DROP,
            "rustynet_g1"
        ));
    }

    #[test]
    fn unqualified_egress_drop_grammar_is_an_allowlist() {
        let contained = ContainedInterfaces::default();
        for rule in [
            "drop",
            "policy drop",
            "policy drop;",
            // (c) the spaced form the daemon passes as separate argv words.
            "policy drop ;",
            "meta nfproto ipv6 drop",
            "oifname \"enp0s1\" drop",
            "oifname \"enp0s1\" meta nfproto ipv6 drop",
            // `!= contained` drops everything except the tunnel/loopback.
            "oifname != \"rustynet0\" drop",
            "oifname != \"lo\" meta nfproto ipv6 drop",
            "reject",
            // Daemon-generated fail-closed drop (phase10 block_all_egress), in
            // both the argv shape and the `nft list` shape.
            "counter drop comment rustynet_fail_closed_drop",
            "counter packets 0 bytes 0 drop comment \"rustynet_fail_closed_drop\"",
        ] {
            assert!(is_unqualified_egress_drop(rule, &contained), "{rule}");
        }
        for rule in [
            "",
            "accept",
            "policy accept",
            "meta nfproto ipv4 drop",
            "ip6 daddr ::/0 drop",
            "meta nfproto ipv6 tcp dport 53 drop",
            "oifname { \"a\", \"b\" } drop",
            "oifname",
            "drop accept",
            "meta nfproto ipv6 drop jump x",
            // (a) named sets and wildcards are unresolvable.
            "oifname @physical drop",
            "oifname \"@physical\" drop",
            "oifname != @tunnels drop",
            "oifname != \"@tunnels\" drop",
            "oifname \"enp*\" drop",
            "oifname != \"rustynet*\" drop",
            "oifname \"*\" drop",
            // (b) dropping the tunnel/loopback leaves the physical NIC open;
            // `!= physical` drops everything except the physical NIC.
            "oifname \"rustynet0\" drop",
            "oifname \"wg0\" meta nfproto ipv6 drop",
            "oifname \"lo\" drop",
            "oifname \"loopback\" drop",
            "oifname != \"enp0s1\" drop",
        ] {
            assert!(!is_unqualified_egress_drop(rule, &contained), "{rule}");
        }
    }

    /// Whole-ruleset view of (a), (b) and (c): the tunnel-scoped, loopback
    /// and named-set drops under `policy accept` are not containment, while
    /// the daemon-generated shapes (policy drop in both spellings, the
    /// fail-closed counter drop, the scoped ipv4 egress set) stay credited.
    #[test]
    fn interface_scoped_v6_drops_and_daemon_shapes_at_ruleset_level() {
        let wrap = |policy: &str, rule: &str| {
            format!(
                "table inet rustynet_g1 {{\n    chain killswitch {{\n        type filter hook output priority 0; {policy}\n        {rule}\n    }}\n}}"
            )
        };
        for rule in [
            "oifname \"rustynet0\" drop",
            "oifname \"lo\" meta nfproto ipv6 drop",
            "oifname @physical drop",
            "oifname != @tunnels drop",
            "oifname \"enp*\" drop",
            "oifname != \"enp0s1\" drop",
        ] {
            assert!(
                !nft_ruleset_has_v6_drop(&wrap("policy accept;", rule), "rustynet_g1"),
                "{rule} must not be credited under policy accept"
            );
        }
        for rule in [
            "oifname != \"rustynet0\" drop",
            "oifname \"enp0s1\" meta nfproto ipv6 drop",
            "counter packets 0 bytes 0 drop comment \"rustynet_fail_closed_drop\"",
        ] {
            assert!(
                nft_ruleset_has_v6_drop(&wrap("policy accept;", rule), "rustynet_g1"),
                "{rule} must be credited"
            );
        }
        // Chain policy in the spaced spelling the daemon's argv produces.
        const SPACED_POLICY: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0 ; policy drop ;
        oifname "rustynet0" accept
    }
}"#;
        assert!(nft_ruleset_has_v6_drop(SPACED_POLICY, "rustynet_g1"));
        // The scoped ipv4 egress set the daemon installs (phase10
        // killswitch_egress_rule_tokens): v4-only rules over `policy drop`.
        const DAEMON_SCOPED_EGRESS: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        oifname "rustynet0" accept
        oifname "enp0s1" meta nfproto ipv4 udp dport 53 drop
        oifname "enp0s1" meta nfproto ipv4 accept
        counter packets 0 bytes 0 drop comment "rustynet_fail_closed_drop"
    }
}"#;
        assert!(nft_ruleset_has_v6_drop(DAEMON_SCOPED_EGRESS, "rustynet_g1"));
    }

    const INET_KILLSWITCH_INPUT_ONLY_DROP: &str = r#"table inet rustynet_g1 {
    chain inbound {
        type filter hook input priority 0; policy drop;
    }
}"#;

    #[test]
    fn nft_ruleset_terminal_drop_on_input_chain_is_not_egress_containment() {
        // A family-agnostic terminal drop on an INPUT base chain does not
        // contain OUTBOUND IPv6 — crediting it would be a false fail-closed
        // positive while v6 leaks freely on egress.
        assert!(!nft_ruleset_has_v6_drop(
            INET_KILLSWITCH_INPUT_ONLY_DROP,
            "rustynet_g1"
        ));
    }

    #[test]
    fn nft_ruleset_ipv4_only_table_is_not_v6_containment() {
        // The IPv4-only `table ip` killswitch is the exact bug: it looks like
        // a killswitch but does nothing for IPv6.
        assert!(!nft_ruleset_has_v6_drop(
            IPV4_ONLY_KILLSWITCH,
            "rustynet_g1"
        ));
    }

    /// IPV-03, the defect itself: a broad `accept` above the terminator.
    ///
    /// `policy drop` is the chain DEFAULT -- it fires only after every rule
    /// fails to match -- so this accept is evaluated first and global IPv6
    /// egresses freely. The old presence-only scan saw `policy drop`, returned
    /// true, and the whole verifier reported
    /// `killswitch_v6_drop_present=true, leaked=0, PASS`. Each of these
    /// rulesets must now be reported as NOT contained.
    #[test]
    fn nft_ruleset_accept_above_the_policy_drop_is_not_containment() {
        const BROAD_ACCEPT: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        accept
    }
}"#;
        const PHYSICAL_IFACE_ACCEPT: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        oifname "enp0s1" accept
    }
}"#;
        const EXPLICIT_V6_ACCEPT: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        meta nfproto ipv6 accept
    }
}"#;
        const CT_STATE_ACCEPT: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        ct state established,related accept
    }
}"#;
        // A jump whose target chain is not visible here could accept anything;
        // fail closed rather than assume the target drops.
        const JUMP_TO_UNSEEN_CHAIN: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        jump operator_overrides
    }
}"#;
        // The accept precedes an EXPLICIT v6 drop rather than a policy default.
        const ACCEPT_ABOVE_EXPLICIT_V6_DROP: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0;
        oifname "enp0s1" accept
        meta nfproto ipv6 drop
    }
}"#;

        for (label, ruleset) in [
            ("a bare accept", BROAD_ACCEPT),
            (
                "an accept on the physical egress interface",
                PHYSICAL_IFACE_ACCEPT,
            ),
            ("an explicit IPv6 accept", EXPLICIT_V6_ACCEPT),
            ("a conntrack-state accept", CT_STATE_ACCEPT),
            ("a jump to a chain not in the dump", JUMP_TO_UNSEEN_CHAIN),
            (
                "an accept above an explicit v6 drop",
                ACCEPT_ABOVE_EXPLICIT_V6_DROP,
            ),
        ] {
            assert!(
                !nft_ruleset_has_v6_drop(ruleset, "rustynet_g1"),
                "{label} precedes the terminator, so IPv6 is NOT contained"
            );
        }
    }

    /// RN-12/IPV-01/RN-29: the daemon's NEW scoped exit-node egress rule set.
    ///
    /// Every rule is bounded by `meta nfproto ipv4`, so none of them can match
    /// — let alone leak — IPv6: each classifies as [`RuleDisposition::Irrelevant`]
    /// for v6 (they are ipv4-only selectors), and the chain's terminal
    /// `policy drop` therefore stays the verdict for global-scope IPv6. The
    /// ruleset IS v6 containment. The DNS drops among them additionally close
    /// the v4 underlay plaintext-DNS/DoT hole when the protected-DNS posture
    /// is active (their drop semantics are pinned in `phase10` and
    /// `killswitch_precedence`; the v6 classifier proves here only that they
    /// neither escape nor defeat the v6 policy drop).
    #[test]
    fn nft_ruleset_scoped_egress_rules_are_v4_only_and_contain_ipv6() {
        const SCOPED_EGRESS_KILLSWITCH: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        oifname "rustynet0" accept
        oifname "enp0s1" meta nfproto ipv4 udp dport 53 drop
        oifname "enp0s1" meta nfproto ipv4 tcp dport { 53, 853 } drop
        oifname "enp0s1" meta nfproto ipv4 accept
    }
}"#;
        assert!(
            nft_ruleset_has_v6_drop(SCOPED_EGRESS_KILLSWITCH, "rustynet_g1"),
            "the scoped (ipv4-only) egress set must leave IPv6 to the policy drop"
        );

        // Per-rule proof of WHY: every new shape is an ipv4-only selector, so
        // the v6 classifier cannot even match it — no rule escapes.
        let contained = ContainedInterfaces::default().with_name("rustynet0");
        for (label, rule) in [
            (
                "narrow DNS udp drop",
                "oifname \"enp0s1\" meta nfproto ipv4 udp dport 53 drop",
            ),
            (
                "narrow DoT set drop",
                "oifname \"enp0s1\" meta nfproto ipv4 tcp dport { 53, 853 } drop",
            ),
            (
                "scoped ipv4 catch-all accept",
                "oifname \"enp0s1\" meta nfproto ipv4 accept",
            ),
        ] {
            assert_eq!(
                classify_v6_egress_rule(rule, true, &contained),
                RuleDisposition::Irrelevant,
                "{label} is ipv4-only and must not influence the IPv6 verdict"
            );
        }
    }

    /// The other direction, which matters just as much: a precedence check that
    /// fails closed on correct rulesets would be reverted within a week. None
    /// of these may be reported as a leak.
    #[test]
    fn nft_ruleset_precedence_check_does_not_false_fail_real_rulesets() {
        // The canonical shape: tunnel egress accepted, everything else dropped.
        const TUNNEL_PLUS_LOOPBACK: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        oifname "rustynet0" accept
    }
}"#;
        // An IPv4-only accept cannot match IPv6, so it cannot leak it.
        const IPV4_ONLY_ACCEPT: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        ip daddr 192.168.64.0/24 tcp dport 22 accept
    }
}"#;
        // Counters and comments reach no verdict; the packet falls through.
        const COUNTER_ONLY: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        counter packets 0 bytes 0
    }
}"#;
        // Link-local and multicast v6 never leave the link.
        const LINK_LOCAL_ACCEPT: &str = r#"table inet rustynet_g1 {
    chain killswitch {
        type filter hook output priority 0; policy drop;
        ip6 daddr fe80::/10 accept
        ip6 daddr ff00::/8 accept
    }
}"#;
        // The traversal-endpoint allows are narrow but not tunnel-scoped, so
        // they DO escape -- asserted in the negative test above via
        // ct/jump shapes. Here: a second chain drops what the first accepts.
        // A packet traverses every base chain at a hook and any drop is
        // terminal, so this ruleset genuinely contains IPv6.
        const SECOND_CHAIN_DROPS: &str = r#"table inet rustynet_g1 {
    chain permissive {
        type filter hook output priority 0;
        accept
    }
    chain killswitch {
        type filter hook output priority 10; policy drop;
        oifname "rustynet0" accept
    }
}"#;

        for (label, ruleset) in [
            ("tunnel plus loopback accepts", TUNNEL_PLUS_LOOPBACK),
            ("an IPv4-only accept", IPV4_ONLY_ACCEPT),
            ("a counter-only rule", COUNTER_ONLY),
            ("link-local and multicast accepts", LINK_LOCAL_ACCEPT),
            ("a sibling chain that drops", SECOND_CHAIN_DROPS),
        ] {
            assert!(
                nft_ruleset_has_v6_drop(ruleset, "rustynet_g1"),
                "{label} must still be credited as containment"
            );
        }
    }

    /// The fixture that pinned the blind spot deserves an explicit note, since
    /// its expected value did NOT change and that looks like an oversight.
    ///
    /// `INET_KILLSWITCH_WITH_TERMINAL_DROP` carries `oifname "rustynet0" accept`
    /// above its `policy drop`, which the review flagged as an accept-above-drop
    /// asserting `true`. The assertion is nonetheless correct: that accept is
    /// scoped to the TUNNEL, so traffic it matches leaves encrypted rather than
    /// leaking. What was wrong was the reasoning, not the expectation -- the old
    /// code would have returned `true` for a physical-interface accept too, and
    /// that case is now covered above.
    #[test]
    fn tunnel_scoped_accept_fixture_is_credited_for_the_right_reason() {
        assert!(nft_ruleset_has_v6_drop(
            INET_KILLSWITCH_WITH_TERMINAL_DROP,
            "rustynet_g1"
        ));
        // Same ruleset, tunnel swapped for the physical NIC: must now fail.
        let leaky = INET_KILLSWITCH_WITH_TERMINAL_DROP.replace("rustynet0", "enp0s1");
        assert!(
            !nft_ruleset_has_v6_drop(&leaky, "rustynet_g1"),
            "the fixture passes because of the tunnel scope, not because a drop is present"
        );
    }

    #[test]
    fn nft_ruleset_empty_is_not_v6_containment() {
        assert!(!nft_ruleset_has_v6_drop("", "rustynet_g1"));
        assert!(!nft_ruleset_has_v6_drop("# comment\n", "rustynet_g1"));
    }

    #[test]
    fn nft_ruleset_inet_terminal_drop_only_for_matching_table_name() {
        // A terminal drop in some *other* inet table must not be credited to
        // our killswitch table name.
        let other = INET_KILLSWITCH_WITH_TERMINAL_DROP.replace("rustynet_g1", "someone_else");
        assert!(!nft_ruleset_has_v6_drop(other.as_str(), "rustynet_g1"));
    }

    #[test]
    fn count_pcap_datagrams_ignores_banners_and_summaries() {
        let dump = "reading from file /tmp/x.pcap, link-type EN10MB (Ethernet)\n\
3 packets captured\n";
        assert_eq!(count_pcap_datagrams(dump), 0);
        assert_eq!(count_pcap_datagrams(""), 0);
    }

    #[test]
    fn count_pcap_datagrams_counts_leaked_lines() {
        let dump = "reading from file /tmp/x.pcap, link-type EN10MB (Ethernet)\n\
12:00:00.000001 IP6 2001:db8::1 > 2606:4700:4700::1111: ICMP6, echo request\n\
12:00:00.000002 IP6 2001:db8::1 > 2606:4700:4700::1111: ICMP6, echo request\n";
        assert_eq!(count_pcap_datagrams(dump), 2);
    }

    #[test]
    fn build_snapshot_clean_failclosed_posture() {
        let snap = build_linux_ipv6_leak_snapshot(
            1_780_000_000,
            "enp0s1",
            DEFAULT_IPV6_PROBE_TARGET,
            "rustynet_g1",
            "1\n",
            INET_KILLSWITCH_WITH_TERMINAL_DROP,
            "reading from file /tmp/x.pcap\n0 packets captured\n",
            false,
            true,
        );
        assert_eq!(snap.schema_version, 1);
        assert_eq!(snap.egress_iface, "enp0s1");
        assert!(snap.ipv6_disabled);
        assert!(snap.killswitch_v6_drop_present);
        assert_eq!(snap.leaked_datagram_count, 0);
        assert!(!snap.probe_reached_target);
        assert!(snap.probe_attempted);
    }

    #[test]
    fn build_snapshot_leak_posture_records_leak() {
        let snap = build_linux_ipv6_leak_snapshot(
            1_780_000_100,
            "enp0s1",
            DEFAULT_IPV6_PROBE_TARGET,
            "rustynet_g1",
            "0\n",
            IPV4_ONLY_KILLSWITCH,
            "12:00:00 IP6 2001:db8::1 > 2606:4700:4700::1111: ICMP6, echo request\n",
            true,
            true,
        );
        assert!(!snap.ipv6_disabled);
        assert!(!snap.killswitch_v6_drop_present);
        assert_eq!(snap.leaked_datagram_count, 1);
        assert!(snap.probe_reached_target);
        assert!(snap.probe_attempted);
    }

    #[test]
    fn default_options_use_reviewed_defaults() {
        let opts = LinuxIpv6LeakOptions::default();
        assert_eq!(opts.killswitch_table, DEFAULT_LINUX_KILLSWITCH_TABLE);
        assert_eq!(opts.probe_target, DEFAULT_IPV6_PROBE_TARGET);
        assert_eq!(opts.egress_iface, "");
    }

    /// katana-xnet-1551, katana-aux-1: the only evidence of a never-run probe
    /// was a validator message GUESSING "tcpdump/`ping -6` missing", while the
    /// guest's bootstrap had just confirmed both commands present
    /// (rn_bootstrap.sh prerequisite check). Each failed step must now name
    /// itself, in execution order.
    #[test]
    fn a_never_run_probe_names_the_step_that_did_not_run() {
        assert_eq!(probe_not_attempted(true, false, true, true), None);
        assert_eq!(
            probe_not_attempted(false, false, true, true),
            Some(ProbeNotAttempted::PingSpawnFailed)
        );
        assert_eq!(
            probe_not_attempted(true, true, true, true),
            Some(ProbeNotAttempted::TcpdumpExitedEarly)
        );
        assert_eq!(
            probe_not_attempted(true, false, false, true),
            Some(ProbeNotAttempted::PcapMissing)
        );
        assert_eq!(
            probe_not_attempted(true, false, true, false),
            Some(ProbeNotAttempted::PcapReadBackFailed)
        );
    }

    /// The reason agrees with the IPV-05 trust decision for every input: a
    /// trusted capture never carries a reason, an untrusted one always does.
    #[test]
    fn the_reason_agrees_with_the_capture_trust_decision() {
        for exited_early in [false, true] {
            for pcap_present in [false, true] {
                for read_back_ok in [false, true] {
                    let trusted = trusted_capture_text(
                        exited_early,
                        pcap_present,
                        Some((read_back_ok, String::new())),
                    )
                    .is_some();
                    let reason =
                        probe_not_attempted(true, exited_early, pcap_present, read_back_ok);
                    assert_eq!(
                        trusted,
                        reason.is_none(),
                        "exited_early={exited_early} pcap_present={pcap_present} read_back_ok={read_back_ok}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_rendered_reason_is_one_clipped_printable_line() {
        assert_eq!(
            render_probe_not_attempted_reason(ProbeNotAttempted::PcapMissing, ""),
            "pcap_missing"
        );
        let rendered = render_probe_not_attempted_reason(
            ProbeNotAttempted::TcpdumpExitedEarly,
            "tcpdump: ens3: You don't have permission\n\"injected\": true\u{7}\n",
        );
        assert_eq!(
            rendered,
            "tcpdump_exited_early: tcpdump: ens3: You don't have permission \"injected\": true"
        );
        let long = "x".repeat(1000);
        let rendered =
            render_probe_not_attempted_reason(ProbeNotAttempted::TcpdumpExitedEarly, &long);
        assert_eq!(
            rendered.len(),
            "tcpdump_exited_early: ".len() + REASON_STDERR_MAX_CHARS
        );
    }

    #[test]
    fn the_reason_reaches_the_json_only_when_the_probe_did_not_run() {
        let mut snap = build_linux_ipv6_leak_snapshot(
            1,
            "ens3",
            DEFAULT_IPV6_PROBE_TARGET,
            "rustynet_g1",
            "0",
            "",
            "",
            false,
            true,
        );
        let json = serde_json::to_string(&snap).expect("serialize");
        assert!(!json.contains("probe_not_attempted_reason"), "{json}");
        snap.probe_attempted = false;
        snap.probe_not_attempted_reason = Some("tcpdump_exited_early".to_owned());
        let json = serde_json::to_string(&snap).expect("serialize");
        assert!(
            json.contains("\"probe_not_attempted_reason\":\"tcpdump_exited_early\""),
            "{json}"
        );
    }

    /// Drives [`wait_for_capture_ready`] with scripted seams: tcpdump dies at
    /// look `dies_at` (if any) and the savefile reports `len_at(look)`.
    /// Returns the verdict and the number of pauses taken.
    fn scripted_capture_wait(
        dies_at: Option<u32>,
        len_at: impl Fn(u32) -> Option<u64>,
    ) -> (CaptureReadiness, u32) {
        let looks = std::cell::Cell::new(0u32);
        let verdict = wait_for_capture_ready(
            || dies_at.is_none_or(|at| looks.get() < at),
            || len_at(looks.get()),
            || looks.set(looks.get() + 1),
        );
        (verdict, looks.get())
    }

    /// katana-xnet-1585: a tcpdump that needs more than the old 3 s window to
    /// open its savefile is waited for, and the probe starts only then.
    #[test]
    fn a_slow_capture_is_waited_for_instead_of_reported_missing() {
        // 70 looks x 50 ms = 3.5 s, past the whole old probe window.
        let (verdict, looks) = scripted_capture_wait(None, |look| (look >= 70).then_some(24));
        assert_eq!(verdict, CaptureReadiness::Ready);
        assert_eq!(looks, 70, "the probe starts at the first armed look");
    }

    /// A capture armed at once still gets the settle time it always had.
    #[test]
    fn an_instant_capture_still_waits_the_old_settle_time() {
        assert_eq!(
            u64::from(CAPTURE_READY_MIN_POLLS) * CAPTURE_READY_POLL_MILLIS,
            800
        );
        let (verdict, looks) = scripted_capture_wait(None, |_| Some(24));
        assert_eq!(verdict, CaptureReadiness::Ready);
        assert_eq!(looks, CAPTURE_READY_MIN_POLLS);
    }

    /// Fail closed and bounded: a capture that never arms is given up after
    /// exactly the maximum number of looks, whatever a clock says.
    #[test]
    fn a_capture_that_never_arms_times_out_after_a_bounded_number_of_looks() {
        let (verdict, looks) = scripted_capture_wait(None, |_| None);
        assert_eq!(verdict, CaptureReadiness::TimedOut);
        assert_eq!(looks, CAPTURE_READY_MAX_POLLS);
        // Armed one look too late is still a timeout.
        let (verdict, _) =
            scripted_capture_wait(None, |look| (look > CAPTURE_READY_MAX_POLLS).then_some(24));
        assert_eq!(verdict, CaptureReadiness::TimedOut);
    }

    /// An empty or short file, or a path that is not a regular file (the
    /// length seam answers `None` for a symlink or a directory), is not an
    /// armed savefile: only the full pcap header counts.
    #[test]
    fn a_savefile_without_the_pcap_header_is_not_ready() {
        for len in [Some(0), Some(PCAP_GLOBAL_HEADER_BYTES - 1), None] {
            let (verdict, looks) = scripted_capture_wait(None, |_| len);
            assert_eq!(verdict, CaptureReadiness::TimedOut, "len={len:?}");
            assert_eq!(looks, CAPTURE_READY_MAX_POLLS);
        }
        let (verdict, _) = scripted_capture_wait(None, |_| Some(PCAP_GLOBAL_HEADER_BYTES));
        assert_eq!(verdict, CaptureReadiness::Ready);
    }

    /// A dead tcpdump is never ready, whatever lies at the pcap path: a file
    /// somebody else put there, or the file tcpdump wrote just before dying.
    #[test]
    fn a_dead_capture_is_never_ready_even_with_a_savefile_present() {
        // Dies before any file exists: reported at that look, no more waiting.
        let (verdict, looks) = scripted_capture_wait(Some(3), |_| None);
        assert_eq!(verdict, CaptureReadiness::ChildExited);
        assert_eq!(looks, 3);
        // A full-size file is there all along (planted, or stale).
        let (verdict, looks) = scripted_capture_wait(Some(1), |_| Some(4096));
        assert_eq!(verdict, CaptureReadiness::ChildExited);
        assert_eq!(looks, 1);
        // Dies at the very look the savefile appears, during the settle time
        // and at its last look.
        for at in [5, CAPTURE_READY_MIN_POLLS, 40] {
            let (verdict, looks) =
                scripted_capture_wait(Some(at), |look| (look >= at).then_some(24));
            assert_eq!(verdict, CaptureReadiness::ChildExited, "at={at}");
            assert_eq!(looks, at);
        }
        // Armed during the settle time, dead before it ends.
        let (verdict, _) = scripted_capture_wait(Some(10), |look| (look >= 2).then_some(24));
        assert_eq!(verdict, CaptureReadiness::ChildExited);
    }

    /// Only "removed" and "nothing there" free the pcap path. Anything else
    /// leaves a file this run did not write.
    #[test]
    fn a_stale_pcap_that_cannot_be_removed_fails_closed() {
        use std::io::{Error, ErrorKind};
        assert!(stale_pcap_cleared(&Ok(())));
        assert!(stale_pcap_cleared(&Err(Error::from(ErrorKind::NotFound))));
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::IsADirectory,
            ErrorKind::Other,
        ] {
            assert!(!stale_pcap_cleared(&Err(Error::from(kind))), "{kind:?}");
        }
        assert_eq!(
            render_probe_not_attempted_reason(ProbeNotAttempted::StalePcapNotRemoved, ""),
            "stale_pcap_not_removed"
        );
    }

    /// The two not-ready waits report two distinct reasons: a capture that
    /// died before it armed is an early exit, an unarmed live capture is a
    /// missing pcap. Both render to the codes the orchestrator quotes.
    #[test]
    fn a_not_ready_capture_maps_to_the_matching_reason() {
        assert_eq!(
            readiness_failure_reason(CaptureReadiness::ChildExited),
            ProbeNotAttempted::TcpdumpExitedEarly
        );
        assert_eq!(
            readiness_failure_reason(CaptureReadiness::TimedOut),
            ProbeNotAttempted::PcapMissing
        );
        assert_eq!(
            render_probe_not_attempted_reason(
                readiness_failure_reason(CaptureReadiness::ChildExited),
                ""
            ),
            "tcpdump_exited_early"
        );
        assert_eq!(
            render_probe_not_attempted_reason(
                readiness_failure_reason(CaptureReadiness::TimedOut),
                ""
            ),
            "pcap_missing"
        );
    }

    /// Short unique scratch path for the real-filesystem `savefile_len` tests
    /// (the readiness seam that only Linux compiles).
    #[cfg(target_os = "linux")]
    fn scratch_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "rustynet-ipv6-leak-test-{}-{}",
            std::process::id(),
            name
        ))
    }

    /// The readiness sign is the length of a REGULAR file at the pcap path;
    /// these drive the real `savefile_len` against real filesystem entries,
    /// which the scripted seams cannot reach.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_regular_file_reports_its_length_as_the_readiness_sign() {
        let path = scratch_path("reg");
        let _ = fs::remove_file(&path);
        fs::write(&path, [0u8; 24]).expect("write scratch savefile");
        assert_eq!(savefile_len(&path), Some(24));
        fs::write(&path, [0u8; 0]).expect("truncate scratch savefile");
        assert_eq!(savefile_len(&path), Some(0));
        let _ = fs::remove_file(&path);
    }

    /// A symlink to a regular file is never an armed savefile: the probe must
    /// look at the link itself, not at what it points at.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_symlink_is_never_an_armed_savefile() {
        let target = scratch_path("sym-target");
        let link = scratch_path("sym");
        let _ = fs::remove_file(&target);
        let _ = fs::remove_file(&link);
        fs::write(&target, [0u8; 4096]).expect("write symlink target");
        std::os::unix::fs::symlink(&target, &link).expect("make symlink");
        assert_eq!(savefile_len(&link), None, "a symlink is never the sign");
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
    }

    /// A directory at the pcap path is never an armed savefile.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_is_never_an_armed_savefile() {
        let path = scratch_path("dir");
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("make scratch dir");
        assert_eq!(savefile_len(&path), None);
        let _ = fs::remove_dir_all(&path);
    }

    /// A missing path is never an armed savefile.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_path_is_never_an_armed_savefile() {
        assert_eq!(savefile_len(&scratch_path("absent")), None);
    }

    /// The numbers behind the readiness wait are pinned as literals, not only
    /// through the constants the other tests share with the code: the pcap
    /// global header is 24 bytes, and an unarmed capture is given up after
    /// 200 looks of 50 ms (10 s).
    #[test]
    fn the_readiness_bounds_are_pinned_to_their_documented_values() {
        assert_eq!(PCAP_GLOBAL_HEADER_BYTES, 24);
        assert_eq!(CAPTURE_READY_POLL_MILLIS, 50);
        assert_eq!(CAPTURE_READY_MIN_POLLS, 16);
        assert_eq!(CAPTURE_READY_MAX_POLLS, 200);
        assert_eq!(
            u64::from(CAPTURE_READY_MAX_POLLS) * CAPTURE_READY_POLL_MILLIS,
            10_000
        );
        // 23 bytes is one short of a pcap header; 24 is exactly one.
        let (verdict, _) = scripted_capture_wait(None, |_| Some(23));
        assert_eq!(verdict, CaptureReadiness::TimedOut);
        let (verdict, _) = scripted_capture_wait(None, |_| Some(24));
        assert_eq!(verdict, CaptureReadiness::Ready);
    }

    /// `Ready` never reaches the not-ready mapping in the probe; if it ever
    /// did, the fallthrough must stay the inconclusive `pcap_missing`, never
    /// the early-exit reason.
    #[test]
    fn a_ready_verdict_never_maps_to_an_early_exit_reason() {
        assert_eq!(
            readiness_failure_reason(CaptureReadiness::Ready),
            ProbeNotAttempted::PcapMissing
        );
    }
}
