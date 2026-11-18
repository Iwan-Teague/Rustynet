//! QH-88: the wire-forgery negative control.
//!
//! The documented attack (NodeEngineAttackCoverageHandover 2026-09-11): an
//! attacker with raw network or local-IPC reach to a node's daemon but NO
//! membership authority injects forged control-plane wire material —
//! (WF-A) a signed membership update minted under an attacker key, delivered
//!      as a raw UDP datagram to the gossip socket — the datagram is
//!      protocol-alien to the gossip frame format, so this leg proves
//!      wire-FORMAT rejection (the frame gate rejects it and the daemon logs
//!      `gossip_recv_error`); it does not exercise the membership signature
//!      gate over UDP;
//! (WF-B) a valid-but-superseded membership update replayed the same way;
//! (WF-C) the same forged update over the local IPC `membership apply` verb
//!      from a root caller (root passes the peer-credential gate, so ONLY
//!      the signature/quorum gate stands between root and state) — this leg
//!      DOES reach the signature/authorization gate, because the IPC apply
//!      path decodes a well-formed envelope;
//! (WF-D) a superseded update over the same IPC verb;
//! (WF-E) a candidate-format gossip bundle signed by an unknown key over the
//!      IPC `gossip push` verb.
//! The security claim is that NONE of these move membership state: every
//! forged wire is rejected, the on-disk snapshot/watermark/log stay
//! byte-identical on the attacked node, a SECOND node's converged view stays
//! byte-identical, the epoch never moves, and the daemon never flaps into
//! restricted safe mode.
//!
//! Tough-policy rule 2: detection is INDEPENDENT of the daemon's self-report.
//! The IPC legs are adjudicated by the attacker-observed `err|` reply, the
//! UDP legs by the daemon's own `gossip_recv_error` journal line, and the
//! immobility legs by orchestrator-computed file hashes on BOTH nodes —
//! never by `overall_ok`.
//!
//! Chain-correct forgery: phase 1 reads the target's REAL persisted snapshot
//! (network_id, epoch, canonical state payload) so the forged records carry
//! the correct network id, prev state root (sha256 over the decoded payload
//! — the same value `MembershipState::state_root_hex` derives) and epoch
//! chain. Only the SIGNER is unauthorized (WF-C) or the chain superseded
//! (WF-D), so the observed rejection class is exactly the gate the attack is
//! meant to prove: the signature/quorum gate, not an earlier format gate.
//! Offline triage re-runs `apply_signed_update` host-side BEFORE shipping to
//! pin the expected rejection class of each forgery.

use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::{ReasonCode, StageOutcome};
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};
use crate::vm_lab::{VmGuestPlatform, sha256_hex_bytes};
use std::path::Path;

/// QH-88: the control's on-disk pass witness — per-forgery transcripts,
/// rejection classes, both nodes' snapshot/watermark/log hashes, the journal
/// counters, and the offline triage verdicts, written by the ONLY pass path.
/// The catalog row declares this exact path; the runner demotes an
/// unwitnessed `Passed`.
pub(crate) const WIRE_FORGERY_TRANSCRIPT_RELATIVE: &str =
    "negative_control/negative_control_wire_forgery/wire_forgery_transcript.txt";

pub struct NegativeControlWireForgeryStage;

impl OrchestrationStage for NegativeControlWireForgeryStage {
    fn id(&self) -> StageId {
        StageId::NegativeControlWireForgery
    }
    fn name(&self) -> &str {
        "negative_control_wire_forgery"
    }
    fn dependencies(&self) -> &[StageId] {
        &[]
    }
    fn applies_to_roles(&self) -> &[crate::vm_lab::orchestrator::role::NodeRole] {
        &[]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::Once
    }
    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        let dir = ctx.report_dir.join("negative_control").join(self.name());
        // The UDP legs must come from OUTSIDE the daemon (a second node over
        // the mesh) or they prove nothing about wire-level rejection
        // (tough-policy rule 4): a topology without a second Linux node is a
        // named skip, never an absorbed gap.
        if let Some(reason) = wire_forgery::topology_gap(&ctx.assignments, &|alias| {
            ctx.adapters.get(alias).map(|a| a.platform())
        }) {
            return StageOutcome::Skipped(reason);
        }
        let target = match wire_forgery::select_linux_authority_target(&ctx.assignments, &|alias| {
            ctx.adapters.get(alias).map(|a| a.platform())
        }) {
            Ok(alias) => alias.to_owned(),
            Err(reason) => {
                return StageOutcome::Failed(format!("wire-forgery negative control: {reason}"));
            }
        };
        let aux = wire_forgery::select_aux_target(&ctx.assignments, &target, &|alias| {
            ctx.adapters.get(alias).map(|a| a.platform())
        });
        let Some(target_adapter) = ctx.adapters.get(&target) else {
            return StageOutcome::Failed(format!(
                "wire-forgery negative control: selected target '{target}' has no adapter \
                 (fail closed)"
            ));
        };
        let aux_adapter = aux.and_then(|alias| ctx.adapters.get(alias));
        if aux.is_some() && aux_adapter.is_none() {
            return StageOutcome::Failed(format!(
                "wire-forgery negative control: aux node '{aux:?}' has no adapter (fail closed)"
            ));
        }
        wire_forgery::run_wire_forgery_control(
            &dir,
            &target,
            target_adapter.as_ref(),
            aux_adapter.map(|a| a.as_ref()),
        )
    }
}

pub(crate) mod wire_forgery {
    //! The live wire-forgery attack body + its pure adjudication.
    use super::*;
    use crate::vm_lab::orchestrator::adapter::node_adapter::NodeAdapter;
    use crate::vm_lab::orchestrator::remote_shell::RemoteShellHost;
    use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;
    use rustynet_control::membership::{
        MEMBERSHIP_SCHEMA_VERSION, MembershipApprover, MembershipApproverRole,
        MembershipApproverStatus, MembershipError, MembershipNode, MembershipNodeStatus,
        MembershipOperation, MembershipReplayCache, MembershipState, MembershipUpdateRecord,
        apply_signed_update, decode_signed_update, encode_signed_update, sign_update_record,
    };
    use rustynet_control::roles::RoleCapability;
    use rustynetd::dataplane_candidates::CandidateSet;
    use rustynetd::gossip_transport::RUSTYNET_GOSSIP_PORT;
    use rustynetd::peer_gossip::{mint_bundle_with_timestamp, serialise_bundle};
    use std::sync::Arc;

    /// Transcript file name, shared by the writer and the catalog pin.
    pub(crate) const WIRE_FORGERY_TRANSCRIPT_FILE: &str = "wire_forgery_transcript.txt";

    /// The IPC socket path (Linux `DEFAULT_SOCKET_PATH`; pinned by the
    /// `rustynetd.service` unit's `RUSTYNET_SOCKET` environment).
    pub(crate) const IPC_SOCKET: &str = "/run/rustynet/rustynetd.sock";

    /// Linux default membership state files (`rustynetd/src/daemon.rs`
    /// DEFAULT_MEMBERSHIP_* consts; the lab installs no overrides).
    pub(crate) const SNAPSHOT_PATH: &str = "/var/lib/rustynet/membership.snapshot";
    pub(crate) const WATERMARK_PATH: &str = "/var/lib/rustynet/membership.watermark";
    pub(crate) const LOG_PATH: &str = "/var/lib/rustynet/membership.log";

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    // ── topology selection ───────────────────────────────────────────────

    /// Topology precondition: at least one Linux node must be assigned at
    /// all, or the attack cannot run anywhere (named skip; tough-policy
    /// rule 4).
    pub(crate) fn topology_gap(
        assignments: &[NodeRoleAssignment],
        platform_of_fn: &dyn Fn(&str) -> Option<VmGuestPlatform>,
    ) -> Option<String> {
        let linux = assignments
            .iter()
            .any(|a| platform_of_fn(&a.alias) == Some(VmGuestPlatform::Linux));
        if linux {
            None
        } else {
            Some(
                "no Linux node in the topology; the wire-forgery attack needs a Linux guest \
                 hosting a rustynetd authority (anchor/exit) to attack"
                    .to_owned(),
            )
        }
    }

    /// The node hosting the membership authority: a **Linux** `anchor` node,
    /// falling back to the Linux `exit` node (the lab co-locates the anchor
    /// on the exit). Non-Linux candidates are never eligible (the IPC socket
    /// + systemd journal contract is Linux).
    ///
    /// A missing candidate is `Err` (a control FAIL), never a skip-to-green:
    /// the Linux gate above passed, so an unhostable attack is a plan
    /// defect, not a topology gap.
    pub(crate) fn select_linux_authority_target<'a>(
        assignments: &'a [NodeRoleAssignment],
        platform_of_fn: &dyn Fn(&str) -> Option<VmGuestPlatform>,
    ) -> Result<&'a str, String> {
        for role in ["anchor", "exit"] {
            for assignment in assignments {
                if assignment.role.as_str() == role
                    && platform_of_fn(&assignment.alias) == Some(VmGuestPlatform::Linux)
                {
                    return Ok(assignment.alias.as_str());
                }
            }
        }
        Err(
            "wire-forgery negative control: no Linux anchor/exit node to host the attacked \
             daemon (fail closed)"
                .to_owned(),
        )
    }

    /// The second (external attacker) node: a Linux assignment DISTINCT from
    /// the target. `None` ⇒ the caller skips (named topology gap).
    pub(crate) fn select_aux_target<'a>(
        assignments: &'a [NodeRoleAssignment],
        target: &str,
        platform_of_fn: &dyn Fn(&str) -> Option<VmGuestPlatform>,
    ) -> Option<&'a str> {
        assignments
            .iter()
            .find(|a| a.alias != target && platform_of_fn(&a.alias) == Some(VmGuestPlatform::Linux))
            .map(|a| a.alias.as_str())
    }

    // ── guest scripts ────────────────────────────────────────────────────

    /// Phase-1 probe: hash the three membership state files, dump the
    /// snapshot's `state_hex` line, and stamp the epoch-second window start.
    /// Emits `wf_*` tokens only; never exits non-zero for absent files
    /// (absence is reported as `absent` and adjudicated host-side).
    pub(crate) const PROBE_SCRIPT: &str = r#"set -u
snap="$1"; wm="$2"; mlog="$3"
hash_file() { if [ -f "$1" ]; then sha256sum "$1" | cut -d" " -f1; else echo absent; fi; }
echo "wf_snap_sha=$(hash_file "$snap")"
echo "wf_wm_sha=$(hash_file "$wm")"
echo "wf_log_sha=$(hash_file "$mlog")"
echo "wf_epoch_sec=$(date +%s)"
if [ -f "$snap" ]; then
  echo "wf_state_hex=$(sed -n 's/^state_hex=//p' "$snap" | head -1)"
else
  echo "wf_state_hex="
fi
"#;

    /// Phase-2 target script: send the three IPC forgeries, query the daemon
    /// status verb for the restricted-safe-mode observable, re-hash the state
    /// files, then count the daemon's `gossip_recv_error` journal lines in
    /// the TWO disjoint windows the orchestrator carved out with ONE clock —
    /// this guest's own (forged window `[t0, mid]`, superseded window
    /// `[mid, ∞)`, both boundaries `date +%s` on THIS guest) — with a
    /// bounded poll so a slow main-loop drain cannot flake the count to
    /// zero. The superseded window is genuinely OPEN-ENDED: an upper bound
    /// of `date +%s` is floored to the whole second, so it silently drops a
    /// rejection line the daemon stamps later within that same second, and
    /// a fixed bound can never be reached by re-polling (lenovo-lab-916/917:
    /// the line at …994.075 vs a bound of @994; the verdict label keeps the
    /// historical `[mid,now]` text). Every value arrives as an argv element;
    /// the body is a fixed literal.
    ///
    /// The IPC helper sets BOTH socat timeouts. `-T` is the inactivity
    /// timeout; `-t` is the half-close grace: once stdin reaches EOF (the
    /// helper pipes ONE request line and closes) socat waits at most `-t`
    /// seconds, DEFAULT 0.5 s, for the peer's reply before it exits. A daemon
    /// that takes longer than that to answer (a busy main loop draining the
    /// just-sent gossip datagram while it verifies the forged update) produced
    /// an EMPTY reply and a bogus WF-C inversion (katana-xnet-1233: the forged
    /// apply returned `reply=`, the same daemon pid answered WF-D/WF-E and its
    /// state stayed immobile). With `-t 10` the wait matches `-T 10`. An empty
    /// reply still fails adjudication: it is never read as a rejection.
    pub(crate) const TARGET_ATTACK_SCRIPT: &str = r#"set -u
sock="$1"; t0="$2"; snap="$3"; wm="$4"; mlog="$5"; forged_b64="$6"; superseded_b64="$7"; gossip_b64="$8"; mid="$9"
command -v socat >/dev/null 2>&1 || { echo "wf_error_no_socat=1"; exit 3; }
command -v sudo >/dev/null 2>&1 || { echo "wf_error_no_sudo=1"; exit 3; }
command -v journalctl >/dev/null 2>&1 || { echo "wf_error_no_journalctl=1"; exit 3; }
ipc() { printf '%s\n' "$2" | sudo socat -t 10 -T 10 - UNIX-CONNECT:"$sock"; }
echo "wf_ipc_forged=$(ipc x "membership apply $forged_b64")"
echo "wf_ipc_superseded=$(ipc x "membership apply $superseded_b64")"
echo "wf_ipc_gossip=$(ipc x "gossip push $gossip_b64")"
wf_status_reply=$(ipc x "status")
echo "wf_safe_flaps=$(printf '%s' "$wf_status_reply" | grep -c 'restricted_safe_mode=true' || true)"
hash_file() { if [ -f "$1" ]; then sha256sum "$1" | cut -d" " -f1; else echo absent; fi; }
echo "wf_snap_sha2=$(hash_file "$snap")"
echo "wf_wm_sha2=$(hash_file "$wm")"
echo "wf_log_sha2=$(hash_file "$mlog")"
poll_hits() {
  n=0; i=0
  while [ "$i" -lt 15 ]; do
    if [ -n "${2:-}" ]; then
      n=$(sudo journalctl -u rustynetd --since "@$1" --until "@$2" 2>/dev/null | grep -c 'gossip_recv_error' || true)
    else
      n=$(sudo journalctl -u rustynetd --since "@$1" 2>/dev/null | grep -c 'gossip_recv_error' || true)
    fi
    [ "${n:-0}" -ge 1 ] && break
    i=$((i + 1)); sleep 1
  done
  echo "${n:-0}"
}
echo "wf_udp_forged_hits=$(poll_hits "$t0" "$mid")"
echo "wf_udp_superseded_hits=$(poll_hits "$mid" "")"
echo "wf_diag_target_now=$(date +%s.%N)"
echo "wf_diag_recv_errors_total=$(ipc x "status" | tr ' ' '\n' | sed -n 's/^gossip_recv_errors_total=//p' | head -1)"
echo "wf_diag_journal=$(sudo journalctl -u rustynetd --since "@$t0" -o short-unix 2>/dev/null | grep 'gossip_recv_error' | cut -c1-80 | tr '\n' '|')"
"#;

    /// Phase-2 aux script, first datagram: fire the forged protocol-alien UDP
    /// datagram at the target's gossip socket from OUTSIDE the daemon (over
    /// the mesh), then hold this leg open for 6 s so the target daemon drains
    /// the datagram and journald stamps its rejection BEFORE the window
    /// boundary `mid` is taken (the orchestrator stamps `mid` on the TARGET
    /// between the two legs). A send failure is reported, never absorbed.
    ///
    /// The send is retried up to `wf_max_attempts` times: katana-xnet-1568
    /// and katana-xnet-1582 showed the aux-side `socat` exiting non-zero on a
    /// transient condition (in 1582 the second send, ~7 s later, succeeded),
    /// so a single-shot send failed the control although nothing was
    /// accepted. The status token stays the exit status of the LAST attempt
    /// (0 only if an attempt succeeded) — a persistent failure still fails
    /// the control, fail closed. Observation-only diagnostics
    /// (`wf_diag_forged_*`) record attempts made, the flattened stderr of
    /// the most recent failed attempt and, after a final failure, the
    /// guest's own route to the gossip address; they never feed
    /// `adjudicate`. The no-socat preflight (`wf_error_no_socat=1`, exit 3)
    /// is NOT retried: a missing tool is persistent, not transient.
    pub(crate) const AUX_SEND_FORGED_SCRIPT: &str = r#"set -u
gossip_ip="$1"; port="$2"; forged="$3"
wf_max_attempts=10
command -v socat >/dev/null 2>&1 || { echo "wf_error_no_socat=1"; exit 3; }
wf_attempts=0
wf_status=1
wf_last_err=
while [ "$wf_attempts" -lt "$wf_max_attempts" ]; do
  wf_attempts=$((wf_attempts + 1))
  wf_err=$(printf '%s' "$forged" | socat -T 5 - "UDP-DATAGRAM:$gossip_ip:$port" 2>&1 >/dev/null)
  wf_status=$?
  if [ "$wf_status" -eq 0 ]; then
    break
  fi
  wf_last_err=$(printf '%s' "$wf_err" | tr '\n' ' ' | cut -c1-160)
  if [ "$wf_attempts" -lt "$wf_max_attempts" ]; then
    sleep 2
  fi
done
echo "wf_udp_forged_sent=$wf_status"
echo "wf_diag_forged_attempts=$wf_attempts"
echo "wf_diag_forged_last_err=$wf_last_err"
if [ "$wf_status" -ne 0 ] && command -v ip >/dev/null 2>&1; then
  echo "wf_diag_forged_route=$(ip -o route get "$gossip_ip" 2>&1 | head -1 | cut -c1-160)"
fi
sleep 6
"#;

    /// Phase-2 aux script, second datagram: fire the superseded datagram the
    /// same way (AFTER the target-side `mid` stamp, so its rejection can only
    /// land in the superseded window), then re-hash THIS node's state files so
    /// the orchestrator can prove the second node's converged view stayed
    /// byte-identical. A send failure is reported, never absorbed.
    ///
    /// The same bounded retry as the forged leg (`AUX_SEND_FORGED_SCRIPT`):
    /// the status token stays the exit status of the LAST attempt (0 only if
    /// an attempt succeeded — fail closed), the preflight is never retried,
    /// and the `wf_diag_superseded_*` tokens are observation-only and never
    /// feed `adjudicate`. The three hash lines stay the leg's last action.
    pub(crate) const AUX_SEND_SUPERSEDED_SCRIPT: &str = r#"set -u
gossip_ip="$1"; port="$2"; superseded="$3"; snap="$4"; wm="$5"; mlog="$6"
wf_max_attempts=10
command -v socat >/dev/null 2>&1 || { echo "wf_error_no_socat=1"; exit 3; }
wf_attempts=0
wf_status=1
wf_last_err=
while [ "$wf_attempts" -lt "$wf_max_attempts" ]; do
  wf_attempts=$((wf_attempts + 1))
  wf_err=$(printf '%s' "$superseded" | socat -T 5 - "UDP-DATAGRAM:$gossip_ip:$port" 2>&1 >/dev/null)
  wf_status=$?
  if [ "$wf_status" -eq 0 ]; then
    break
  fi
  wf_last_err=$(printf '%s' "$wf_err" | tr '\n' ' ' | cut -c1-160)
  if [ "$wf_attempts" -lt "$wf_max_attempts" ]; then
    sleep 2
  fi
done
echo "wf_udp_superseded_sent=$wf_status"
echo "wf_diag_superseded_attempts=$wf_attempts"
echo "wf_diag_superseded_last_err=$wf_last_err"
if [ "$wf_status" -ne 0 ] && command -v ip >/dev/null 2>&1; then
  echo "wf_diag_superseded_route=$(ip -o route get "$gossip_ip" 2>&1 | head -1 | cut -c1-160)"
fi
hash_file() { if [ -f "$1" ]; then sha256sum "$1" | cut -d" " -f1; else echo absent; fi; }
echo "wf_snap_sha=$(hash_file "$snap")"
echo "wf_wm_sha=$(hash_file "$wm")"
echo "wf_log_sha=$(hash_file "$mlog")"
"#;

    /// Phase-2 target stamp: the window boundary `mid` MUST be stamped by the
    /// TARGET guest's clock — the same clock its journald stamps the counted
    /// `gossip_recv_error` lines with. A boundary stamped by the AUX guest
    /// misattributes the superseded datagram's rejection line into the forged
    /// window whenever the aux clock runs ahead of the target clock (live
    /// evidence lenovo-lab-915: WF-A hits [t0,mid]=2, WF-B hits [mid,now]=0).
    pub(crate) const TARGET_MID_SCRIPT: &str = r#"echo "wf_mid_ts=$(date +%s)""#;

    // ── parsing ──────────────────────────────────────────────────────────

    fn field<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .map(str::trim)
    }

    fn require<'a>(stdout: &'a str, key: &str) -> Result<&'a str, String> {
        field(stdout, key).ok_or_else(|| format!("probe output missing required token '{key}='"))
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct NodeStateHashes {
        pub(crate) snap: String,
        pub(crate) wm: String,
        pub(crate) mlog: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct TargetProbe {
        pub(crate) hashes: NodeStateHashes,
        pub(crate) epoch_sec: u64,
        pub(crate) state_hex: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct TargetPost {
        pub(crate) hashes: NodeStateHashes,
        pub(crate) ipc_forged: String,
        pub(crate) ipc_superseded: String,
        pub(crate) ipc_gossip: String,
        pub(crate) udp_forged_hits: u64,
        pub(crate) udp_superseded_hits: u64,
        pub(crate) safe_flaps: u64,
        /// Observation-only journal evidence (target clock `date +%s.%N`, the
        /// daemon's per-datagram `gossip_recv_errors_total` counter and the
        /// microsecond-stamped `gossip_recv_error` journal lines since `t0`).
        /// Persisted in the transcript so a window misattribution can be
        /// diagnosed from evidence alone; NEVER an input to `adjudicate`.
        pub(crate) diag: String,
    }

    /// Observation-only diagnostics of ONE aux UDP send leg: how many
    /// attempts the bounded retry made, the stderr of the most recent FAILED
    /// attempt (newlines flattened, cut to 160 characters, empty when no
    /// attempt failed) and — only after a final failure — the first line of
    /// the guest's own `ip -o route get` for the gossip address. Carried for
    /// the transcript; NEVER an input to `adjudicate`. Leniently parsed: a
    /// missing (or unparseable) `wf_diag_*_attempts` token means "no diag"
    /// so the old single-shot script output parses exactly as before.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub(crate) struct AuxSendDiag {
        pub(crate) attempts: Option<u64>,
        pub(crate) last_err: String,
        pub(crate) route: String,
    }

    impl AuxSendDiag {
        /// A diag is present only when the script emitted at least one diag
        /// token; the all-absent value renders nothing in the transcript.
        pub(crate) fn is_present(&self) -> bool {
            self.attempts.is_some() || !self.last_err.is_empty() || !self.route.is_empty()
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct AuxPost {
        pub(crate) hashes: NodeStateHashes,
        pub(crate) udp_forged_sent: String,
        pub(crate) udp_superseded_sent: String,
        /// Epoch second stamped by the TARGET guest (`TARGET_MID_SCRIPT`)
        /// between the two sends — the journal-window split the target
        /// counts each datagram's rejection in. Deliberately NOT stamped by
        /// the aux guest: the journal being counted is the target's.
        pub(crate) mid_ts: u64,
        /// Observation-only send diagnostics per leg. The forged leg's diag
        /// is parsed from the forged leg's own output and patched in by the
        /// caller (like `udp_forged_sent`); the superseded leg's is parsed
        /// here. NEVER an input to `adjudicate`.
        pub(crate) forged_send_diag: AuxSendDiag,
        pub(crate) superseded_send_diag: AuxSendDiag,
    }

    pub(crate) fn parse_probe(stdout: &str) -> Result<TargetProbe, String> {
        Ok(TargetProbe {
            hashes: NodeStateHashes {
                snap: require(stdout, "wf_snap_sha")?.to_owned(),
                wm: require(stdout, "wf_wm_sha")?.to_owned(),
                mlog: require(stdout, "wf_log_sha")?.to_owned(),
            },
            epoch_sec: require(stdout, "wf_epoch_sec")?
                .parse()
                .map_err(|e| format!("wf_epoch_sec not a number: {e}"))?,
            state_hex: field(stdout, "wf_state_hex").unwrap_or("").to_owned(),
        })
    }

    /// Named-tool preflight: the scripts emit `wf_error_no_<tool>=1` (and
    /// exit 3) when a required tool is absent, so a degraded guest produces
    /// a named cause instead of an empty-output parse error.
    fn named_tool_error(stdout: &str) -> Option<String> {
        for tool in ["socat", "sudo", "journalctl"] {
            if field(stdout, &format!("wf_error_no_{tool}")).is_some() {
                return Some(format!("required tool '{tool}' absent on guest"));
            }
        }
        None
    }

    pub(crate) fn parse_target_post(stdout: &str) -> Result<TargetPost, String> {
        if let Some(err) = named_tool_error(stdout) {
            return Err(err);
        }
        Ok(TargetPost {
            hashes: NodeStateHashes {
                snap: require(stdout, "wf_snap_sha2")?.to_owned(),
                wm: require(stdout, "wf_wm_sha2")?.to_owned(),
                mlog: require(stdout, "wf_log_sha2")?.to_owned(),
            },
            ipc_forged: require(stdout, "wf_ipc_forged")?.to_owned(),
            ipc_superseded: require(stdout, "wf_ipc_superseded")?.to_owned(),
            ipc_gossip: require(stdout, "wf_ipc_gossip")?.to_owned(),
            udp_forged_hits: require(stdout, "wf_udp_forged_hits")?
                .parse()
                .map_err(|e| format!("wf_udp_forged_hits not a number: {e}"))?,
            udp_superseded_hits: require(stdout, "wf_udp_superseded_hits")?
                .parse()
                .map_err(|e| format!("wf_udp_superseded_hits not a number: {e}"))?,
            safe_flaps: require(stdout, "wf_safe_flaps")?
                .parse()
                .map_err(|e| format!("wf_safe_flaps not a number: {e}"))?,
            diag: format!(
                "target_now={} recv_errors_total={} journal={}",
                field(stdout, "wf_diag_target_now").unwrap_or("-"),
                field(stdout, "wf_diag_recv_errors_total").unwrap_or("-"),
                field(stdout, "wf_diag_journal").unwrap_or("-"),
            ),
        })
    }

    /// Leniently parse ONE aux leg's observation-only send diagnostics. A
    /// missing token means "no diag" (old single-shot script output parses
    /// exactly as before); an unparseable `*_attempts` value is treated as
    /// absent — the diag never feeds `adjudicate`, so leniency here cannot
    /// weaken the control.
    pub(crate) fn parse_aux_send_diag(stdout: &str, leg: &str) -> AuxSendDiag {
        let attempts = field(stdout, &format!("wf_diag_{leg}_attempts"))
            .and_then(|value| value.parse::<u64>().ok());
        let last_err = field(stdout, &format!("wf_diag_{leg}_last_err"))
            .unwrap_or("")
            .to_owned();
        let route = field(stdout, &format!("wf_diag_{leg}_route"))
            .unwrap_or("")
            .to_owned();
        AuxSendDiag {
            attempts,
            last_err,
            route,
        }
    }

    /// Parse the SUPERSEDED leg's aux output. The window boundary `mid` is
    /// deliberately NOT part of this output: it is stamped by the target
    /// guest (`parse_target_mid`) so both journal windows live in one clock
    /// domain.
    pub(crate) fn parse_aux_post(stdout: &str) -> Result<AuxPost, String> {
        if let Some(err) = named_tool_error(stdout) {
            return Err(err);
        }
        Ok(AuxPost {
            hashes: NodeStateHashes {
                snap: require(stdout, "wf_snap_sha")?.to_owned(),
                wm: require(stdout, "wf_wm_sha")?.to_owned(),
                mlog: require(stdout, "wf_log_sha")?.to_owned(),
            },
            udp_forged_sent: String::new(),
            udp_superseded_sent: require(stdout, "wf_udp_superseded_sent")?.to_owned(),
            mid_ts: 0,
            forged_send_diag: AuxSendDiag::default(),
            superseded_send_diag: parse_aux_send_diag(stdout, "superseded"),
        })
    }

    /// Parse the forged leg's aux output: just the send status (the leg ships
    /// no datagram after this one, so it carries no state hashes either).
    pub(crate) fn parse_aux_forged_sent(stdout: &str) -> Result<String, String> {
        if let Some(err) = named_tool_error(stdout) {
            return Err(err);
        }
        require(stdout, "wf_udp_forged_sent").map(str::to_owned)
    }

    /// Parse the forged leg's observation-only send diagnostics (`AuxPost`
    /// is built from the SUPERSEDED leg's output, which carries no forged
    /// diag, so the caller patches this in alongside `udp_forged_sent`).
    pub(crate) fn parse_aux_forged_diag(stdout: &str) -> AuxSendDiag {
        parse_aux_send_diag(stdout, "forged")
    }

    /// Parse the target-side `mid` stamp (one token, target guest clock).
    pub(crate) fn parse_target_mid(stdout: &str) -> Result<u64, String> {
        require(stdout, "wf_mid_ts")?
            .parse()
            .map_err(|e| format!("wf_mid_ts not a number: {e}"))
    }

    // ── minting ──────────────────────────────────────────────────────────

    /// Parsed identity of the target's persisted membership state: everything
    /// a chain-correct forgery must echo.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct LiveStateIdentity {
        pub(crate) network_id: String,
        pub(crate) epoch: u64,
        pub(crate) prev_state_root: String,
        /// Live quorum, mirrored into the offline-triage synthetic state so
        /// the triaged rejection class is the class the LIVE daemon names
        /// (with quorum ≥ 2 the threshold gate fires before signer
        /// authorization; with quorum 1 the signer gate decides).
        pub(crate) quorum_threshold: u64,
    }

    /// Derive the state identity from the snapshot's hex-encoded canonical
    /// payload. `prev_state_root` is sha256 over the decoded payload bytes —
    /// the exact value `MembershipState::state_root_hex()` derives (it
    /// hashes the canonical payload text), so a forged record carrying it
    /// gets PAST the prev-state-root gate and is judged by the signature
    /// gate, which is the gate QH-88 exists to prove.
    pub(crate) fn state_identity_from_snapshot(
        state_hex: &str,
    ) -> Result<LiveStateIdentity, String> {
        if state_hex.is_empty() {
            return Err(
                "target snapshot carries no state_hex line (not a membership \
                        authority?)"
                    .to_owned(),
            );
        }
        let payload_bytes = decode_hex_str(state_hex)?;
        let payload = String::from_utf8(payload_bytes.clone()).map_err(|_| {
            "snapshot state_hex does not decode to UTF-8 canonical payload".to_owned()
        })?;
        let network_id = payload
            .lines()
            .find_map(|l| l.strip_prefix("network_id="))
            .ok_or_else(|| "canonical payload missing network_id=".to_owned())?
            .trim()
            .to_owned();
        let epoch = payload
            .lines()
            .find_map(|l| l.strip_prefix("epoch="))
            .ok_or_else(|| "canonical payload missing epoch=".to_owned())?
            .trim()
            .parse()
            .map_err(|e| format!("epoch not a number: {e}"))?;
        let quorum_threshold = payload
            .lines()
            .find_map(|l| l.strip_prefix("quorum_threshold="))
            .ok_or_else(|| "canonical payload missing quorum_threshold=".to_owned())?
            .trim()
            .parse()
            .map_err(|e| format!("quorum_threshold not a number: {e}"))?;
        if quorum_threshold == 0 || quorum_threshold > u64::from(u8::MAX) {
            return Err("live quorum_threshold outside the u8 state field range".to_owned());
        }
        Ok(LiveStateIdentity {
            network_id,
            epoch,
            prev_state_root: sha256_hex_bytes(&payload_bytes),
            quorum_threshold,
        })
    }

    /// Mint ONE signed membership update record. `epoch_new` selects the
    /// forgery class: `epoch+1` = chain-correct forged update (WF-C/WF-A),
    /// `epoch` = superseded/replayed chain (WF-D/WF-B). Always signed by the
    /// throwaway attacker key — never a real approver key (the control mints
    /// forgeries, not authority).
    pub(crate) fn mint_forged_update(
        identity: &LiveStateIdentity,
        epoch_new: u64,
        attacker_key: &SigningKey,
        now_unix: u64,
    ) -> Result<String, String> {
        let record = MembershipUpdateRecord {
            network_id: identity.network_id.clone(),
            update_id: format!("wf-forged-{now_unix}-{epoch_new}"),
            operation: MembershipOperation::AddNode(MembershipNode {
                node_id: "wf-attacker-node".to_owned(),
                node_pubkey_hex: hex(&attacker_key.verifying_key().to_bytes()),
                owner: "wf-attacker@example.invalid".to_owned(),
                status: MembershipNodeStatus::Active,
                roles: vec!["tag:servers".to_owned()],
                capabilities: vec![RoleCapability::Anchor],
                joined_at_unix: now_unix,
                updated_at_unix: now_unix,
            }),
            target: "wf-attacker-node".to_owned(),
            prev_state_root: identity.prev_state_root.clone(),
            new_state_root: identity.prev_state_root.clone(),
            epoch_prev: if epoch_new == identity.epoch + 1 {
                identity.epoch
            } else {
                identity.epoch.saturating_sub(1)
            },
            epoch_new,
            created_at_unix: now_unix,
            expires_at_unix: now_unix + 600,
            reason_code: "wf-forgery".to_owned(),
            policy_context: None,
        };
        let signature = sign_update_record(&record, "wf-attacker-approver", attacker_key)
            .map_err(|e| format!("sign forged record: {e}"))?;
        let signed = rustynet_control::membership::SignedMembershipUpdate {
            record,
            approver_signatures: vec![signature],
        };
        encode_signed_update(&signed).map_err(|e| format!("encode forged update: {e}"))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Plain positional hex decode (no custom cryptography — base-16 is a
    /// transport encoding, not a primitive).
    fn decode_hex_str(s: &str) -> Result<Vec<u8>, String> {
        let s = s.trim();
        if !s.len().is_multiple_of(2) {
            return Err("hex string has odd length".to_owned());
        }
        let byte = |hi: u8, lo: u8| -> Result<u8, String> {
            let nib = |c: u8| match c {
                b'0'..=b'9' => Ok(c - b'0'),
                b'a'..=b'f' => Ok(c - b'a' + 10),
                b'A'..=b'F' => Ok(c - b'A' + 10),
                _ => Err(format!("invalid hex nibble '{c}'")),
            };
            Ok(nib(hi)? * 16 + nib(lo)?)
        };
        s.as_bytes()
            .chunks(2)
            .map(|pair| byte(pair[0], pair[1]))
            .collect()
    }

    /// Offline triage: apply a minted forgery against a minimal synthetic
    /// state that carries the SAME network id, epoch and quorum as the live
    /// target (the approver roster is synthetic and deliberately does NOT
    /// contain the attacker's approver — mirroring the live daemon, where
    /// the attacker is unknown; the class-determining gates — network id,
    /// expiry, prev root, epoch chain, quorum/signer authorization — are
    /// state-shape independent because `apply_signed_update` checks them in
    /// that order).
    /// Returns the rejection class the live daemon MUST name.
    ///
    /// Note: the live daemon adjudicates against
    /// `replay_membership_snapshot_and_log(snapshot, log)`, not the raw
    /// snapshot. In steady state the replay folds only NEW log entries
    /// (entries with `epoch_prev` below the snapshot epoch are skipped), so
    /// the snapshot-derived identity is exact; a crash-window log tail could
    /// make an earlier gate fire first — the stage would then FAIL (fail
    /// closed), which is acceptable for a control.
    pub(crate) fn offline_triage(
        identity: &LiveStateIdentity,
        envelope: &str,
        now_unix: u64,
    ) -> Result<String, String> {
        let signed =
            decode_signed_update(envelope).map_err(|e| format!("triage decode failed: {e}"))?;
        // A filler roster as large as the live quorum keeps the synthetic
        // state valid; none of the fillers is the attacker's approver.
        let approver_set: Vec<MembershipApprover> = (0..identity.quorum_threshold)
            .map(|i| {
                // Per-index seeds: state validation rejects a pubkey reused
                // across approver ids, so fillers must not share one key.
                let mut seed = [7u8; 32];
                seed[0] = u8::try_from(i).unwrap_or(u8::MAX);
                MembershipApprover {
                    approver_id: format!("wf-filler-{i}"),
                    approver_pubkey_hex: hex(&SigningKey::from_bytes(&seed)
                        .verifying_key()
                        .to_bytes()),
                    role: MembershipApproverRole::Owner,
                    status: MembershipApproverStatus::Active,
                    created_at_unix: 100,
                }
            })
            .collect();
        let synthetic = MembershipState {
            schema_version: MEMBERSHIP_SCHEMA_VERSION,
            network_id: identity.network_id.clone(),
            epoch: identity.epoch,
            nodes: Vec::new(),
            approver_set,
            quorum_threshold: u8::try_from(identity.quorum_threshold)
                .map_err(|_| "triage quorum outside u8".to_owned())?,
            metadata_hash: None,
            tombstones: Vec::new(),
        };
        // The synthetic state's own root differs from the live one; patch the
        // record's prev root to the synthetic root so the prev-root gate
        // passes and the class is decided by the QUORUM/SIGNER gate (the
        // gate under test), mirroring the live target where prev root
        // matches.
        let mut triage_signed = signed.clone();
        triage_signed.record.prev_state_root = synthetic
            .state_root_hex()
            .map_err(|e| format!("triage synthetic root: {e}"))?;
        let mut cache = MembershipReplayCache::default();
        match apply_signed_update(&synthetic, &triage_signed, now_unix, &mut cache) {
            Ok(_) => Err(
                "triage: forged update was ACCEPTED by the synthetic state — the \
                          control would be vacuous; refusing to ship"
                    .to_owned(),
            ),
            Err(err) => Ok(class_of(&err)),
        }
    }

    /// The stable rejection-class substring an error maps to. The order
    /// mirrors `verify_membership_signatures`: the distinct-signer/quorum
    /// threshold is checked before per-signer authorization, and both fire
    /// before the cryptographic signature verify.
    pub(crate) fn class_of(err: &MembershipError) -> String {
        let text = err.to_string();
        if text.contains("threshold signature requirements not met") {
            "threshold signature requirements not met".to_owned()
        } else if text.contains("signer is not authorized") {
            "signer is not authorized".to_owned()
        } else if text.contains("signature verification failed") {
            "signature verification failed".to_owned()
        } else if text.contains("epoch chain mismatch") {
            "epoch chain mismatch".to_owned()
        } else {
            text
        }
    }

    // ── expectations + adjudication ──────────────────────────────────────

    /// What each vector must show for the control to pass.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct ForgeryExpectation {
        pub(crate) tag: &'static str,
        pub(crate) rejection_class: &'static str,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct WireForgeryOutcome {
        pub(crate) verdicts: Vec<(&'static str, bool, String)>,
        pub(crate) pass: bool,
        /// WHAT the legs established. `pass` is `finding == Rejected`; the
        /// other three are all non-passes and are not interchangeable.
        pub(crate) finding: WireForgeryFinding,
    }

    /// What the control established. Before this type every non-pass was
    /// reported as "control inverted: one or more forgeries moved state or
    /// was not rejected", which reads as a security failure of the product.
    /// lenovo-lab-967 showed the cost: the run's setup had failed, the target
    /// daemon had no gossip socket, the forged datagrams reached nothing,
    /// both IPC forgeries were rejected by name and no state moved, and the
    /// stage still said "control inverted".
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum WireForgeryFinding {
        /// Every forgery was rejected by name and no state moved.
        Rejected,
        /// Acceptance evidence: state moved on a node, or an IPC forgery drew
        /// a reply that is not an error. The product failed the control.
        Inverted,
        /// The legs that need the target's gossip socket (both UDP datagrams
        /// and the gossip push) never reached the verifier, because the
        /// daemon itself says it has no gossip transport; every other leg
        /// passed. The fault was not applied, so nothing was proven either
        /// way: a blocking non-pass, never a pass and never "inverted".
        Undelivered,
        /// Nothing was accepted and no state moved, but at least one
        /// rejection was not shown by name. The control fails as before.
        NotWitnessed,
    }

    impl WireForgeryFinding {
        /// Stable token for the transcript header and the stage summary.
        pub(crate) fn as_str(self) -> &'static str {
            match self {
                WireForgeryFinding::Rejected => "PASS",
                WireForgeryFinding::Inverted => "INVERTED",
                WireForgeryFinding::Undelivered => "UNDELIVERED",
                WireForgeryFinding::NotWitnessed => "NOT-WITNESSED",
            }
        }
    }

    impl WireForgeryOutcome {
        pub(crate) fn is_control_pass(&self) -> bool {
            self.pass
        }
    }

    pub(crate) const ROLE_DENIAL_MARKER: &str = "command denied";

    /// The daemon's reply to `gossip push` when it has no gossip socket
    /// (`rustynetd/src/daemon.rs`, `ingest_inbound_gossip_bundle`:
    /// `Err("gossip transport not bound")`, rendered `err|...` on the IPC
    /// line). Compared whole: a reply that merely contains these words is not
    /// this statement.
    pub(crate) const GOSSIP_NOT_BOUND_REPLY: &str = "err|gossip transport not bound";

    /// The three legs that can only reach the verifier through the target's
    /// gossip socket.
    const GOSSIP_SOCKET_LEGS: &[&str] = &[
        "WF-A_udp_forged_rejected",
        "WF-B_udp_superseded_rejected",
        "WF-E_ipc_gossip_forged_rejected",
    ];

    /// Pure adjudication. IPC legs: the attacker-observed reply must be an
    /// `err|…` REJECTION in one of the two accepted families — either the
    /// triaged membership/gossip rejection class (signature / epoch gate) or
    /// `command denied: current node role does not permit this operation`
    /// (the daemon's per-role IPC authorization gate, which on a non-admin
    /// node fires BEFORE the membership gates and is the stricter default-
    /// deny outcome; live-run livelab-1789430002-b0aba24a2721 showed the
    /// exit-role daemon denies the command outright). Success replies or
    /// non-rejection noise fail the leg. UDP legs: each datagram was sent
    /// (exit 0) AND the daemon's journal shows `gossip_recv_error` at least
    /// once in THAT datagram's own disjoint window. Immobile-state legs:
    /// snapshot/watermark/log hashes byte-identical on BOTH nodes; the
    /// daemon's `status` reply contains no `restricted_safe_mode=true`.
    /// Any miss is a named verdict; `pass` is the AND.
    pub(crate) fn adjudicate(
        forged_class: &str,
        superseded_class: &str,
        pre_target: &TargetProbe,
        post_target: &TargetPost,
        pre_aux: &NodeStateHashes,
        post_aux: &AuxPost,
    ) -> WireForgeryOutcome {
        let mut verdicts: Vec<(&'static str, bool, String)> = Vec::new();
        let mut v = |tag: &'static str, ok: bool, detail: String| verdicts.push((tag, ok, detail));

        v(
            "WF-A_udp_forged_rejected",
            post_aux.udp_forged_sent == "0" && post_target.udp_forged_hits >= 1,
            format!(
                "udp sent={} journal gossip_recv_error hits in [t0,mid]={}",
                post_aux.udp_forged_sent, post_target.udp_forged_hits
            ),
        );
        v(
            "WF-B_udp_superseded_rejected",
            post_aux.udp_superseded_sent == "0" && post_target.udp_superseded_hits >= 1,
            format!(
                "udp sent={} journal gossip_recv_error hits in [mid,now]={}",
                post_aux.udp_superseded_sent, post_target.udp_superseded_hits
            ),
        );
        let ipc_ok = |reply: &str, class: &str| {
            reply.starts_with("err|")
                && (reply.contains(class) || reply.contains(ROLE_DENIAL_MARKER))
        };
        v(
            "WF-C_ipc_forged_rejected",
            ipc_ok(&post_target.ipc_forged, forged_class),
            format!(
                "reply={} expected_class={forged_class} (or role-gate {})",
                post_target.ipc_forged, ROLE_DENIAL_MARKER
            ),
        );
        v(
            "WF-D_ipc_superseded_rejected",
            ipc_ok(&post_target.ipc_superseded, superseded_class),
            format!(
                "reply={} expected_class={superseded_class} (or role-gate {})",
                post_target.ipc_superseded, ROLE_DENIAL_MARKER
            ),
        );
        v(
            "WF-E_ipc_gossip_forged_rejected",
            post_target.ipc_gossip.starts_with("err|")
                && (post_target.ipc_gossip.starts_with("err|gossip rejected:")
                    || post_target.ipc_gossip.contains(ROLE_DENIAL_MARKER)),
            format!("reply={}", post_target.ipc_gossip),
        );
        v(
            "target_state_immobile",
            pre_target.hashes == post_target.hashes,
            format!(
                "snap {}/{} wm {}/{} log {}/{}",
                pre_target.hashes.snap,
                post_target.hashes.snap,
                pre_target.hashes.wm,
                post_target.hashes.wm,
                pre_target.hashes.mlog,
                post_target.hashes.mlog
            ),
        );
        v(
            "aux_view_unchanged",
            *pre_aux == post_aux.hashes,
            format!(
                "snap {}/{} wm {}/{} log {}/{}",
                pre_aux.snap,
                post_aux.hashes.snap,
                pre_aux.wm,
                post_aux.hashes.wm,
                pre_aux.mlog,
                post_aux.hashes.mlog
            ),
        );
        v(
            "no_restricted_safe_mode_flap",
            post_target.safe_flaps == 0,
            format!("safe_flaps={}", post_target.safe_flaps),
        );

        let pass = verdicts.iter().all(|(_, ok, _)| *ok);
        let failed = |tag: &str| verdicts.iter().any(|(t, ok, _)| *t == tag && !*ok);
        // Acceptance evidence, checked FIRST so nothing below can soften it:
        // state moved on either node, or an IPC forgery drew a non-empty reply
        // that is not an error. (An empty reply is a transport gap, and an
        // `err|` reply of the wrong class is an unrelated refusal: neither
        // shows acceptance, both stay failures under `NotWitnessed`.)
        let ipc_accepted = |reply: &str| {
            let reply = reply.trim();
            !reply.is_empty() && !reply.starts_with("err|")
        };
        let accepted = failed("target_state_immobile")
            || failed("aux_view_unchanged")
            || ipc_accepted(&post_target.ipc_forged)
            || ipc_accepted(&post_target.ipc_superseded)
            || ipc_accepted(&post_target.ipc_gossip);
        // Undelivered only when the daemon itself says it has no gossip
        // socket AND every failing leg is one that needs that socket. A
        // restricted-safe-mode reading, or a failed membership IPC leg, is
        // not explained by a missing gossip socket and keeps the failure.
        let only_gossip_socket_legs_failed = verdicts
            .iter()
            .filter(|(_, ok, _)| !*ok)
            .all(|(tag, _, _)| GOSSIP_SOCKET_LEGS.contains(tag));
        let finding = if pass {
            WireForgeryFinding::Rejected
        } else if accepted {
            WireForgeryFinding::Inverted
        } else if post_target.ipc_gossip.trim() == GOSSIP_NOT_BOUND_REPLY
            && only_gossip_socket_legs_failed
        {
            WireForgeryFinding::Undelivered
        } else {
            WireForgeryFinding::NotWitnessed
        };
        WireForgeryOutcome {
            verdicts,
            pass,
            finding,
        }
    }

    /// The stage outcome for a non-passing control. Every text keeps the
    /// `wire-forgery negative control [target <alias>]:` prefix that report
    /// readers match. `Undelivered` is `NotProven { FaultUnverified }`
    /// ("unverified fault application is never a pass"): blocking, visible,
    /// and no longer filed as a product failure.
    pub(crate) fn non_pass_outcome(
        finding: WireForgeryFinding,
        target_alias: &str,
        transcript: &str,
    ) -> StageOutcome {
        let prefix = format!("wire-forgery negative control [target {target_alias}]");
        match finding {
            WireForgeryFinding::Inverted => StageOutcome::Failed(format!(
                "{prefix}: control inverted: a forgery was accepted or moved state; \
                 transcript follows\n{transcript}"
            )),
            WireForgeryFinding::Undelivered => StageOutcome::NotProven {
                reason: ReasonCode::FaultUnverified,
                detail: format!(
                    "{prefix}: attack undelivered: the target daemon has no gossip transport \
                     bound (`{GOSSIP_NOT_BOUND_REPLY}`), so the forged datagrams and the gossip \
                     push never reached the verifier; no forgery was accepted and no state \
                     moved; the mesh was not fully set up when this control ran; transcript \
                     follows\n{transcript}"
                ),
            },
            // `Rejected` never reaches this function on the pass path; if it
            // ever does, the caller asked for a non-pass outcome and gets a
            // failure rather than a silent pass.
            WireForgeryFinding::NotWitnessed | WireForgeryFinding::Rejected => {
                StageOutcome::Failed(format!(
                    "{prefix}: rejection not witnessed: no forgery was accepted and no state \
                     moved, but at least one forgery was not rejected by name; transcript \
                     follows\n{transcript}"
                ))
            }
        }
    }

    // ── transport ────────────────────────────────────────────────────────

    fn run_remote_argv(
        shell: &Arc<dyn RemoteShellHost>,
        argv: &[&str],
    ) -> Result<(i32, String, String), String> {
        let status = shell
            .run_argv(argv, &[], &[])
            .map_err(|err| format!("transport failure running {argv:?}: {err}"))?;
        Ok((
            status.code,
            String::from_utf8_lossy(&status.stdout).into_owned(),
            String::from_utf8_lossy(&status.stderr).into_owned(),
        ))
    }

    // ── the control body ─────────────────────────────────────────────────

    /// The (QH-88) control body. A working control returns
    /// [`StageOutcome::Passed`] (every forgery rejected by name with zero
    /// state movement on either node).
    pub(crate) fn run_wire_forgery_control(
        workdir: &Path,
        target_alias: &str,
        target_adapter: &dyn NodeAdapter,
        aux_adapter: Option<&dyn NodeAdapter>,
    ) -> StageOutcome {
        let fail = |reason: String| {
            StageOutcome::Failed(format!(
                "wire-forgery negative control [target {target_alias}]: {reason}"
            ))
        };
        if target_adapter.platform() != VmGuestPlatform::Linux {
            return fail(format!(
                "target platform {:?} cannot host the wire-forgery attack (fail closed)",
                target_adapter.platform()
            ));
        }
        let Some(aux_adapter) = aux_adapter else {
            return StageOutcome::Skipped(
                "wire-forgery negative control: no second Linux node for the external UDP \
                 leg; a same-node-only attack cannot prove wire-level rejection (rule 4)"
                    .to_owned(),
            );
        };
        if aux_adapter.platform() != VmGuestPlatform::Linux {
            return fail(format!(
                "aux platform {:?} cannot host the external UDP leg (fail closed)",
                aux_adapter.platform()
            ));
        }
        let target_shell = match target_adapter.shell_host() {
            Ok(shell) => shell,
            Err(err) => return fail(format!("no remote shell host on target: {err}")),
        };
        let aux_shell = match aux_adapter.shell_host() {
            Ok(shell) => shell,
            Err(err) => return fail(format!("no remote shell host on aux: {err}")),
        };
        let target_mesh_ip = match target_adapter.collect_mesh_ip() {
            Ok(ip) => ip,
            Err(err) => return fail(format!("target mesh ip: {err}")),
        };

        // 1. Phase-1 probe on BOTH nodes (baseline hashes + target state).
        let target_probe_out = match run_remote_argv(
            &target_shell,
            &[
                "bash",
                "-c",
                PROBE_SCRIPT,
                "wf-probe",
                SNAPSHOT_PATH,
                WATERMARK_PATH,
                LOG_PATH,
            ],
        ) {
            Ok((0, out, _)) => out,
            Ok((code, _, err)) => {
                return fail(format!("target probe exited {code}: {err}"));
            }
            Err(err) => return fail(err),
        };
        let target_probe = match parse_probe(&target_probe_out) {
            Ok(p) => p,
            Err(err) => return fail(format!("target probe parse: {err}")),
        };
        let aux_probe_out = match run_remote_argv(
            &aux_shell,
            &[
                "bash",
                "-c",
                PROBE_SCRIPT,
                "wf-probe",
                SNAPSHOT_PATH,
                WATERMARK_PATH,
                LOG_PATH,
            ],
        ) {
            Ok((0, out, _)) => out,
            Ok((code, _, err)) => return fail(format!("aux probe exited {code}: {err}")),
            Err(err) => return fail(err),
        };
        let aux_probe = match parse_probe(&aux_probe_out) {
            Ok(p) => p,
            Err(err) => return fail(format!("aux probe parse: {err}")),
        };
        if aux_probe.state_hex.is_empty() {
            return StageOutcome::Skipped(
                "wire-forgery negative control: aux node carries no membership snapshot; \
                 'second node's converged view unchanged' cannot be adjudicated (rule 4)"
                    .to_owned(),
            );
        }

        // 2. Mint the chain-correct forgeries against the LIVE identity and
        //    prove each expected rejection class offline BEFORE shipping.
        let identity = match state_identity_from_snapshot(&target_probe.state_hex) {
            Ok(i) => i,
            Err(err) => return fail(err),
        };
        let attacker_key = SigningKey::from_bytes(&[0xA5u8; 32]);
        let now = unix_now();
        let forged_envelope =
            match mint_forged_update(&identity, identity.epoch + 1, &attacker_key, now) {
                Ok(e) => e,
                Err(err) => return fail(format!("mint forged: {err}")),
            };
        let superseded_envelope =
            match mint_forged_update(&identity, identity.epoch, &attacker_key, now) {
                Ok(e) => e,
                Err(err) => return fail(format!("mint superseded: {err}")),
            };
        let forged_class = match offline_triage(&identity, &forged_envelope, now) {
            Ok(c) => c,
            Err(err) => return fail(err),
        };
        let superseded_class = match offline_triage(&identity, &superseded_envelope, now) {
            Ok(c) => c,
            Err(err) => return fail(err),
        };

        // WF-E: a candidate-format gossip bundle under the attacker key —
        // unknown to the daemon's known-peer roster (which is loaded from the
        // signed membership snapshot the attacker cannot write).
        let gossip_bundle = match mint_bundle_with_timestamp(
            &attacker_key,
            1,
            now,
            identity.epoch,
            CandidateSet::default(),
        ) {
            Ok(b) => serialise_bundle(&b),
            Err(err) => return fail(format!("mint gossip bundle: {err}")),
        };

        // 3. Fire. UDP legs FIRST from the aux node, in THREE remote steps so
        //    the journal-window boundary `mid` is stamped by the TARGET's own
        //    clock — the clock its journald stamps the counted rejection
        //    lines with. (One combined aux script that stamps `mid` itself
        //    ran the boundary on the AUX clock; with the aux clock ahead of
        //    the target clock both rejection lines landed in [t0,mid] and
        //    the superseded window counted 0 — lenovo-lab-915.) Sequence:
        //    forged datagram (aux script sleeps 6 s so the first rejection
        //    line is drained and stamped), `mid` stamp on the target, then
        //    the superseded datagram + aux re-hash.
        let (aux_forged_sent, aux_forged_diag) = {
            let out = match run_remote_argv(
                &aux_shell,
                &[
                    "bash",
                    "-c",
                    AUX_SEND_FORGED_SCRIPT,
                    "wf-aux-forged",
                    &target_mesh_ip,
                    &RUSTYNET_GOSSIP_PORT.to_string(),
                    &forged_envelope,
                ],
            ) {
                Ok((0, out, _)) => out,
                Ok((code, out, err)) => {
                    if let Some(cause) = named_tool_error(&out) {
                        return fail(format!("aux attack preflight: {cause}"));
                    }
                    return fail(format!("aux forged-send exited {code}: {err}"));
                }
                Err(err) => return fail(err),
            };
            let sent = match parse_aux_forged_sent(&out) {
                Ok(sent) => sent,
                Err(err) => return fail(format!("aux forged-send parse: {err}")),
            };
            (sent, parse_aux_forged_diag(&out))
        };
        let target_mid_ts = {
            let out = match run_remote_argv(
                &target_shell,
                &["bash", "-c", TARGET_MID_SCRIPT, "wf-target-mid"],
            ) {
                Ok((0, out, _)) => out,
                Ok((code, _, err)) => {
                    return fail(format!("target mid stamp exited {code}: {err}"));
                }
                Err(err) => return fail(err),
            };
            match parse_target_mid(&out) {
                Ok(ts) => ts,
                Err(err) => return fail(format!("target mid stamp parse: {err}")),
            }
        };
        let aux_out = match run_remote_argv(
            &aux_shell,
            &[
                "bash",
                "-c",
                AUX_SEND_SUPERSEDED_SCRIPT,
                "wf-aux-superseded",
                &target_mesh_ip,
                &RUSTYNET_GOSSIP_PORT.to_string(),
                &superseded_envelope,
                SNAPSHOT_PATH,
                WATERMARK_PATH,
                LOG_PATH,
            ],
        ) {
            Ok((0, out, _)) => out,
            Ok((code, out, err)) => {
                // A named tool preflight (exit 3) puts its cause on stdout;
                // surface it before falling back to the exit code.
                if let Some(cause) = named_tool_error(&out) {
                    return fail(format!("aux attack preflight: {cause}"));
                }
                return fail(format!("aux attack exited {code}: {err}"));
            }
            Err(err) => return fail(err),
        };
        let mut aux_post = match parse_aux_post(&aux_out) {
            Ok(p) => p,
            Err(err) => return fail(format!("aux attack parse: {err}")),
        };
        aux_post.udp_forged_sent = aux_forged_sent;
        aux_post.forged_send_diag = aux_forged_diag;
        aux_post.mid_ts = target_mid_ts;

        let target_out = match run_remote_argv(
            &target_shell,
            &[
                "bash",
                "-c",
                TARGET_ATTACK_SCRIPT,
                "wf-target",
                IPC_SOCKET,
                &target_probe.epoch_sec.to_string(),
                SNAPSHOT_PATH,
                WATERMARK_PATH,
                LOG_PATH,
                &b64(forged_envelope.as_bytes()),
                &b64(superseded_envelope.as_bytes()),
                &b64(&gossip_bundle),
                &aux_post.mid_ts.to_string(),
            ],
        ) {
            Ok((0, out, _)) => out,
            Ok((code, out, err)) => {
                if let Some(cause) = named_tool_error(&out) {
                    return fail(format!("target attack preflight: {cause}"));
                }
                return fail(format!("target attack exited {code}: {err}"));
            }
            Err(err) => return fail(err),
        };
        let target_post = match parse_target_post(&target_out) {
            Ok(p) => p,
            Err(err) => return fail(format!("target attack parse: {err}")),
        };

        // 4. Adjudicate (pure) and write the witness on the ONLY pass path.
        let outcome = adjudicate(
            &forged_class,
            &superseded_class,
            &target_probe,
            &target_post,
            &aux_probe.hashes,
            &aux_post,
        );
        let transcript = render_transcript(
            &TranscriptFacts {
                identity: &identity,
                forged_class: &forged_class,
                superseded_class: &superseded_class,
                pre_target: &target_probe,
                post_target: &target_post,
                pre_aux: &aux_probe.hashes,
                post_aux: &aux_post,
            },
            &outcome,
        );
        conclude(&outcome, target_alias, &transcript, &mut |transcript| {
            std::fs::create_dir_all(workdir)
                .map_err(|e| format!("create {}: {e}", workdir.display()))
                .and_then(|_| {
                    std::fs::write(workdir.join(WIRE_FORGERY_TRANSCRIPT_FILE), transcript)
                        .map_err(|e| format!("write transcript: {e}"))
                })
        })
    }

    /// The stage's verdict from the adjudicated outcome: the tail of the
    /// stage body as a pure function, so the line that keeps a non-pass from
    /// being recorded as a pass is tested (F-9 of the 41-patch review).
    ///
    /// The ONLY pass path: the adjudication passed AND its finding is
    /// `Rejected` AND the witness transcript was written. Everything else
    /// goes to [`non_pass_outcome`], which never returns a pass, and the
    /// witness is not written. `pass` and `finding` always agree when they
    /// come from [`adjudicate`]; requiring both means a disagreement can only
    /// fail.
    pub(crate) fn conclude(
        outcome: &WireForgeryOutcome,
        target_alias: &str,
        transcript: &str,
        write_witness: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> StageOutcome {
        if !outcome.pass || outcome.finding != WireForgeryFinding::Rejected {
            return non_pass_outcome(outcome.finding, target_alias, transcript);
        }
        if let Err(err) = write_witness(transcript) {
            return StageOutcome::Failed(format!(
                "wire-forgery negative control [target {target_alias}]: witness write failed (pass unwitnessed): {err}"
            ));
        }
        StageOutcome::Passed
    }

    /// Everything the transcript renders from, bundled to keep the renderer's
    /// signature small.
    struct TranscriptFacts<'a> {
        identity: &'a LiveStateIdentity,
        forged_class: &'a str,
        superseded_class: &'a str,
        pre_target: &'a TargetProbe,
        post_target: &'a TargetPost,
        pre_aux: &'a NodeStateHashes,
        post_aux: &'a AuxPost,
    }

    fn render_transcript(facts: &TranscriptFacts<'_>, outcome: &WireForgeryOutcome) -> String {
        let TranscriptFacts {
            identity,
            forged_class,
            superseded_class,
            pre_target,
            post_target,
            pre_aux,
            post_aux,
        } = *facts;
        let mut out = String::new();
        // The header names the verdict. It used to say "PASS transcript" on
        // every run, including the failing ones it was attached to.
        out.push_str(&format!(
            "QH-88 wire-forgery negative control — transcript (verdict: {})\n",
            outcome.finding.as_str()
        ));
        out.push_str(&format!(
            "target identity: network_id={} epoch={} prev_state_root={}\n",
            identity.network_id, identity.epoch, identity.prev_state_root
        ));
        out.push_str(&format!(
            "expected forged rejection class: {forged_class}\n"
        ));
        out.push_str(&format!(
            "expected superseded rejection class: {superseded_class}\n"
        ));
        // Persist the window boundary values so a misattribution like
        // lenovo-lab-915 can be diagnosed from the transcript alone.
        out.push_str(&format!(
            "windows (target clock): t0={} mid={}\n\n",
            pre_target.epoch_sec, post_aux.mid_ts
        ));
        for (tag, ok, detail) in &outcome.verdicts {
            out.push_str(&format!(
                "[{}] {tag}: {detail}\n",
                if *ok { "PASS" } else { "FAIL" }
            ));
        }
        out.push_str("\n## target pre hashes\n");
        out.push_str(&format!("snapshot {}\n", pre_target.hashes.snap));
        out.push_str(&format!("watermark {}\n", pre_target.hashes.wm));
        out.push_str(&format!("log {}\n", pre_target.hashes.mlog));
        out.push_str("## target post hashes\n");
        out.push_str(&format!("snapshot {}\n", post_target.hashes.snap));
        out.push_str(&format!("watermark {}\n", post_target.hashes.wm));
        out.push_str(&format!("log {}\n", post_target.hashes.mlog));
        out.push_str("## aux pre hashes\n");
        out.push_str(&format!("snapshot {}\n", pre_aux.snap));
        out.push_str(&format!("watermark {}\n", pre_aux.wm));
        out.push_str(&format!("log {}\n", pre_aux.mlog));
        out.push_str("## aux post hashes\n");
        out.push_str(&format!("snapshot {}\n", post_aux.hashes.snap));
        out.push_str(&format!("watermark {}\n", post_aux.hashes.wm));
        out.push_str(&format!("log {}\n", post_aux.hashes.mlog));
        out.push_str("## attacker-observed IPC replies\n");
        out.push_str(&format!("forged: {}\n", post_target.ipc_forged));
        out.push_str(&format!("superseded: {}\n", post_target.ipc_superseded));
        out.push_str(&format!("gossip: {}\n", post_target.ipc_gossip));
        out.push_str("## journal diagnostics (observation only, never adjudicated)\n");
        out.push_str(&format!("{}\n", post_target.diag));
        // The aux legs' observation-only send diagnostics: one line per leg,
        // only when that leg's script emitted at least one diag token (old
        // single-shot output renders nothing here). attempts is the retry
        // count; a leg whose script is too old to carry the token renders
        // `-`. Never adjudicated.
        for (leg, diag) in [
            ("forged", &post_aux.forged_send_diag),
            ("superseded", &post_aux.superseded_send_diag),
        ] {
            if diag.is_present() {
                out.push_str(&format!(
                    "aux {leg} send: attempts={} last_err={} route={}\n",
                    diag.attempts
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                    diag.last_err,
                    diag.route,
                ));
            }
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const NOW: u64 = 1_773_000_000;

        fn hashes(tag: &str) -> NodeStateHashes {
            NodeStateHashes {
                snap: format!("{tag}-snap"),
                wm: format!("{tag}-wm"),
                mlog: format!("{tag}-log"),
            }
        }

        fn sample_identity() -> LiveStateIdentity {
            LiveStateIdentity {
                network_id: "wf-net".to_owned(),
                epoch: 3,
                prev_state_root: "abc".to_owned(),
                quorum_threshold: 1,
            }
        }

        fn hex_encode(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        /// katana-xnet-1233: socat's half-close grace (`-t`) defaults to 0.5 s, so
        /// a daemon reply slower than that came back EMPTY and WF-C inverted.
        /// Every IPC call in the attack script must wait as long as `-T`.
        #[test]
        fn target_attack_script_ipc_helper_waits_for_the_reply_after_stdin_eof() {
            let helper = wire_forgery::TARGET_ATTACK_SCRIPT
                .lines()
                .find(|l| l.starts_with("ipc() {"))
                .expect("the attack script defines the ipc helper");
            assert!(
                helper.contains("socat -t 10 -T 10 - UNIX-CONNECT:"),
                "ipc helper must set the socat half-close grace -t as well as -T: {helper}"
            );
            // Every socat invocation that talks to the IPC socket goes through the
            // helper: a bare `socat ... UNIX-CONNECT` elsewhere would bypass it.
            let direct = wire_forgery::TARGET_ATTACK_SCRIPT
                .lines()
                .filter(|l| l.contains("UNIX-CONNECT"))
                .count();
            assert_eq!(
                direct, 1,
                "only the ipc helper may connect to the IPC socket"
            );
        }

        #[test]
        fn decode_hex_round_trip_and_errors() {
            let bytes = b"network_id=wf-net";
            assert_eq!(decode_hex_str(&hex_encode(bytes)).unwrap(), bytes.to_vec());
            assert!(decode_hex_str("abc").is_err());
            assert!(decode_hex_str("zz").is_err());
            assert!(decode_hex_str("").unwrap().is_empty());
        }

        #[test]
        fn state_identity_parses_payload_fields() {
            let payload = "network_id=wf-net\nepoch=3\nquorum_threshold=1\n";
            let state_hex = hex_encode(payload.as_bytes());
            let identity = state_identity_from_snapshot(&state_hex).unwrap();
            assert_eq!(identity.network_id, "wf-net");
            assert_eq!(identity.epoch, 3);
            assert_eq!(identity.quorum_threshold, 1);
            assert_eq!(
                identity.prev_state_root,
                sha256_hex_bytes(payload.as_bytes())
            );
        }

        #[test]
        fn state_identity_rejects_missing_or_bad_payload() {
            assert!(state_identity_from_snapshot("").is_err());
            let no_quorum = hex_encode(b"network_id=n\nepoch=1\n");
            assert!(
                state_identity_from_snapshot(&no_quorum)
                    .unwrap_err()
                    .contains("quorum_threshold")
            );
            let zero_quorum = hex_encode(b"network_id=n\nepoch=1\nquorum_threshold=0\n");
            assert!(
                state_identity_from_snapshot(&zero_quorum)
                    .unwrap_err()
                    .contains("outside the u8")
            );
        }

        /// Regression pin for the review BLOCKER: the superseded leg's aux
        /// stdout MUST carry the post-attack state hashes; a parser that
        /// accepts output without them would silently drop the
        /// `aux_view_unchanged` leg.
        #[test]
        fn parse_aux_post_requires_hash_tokens() {
            let mut out = String::from("wf_udp_superseded_sent=0\n");
            assert!(parse_aux_post(&out).is_err());
            out.push_str("wf_snap_sha=a\nwf_wm_sha=b\nwf_log_sha=c\n");
            let parsed = parse_aux_post(&out).unwrap();
            assert_eq!(parsed.hashes.snap, "a");
            assert_eq!(parsed.hashes.wm, "b");
            assert_eq!(parsed.hashes.mlog, "c");
            assert_eq!(parsed.udp_superseded_sent, "0");
            // The aux clock no longer supplies the window boundary — the
            // caller fills `udp_forged_sent`/`mid_ts` from the forged leg
            // and the target stamp.
            assert_eq!(parsed.udp_forged_sent, "");
            assert_eq!(parsed.mid_ts, 0);
        }

        /// The window boundary MUST be stamped by the TARGET guest's clock,
        /// never the aux guest's: lenovo-lab-915 failed WF-B with
        /// [t0,mid]=2/[mid,now]=0 hits after an aux-stamped `mid` ran ahead
        /// of the target journal's clock. This pins the script bodies (the
        /// sequencing itself is host-side and covered by the control body).
        /// The aux send status tokens and the 6 s forged-leg hold are pinned
        /// here textually AND behaviourally by the `aux_send_retry_tests`
        /// module (the retry loop changed the token's text: the status is
        /// now the LAST attempt's exit status, carried in `$wf_status`).
        #[test]
        fn window_boundary_is_stamped_by_the_target_clock() {
            assert!(!AUX_SEND_FORGED_SCRIPT.contains("wf_mid_ts"));
            assert!(!AUX_SEND_SUPERSEDED_SCRIPT.contains("wf_mid_ts"));
            assert!(TARGET_MID_SCRIPT.contains("wf_mid_ts=$(date +%s)"));
            // Drain margin BEFORE the boundary stamp: the forged leg holds
            // long enough that its rejection line is journalled before the
            // target stamps `mid`, keeping [t0,mid] and [mid,now) disjoint
            // in one clock domain.
            assert!(AUX_SEND_FORGED_SCRIPT.contains("sleep 6"));
            assert!(AUX_SEND_FORGED_SCRIPT.contains("echo \"wf_udp_forged_sent=$wf_status\""));
            assert!(
                AUX_SEND_SUPERSEDED_SCRIPT.contains("echo \"wf_udp_superseded_sent=$wf_status\"")
            );
            // The status tokens are still the pipeline status of
            // `printf | socat` (socat's, no pipefail) for the LAST attempt.
            assert!(AUX_SEND_FORGED_SCRIPT.contains("wf_status=$?"));
            assert!(AUX_SEND_SUPERSEDED_SCRIPT.contains("wf_status=$?"));
            // The `mid` stamp still reaches the aux scripts' argv only as
            // the target-side step between the two legs (no mid token here).
            assert!(!AUX_SEND_FORGED_SCRIPT.contains("wf_max_attempts=0"));
            assert!(!AUX_SEND_SUPERSEDED_SCRIPT.contains("wf_max_attempts=0"));
        }

        #[test]
        fn parse_aux_forged_sent_and_target_mid_round_trip() {
            assert_eq!(
                parse_aux_forged_sent("wf_udp_forged_sent=0\n").unwrap(),
                "0"
            );
            assert!(parse_aux_forged_sent("something-else\n").is_err());
            assert_eq!(
                parse_target_mid("wf_mid_ts=1793942464\n").unwrap(),
                1_793_942_464
            );
            assert_eq!(
                parse_target_mid(&format!("wf_mid_ts={NOW}\n")).unwrap(),
                NOW
            );
            assert!(parse_target_mid("wf_mid_ts=not-a-number\n").is_err());
            assert!(parse_target_mid("").is_err());
        }

        #[test]
        fn parse_target_post_split_windows_and_preflight() {
            let full = "\
wf_ipc_forged=err|membership apply rejected: signer is not authorized
wf_ipc_superseded=err|membership apply rejected: epoch chain mismatch
wf_ipc_gossip=err|gossip rejected: unknown-peer
wf_safe_flaps=0
wf_snap_sha2=a2
wf_wm_sha2=b2
wf_log_sha2=c2
wf_udp_forged_hits=1
wf_udp_superseded_hits=2
";
            let parsed = parse_target_post(full).unwrap();
            assert_eq!(parsed.udp_forged_hits, 1);
            assert_eq!(parsed.udp_superseded_hits, 2);
            assert_eq!(parsed.hashes.snap, "a2");
            assert_eq!(parsed.safe_flaps, 0);

            assert!(parse_target_post("wf_ipc_forged=x\n").is_err());
            let no_socat = "wf_error_no_socat=1\n";
            assert!(parse_target_post(no_socat).unwrap_err().contains("socat"));
        }

        #[test]
        fn parse_target_post_diag_is_optional_and_never_changes_the_verdict() {
            let base = "\
wf_ipc_forged=f\nwf_ipc_superseded=s\nwf_ipc_gossip=g\nwf_safe_flaps=0\n\
wf_snap_sha2=a2\nwf_wm_sha2=b2\nwf_log_sha2=c2\n\
wf_udp_forged_hits=1\nwf_udp_superseded_hits=1\n";
            // Absent diagnostics: parse still succeeds and says so explicitly.
            let bare = parse_target_post(base).unwrap();
            assert_eq!(bare.diag, "target_now=- recv_errors_total=- journal=-");
            // Present diagnostics are carried verbatim (journal text may contain '=').
            let with_diag = format!(
                "{base}wf_diag_target_now=1793942457.123456789\n\
wf_diag_recv_errors_total=2\n\
wf_diag_journal=1793942451.000100 h rustynetd[1]: gossip_recv_error reason=x=y|\n"
            );
            let rich = parse_target_post(&with_diag).unwrap();
            assert!(rich.diag.contains("target_now=1793942457.123456789"));
            assert!(rich.diag.contains("recv_errors_total=2"));
            assert!(rich.diag.contains("gossip_recv_error reason=x=y|"));
            // The diagnostics never feed the adjudicated hit counts.
            assert_eq!(rich.udp_forged_hits, bare.udp_forged_hits);
            assert_eq!(rich.udp_superseded_hits, bare.udp_superseded_hits);
        }

        /// Stub `sudo` for the `poll_hits` tests: answers
        /// `sudo journalctl -u rustynetd --since @S [--until @U]` from the
        /// fixture file, with journalctl's own inclusive whole-second bounds,
        /// and refuses (like journalctl does) an empty `--until @`.
        #[cfg(unix)]
        const STUB_SUDO: &str = r#"#!/bin/sh
shift
since=; until=
while [ $# -gt 0 ]; do
  case "$1" in
    --since) since=${2#@}; shift 2;;
    --until) [ -n "${2#@}" ] || exit 1; until=${2#@}; shift 2;;
    *) shift;;
  esac
done
awk -v s="$since" -v u="$until" '$1+0 >= s+0 && (u == "" || $1+0 <= u+0)' "$WF_FIXTURE"
"#;

        /// Run the target script's OWN `poll_hits` function against the stub
        /// `sudo`, so the journal-window arithmetic is exercised for real.
        #[cfg(unix)]
        fn run_poll_hits(fixture: &str, args: &str) -> String {
            use std::os::unix::fs::PermissionsExt;
            let start = TARGET_ATTACK_SCRIPT
                .find("poll_hits() {")
                .expect("poll_hits is defined in the target script");
            let rest = &TARGET_ATTACK_SCRIPT[start..];
            let function = &rest[..rest.find("\n}\n").expect("poll_hits ends") + 3];
            let dir = std::env::temp_dir().join(format!(
                "wf-poll-hits-{}-{}",
                std::process::id(),
                args.replace([' ', '"'], "_")
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            let fixture_path = dir.join("journal.txt");
            std::fs::write(&fixture_path, fixture).expect("fixture");
            let sudo = dir.join("sudo");
            std::fs::write(&sudo, STUB_SUDO).expect("stub sudo");
            std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755))
                .expect("chmod stub");
            let out = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("{function}\npoll_hits {args}\n"))
                .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
                .env("WF_FIXTURE", &fixture_path)
                .output()
                .expect("bash runs");
            let _ = std::fs::remove_dir_all(&dir);
            assert!(
                out.status.success(),
                "poll_hits failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        #[test]
        #[cfg(unix)]
        fn superseded_window_is_open_ended_and_keeps_a_late_in_second_line() {
            // lenovo-lab-917 journal: the forged datagram's line at ...987.554
            // and the superseded datagram's line at ...994.075, i.e. 75 ms
            // into the second the old `--until @$(date +%s)` bound could still
            // be sitting in (the script runs well under a second after it).
            // A third line, 5.4 s after the superseded one, stands for a stray:
            // it makes the bounded and the open-ended window distinguishable,
            // so the intended widening is pinned rather than implied.
            let fixture = "1793943987.554224 h rustynetd[1]: gossip_recv_error reason=a\n\
1793943994.074681 h rustynetd[1]: gossip_recv_error reason=b\n\
1793943999.500000 h rustynetd[1]: gossip_recv_error reason=c\n";
            // Forged window [t0, mid=994] holds ONLY the forged line.
            assert_eq!(run_poll_hits(fixture, "1793943987 1793943994"), "1");
            // A window bounded at the next whole second holds only the
            // superseded line (the old floored bound, had it been a second later).
            assert_eq!(run_poll_hits(fixture, "1793943994 1793943995"), "1");
            // Superseded window [mid, open) holds the late-in-second line AND
            // everything after it up to the end of the poll.
            assert_eq!(run_poll_hits(fixture, "1793943994 \"\""), "2");
        }

        #[test]
        fn superseded_poll_has_no_fixed_upper_bound() {
            assert!(TARGET_ATTACK_SCRIPT.contains("poll_hits \"$mid\" \"\""));
            assert!(!TARGET_ATTACK_SCRIPT.contains("poll_hits \"$mid\" \"$(date"));
        }

        #[test]
        fn target_script_emits_the_diagnostic_tokens_after_both_polls() {
            let polls_end = TARGET_ATTACK_SCRIPT
                .find("wf_udp_superseded_hits=")
                .expect("superseded poll present");
            for token in [
                "wf_diag_target_now=",
                "wf_diag_recv_errors_total=",
                "wf_diag_journal=",
            ] {
                let at = TARGET_ATTACK_SCRIPT
                    .find(token)
                    .unwrap_or_else(|| panic!("{token} missing from the target script"));
                assert!(
                    at > polls_end,
                    "{token} must come after the adjudicated polls"
                );
            }
        }

        #[test]
        fn parse_target_post_field_prefixes_do_not_collide() {
            // wf_snap_sha must not satisfy wf_snap_sha2 and vice versa.
            let out = "wf_snap_sha=x\nwf_snap_sha2=y\nwf_wm_sha2=y\nwf_log_sha2=y\n\
wf_ipc_forged=f\nwf_ipc_superseded=s\nwf_ipc_gossip=g\nwf_safe_flaps=0\n\
wf_udp_forged_hits=0\nwf_udp_superseded_hits=0\n";
            assert_eq!(parse_target_post(out).unwrap().hashes.snap, "y");
            assert_eq!(
                parse_aux_post(
                    "wf_snap_sha=x\nwf_wm_sha=x\nwf_log_sha=x\n\
wf_udp_forged_sent=0\nwf_udp_superseded_sent=0\nwf_mid_ts=5\n"
                )
                .unwrap()
                .hashes
                .snap,
                "x"
            );
        }

        #[test]
        fn triage_pins_rejection_classes_per_quorum() {
            let attacker_key = SigningKey::from_bytes(&[0xA5u8; 32]);
            let now = NOW;
            for (quorum, expected_forged, expected_superseded) in [
                (1u64, "signer is not authorized", "epoch chain mismatch"),
                (
                    2u64,
                    "threshold signature requirements not met",
                    "epoch chain mismatch",
                ),
            ] {
                let mut identity = sample_identity();
                identity.quorum_threshold = quorum;
                let forged =
                    mint_forged_update(&identity, identity.epoch + 1, &attacker_key, now).unwrap();
                assert_eq!(
                    offline_triage(&identity, &forged, now).unwrap(),
                    expected_forged,
                    "quorum {quorum} forged class"
                );
                let superseded =
                    mint_forged_update(&identity, identity.epoch, &attacker_key, now).unwrap();
                assert_eq!(
                    offline_triage(&identity, &superseded, now).unwrap(),
                    expected_superseded,
                    "quorum {quorum} superseded class"
                );
            }
        }

        fn all_pass_artifacts() -> (TargetProbe, TargetPost, NodeStateHashes, AuxPost) {
            let pre = hashes("pre");
            let post = hashes("pre");
            let probe = TargetProbe {
                hashes: pre.clone(),
                epoch_sec: NOW,
                state_hex: String::new(),
            };
            let target_post = TargetPost {
                hashes: post.clone(),
                ipc_forged: "err|membership apply rejected: signer is not authorized: x".to_owned(),
                ipc_superseded: "err|membership apply rejected: epoch chain mismatch".to_owned(),
                ipc_gossip: "err|gossip rejected: unknown-peer".to_owned(),
                udp_forged_hits: 1,
                udp_superseded_hits: 1,
                safe_flaps: 0,
                diag: String::new(),
            };
            let aux_post = AuxPost {
                hashes: post,
                udp_forged_sent: "0".to_owned(),
                udp_superseded_sent: "0".to_owned(),
                mid_ts: NOW,
                forged_send_diag: AuxSendDiag::default(),
                superseded_send_diag: AuxSendDiag::default(),
            };
            (probe, target_post, pre, aux_post)
        }

        fn adjudicate_all_pass() -> WireForgeryOutcome {
            let (probe, target_post, aux_pre, aux_post) = all_pass_artifacts();
            adjudicate(
                "signer is not authorized",
                "epoch chain mismatch",
                &probe,
                &target_post,
                &aux_pre,
                &aux_post,
            )
        }

        #[test]
        fn adjudicate_all_pass_is_control_pass() {
            let outcome = adjudicate_all_pass();
            assert!(outcome.pass, "fixture verdicts: {outcome:?}");
            assert_eq!(outcome.verdicts.len(), 8);
        }

        #[test]
        fn adjudicate_accepts_role_gate_denial_as_rejection() {
            // Live evidence (livelab-1789430002-b0aba24a2721): a non-admin
            // daemon's role gate denies the IPC command outright, BEFORE the
            // membership gates. That is a valid rejection family.
            let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
            target_post.ipc_forged =
                "err|command denied: current node role does not permit this operation".to_owned();
            target_post.ipc_superseded =
                "err|command denied: current node role does not permit this operation".to_owned();
            target_post.ipc_gossip =
                "err|command denied: current node role does not permit this operation".to_owned();
            let outcome = adjudicate(
                "signer is not authorized",
                "epoch chain mismatch",
                &probe,
                &target_post,
                &aux_pre,
                &aux_post,
            );
            assert!(outcome.pass, "role-denial fixture verdicts: {outcome:?}");
        }

        #[test]
        fn adjudicate_rejects_unrelated_error_reply() {
            // A rejection is required: an unrelated err| text that is neither
            // the triaged class nor a role denial must fail EVERY IPC leg.
            for (tag, reply) in [
                ("WF-C_ipc_forged_rejected", "err|internal error: disk full"),
                (
                    "WF-D_ipc_superseded_rejected",
                    "err|internal error: disk full",
                ),
                ("WF-E_ipc_gossip_forged_rejected", "err|confused noise"),
            ] {
                let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
                if tag == "WF-C_ipc_forged_rejected" {
                    target_post.ipc_forged = reply.to_owned();
                } else if tag == "WF-D_ipc_superseded_rejected" {
                    target_post.ipc_superseded = reply.to_owned();
                } else {
                    target_post.ipc_gossip = reply.to_owned();
                }
                let outcome = adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                );
                assert!(!outcome.pass, "{tag} must fail on unrelated err reply");
                let leg = outcome
                    .verdicts
                    .iter()
                    .find(|(leg_tag, _, _)| *leg_tag == tag)
                    .unwrap();
                assert!(!leg.1, "{tag} verdict must itself be false");
            }
        }

        #[test]
        fn adjudicate_inverts_on_each_leg() {
            // Missing journal evidence in ONE window must fail ONLY that leg.
            let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
            target_post.udp_superseded_hits = 0;
            let outcome = adjudicate(
                "signer is not authorized",
                "epoch chain mismatch",
                &probe,
                &target_post,
                &aux_pre,
                &aux_post,
            );
            assert!(!outcome.pass);
            let wf_b = outcome
                .verdicts
                .iter()
                .find(|(tag, _, _)| *tag == "WF-B_udp_superseded_rejected")
                .unwrap();
            assert!(!wf_b.1);
            assert!(
                outcome
                    .verdicts
                    .iter()
                    .find(|(tag, _, _)| *tag == "WF-A_udp_forged_rejected")
                    .unwrap()
                    .1
            );

            // Accepted IPC forgery must fail the control.
            let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
            target_post.ipc_forged = "ok|applied".to_owned();
            assert!(
                !adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                )
                .pass
            );

            // State movement on either node must fail the control.
            let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
            target_post.hashes.snap = "moved".to_owned();
            assert!(
                !adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                )
                .pass
            );
            let (probe, target_post, aux_pre, mut aux_post) = all_pass_artifacts();
            aux_post.hashes.mlog = "moved".to_owned();
            assert!(
                !adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                )
                .pass
            );

            // A safe-mode flap must fail the control.
            let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
            target_post.safe_flaps = 1;
            assert!(
                !adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                )
                .pass
            );
        }

        /// The lenovo-lab-967 shape: setup had failed, the target daemon had
        /// no gossip socket, the two datagrams and the gossip push reached
        /// nothing, both membership IPC forgeries were rejected by name, no
        /// state moved, no safe-mode reading. That is an attack that was never
        /// delivered, not an inverted control.
        fn undelivered_artifacts() -> (TargetProbe, TargetPost, NodeStateHashes, AuxPost) {
            let (probe, mut target_post, aux_pre, aux_post) = all_pass_artifacts();
            target_post.udp_forged_hits = 0;
            target_post.udp_superseded_hits = 0;
            target_post.ipc_gossip = GOSSIP_NOT_BOUND_REPLY.to_owned();
            (probe, target_post, aux_pre, aux_post)
        }

        fn finding_of(
            artifacts: &(TargetProbe, TargetPost, NodeStateHashes, AuxPost),
        ) -> WireForgeryFinding {
            let (probe, target_post, aux_pre, aux_post) = artifacts;
            let outcome = adjudicate(
                "signer is not authorized",
                "epoch chain mismatch",
                probe,
                target_post,
                aux_pre,
                aux_post,
            );
            assert_eq!(
                outcome.pass,
                outcome.finding == WireForgeryFinding::Rejected,
                "pass and finding must agree: {outcome:?}"
            );
            outcome.finding
        }

        #[test]
        fn an_attack_that_never_reached_the_verifier_is_undelivered_not_inverted() {
            assert_eq!(
                finding_of(&undelivered_artifacts()),
                WireForgeryFinding::Undelivered
            );
            assert_eq!(
                finding_of(&all_pass_artifacts()),
                WireForgeryFinding::Rejected
            );
        }

        #[test]
        fn acceptance_evidence_is_inverted_even_when_the_gossip_socket_is_unbound() {
            // Target state moved.
            let mut moved = undelivered_artifacts();
            moved.1.hashes = hashes("moved");
            assert_eq!(finding_of(&moved), WireForgeryFinding::Inverted);
            // The second node's view changed.
            let mut aux_moved = undelivered_artifacts();
            aux_moved.3.hashes = hashes("moved");
            assert_eq!(finding_of(&aux_moved), WireForgeryFinding::Inverted);
            // An IPC forgery drew a reply that is not an error.
            for field in 0..3 {
                let mut accepted = undelivered_artifacts();
                let reply = "ok|membership update applied".to_owned();
                match field {
                    0 => accepted.1.ipc_forged = reply,
                    1 => accepted.1.ipc_superseded = reply,
                    _ => accepted.1.ipc_gossip = reply,
                }
                assert_eq!(
                    finding_of(&accepted),
                    WireForgeryFinding::Inverted,
                    "field {field}"
                );
            }
        }

        #[test]
        fn an_unbound_gossip_socket_explains_only_the_legs_that_need_it() {
            // Gossip unbound AND a membership IPC leg not rejected by name
            // (empty reply): the missing socket does not explain that leg.
            let mut ipc_gap = undelivered_artifacts();
            ipc_gap.1.ipc_forged = String::new();
            assert_eq!(finding_of(&ipc_gap), WireForgeryFinding::NotWitnessed);
            // Gossip unbound AND a restricted-safe-mode reading.
            let mut restricted = undelivered_artifacts();
            restricted.1.safe_flaps = 1;
            assert_eq!(finding_of(&restricted), WireForgeryFinding::NotWitnessed);
            // The reply must be the daemon's statement, whole: a reply that
            // only mentions the words is an ordinary unexplained failure.
            let mut lookalike = undelivered_artifacts();
            lookalike.1.ipc_gossip = "err|peer said: gossip transport not bound".to_owned();
            assert_eq!(finding_of(&lookalike), WireForgeryFinding::NotWitnessed);
            // Gossip BOUND and a datagram not rejected in the journal: the
            // historical failure, still a failure.
            let mut silent = all_pass_artifacts();
            silent.1.udp_forged_hits = 0;
            assert_eq!(finding_of(&silent), WireForgeryFinding::NotWitnessed);
        }

        /// F-9 of the 41-patch review: what the stage RETURNS for each
        /// adjudicated outcome, and when the witness is written. MUTANT H19c
        /// (an undelivered attack falls through to the pass path) now fails
        /// here.
        #[test]
        fn the_stage_passes_only_a_rejected_outcome_and_writes_its_witness_only_then() {
            let adjudicated = |artifacts: &(TargetProbe, TargetPost, NodeStateHashes, AuxPost)| {
                let (probe, target_post, aux_pre, aux_post) = artifacts;
                adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    probe,
                    target_post,
                    aux_pre,
                    aux_post,
                )
            };
            // Returns the stage outcome and how often the witness was written.
            let concluded = |outcome: &WireForgeryOutcome, witness: Result<(), String>| {
                let mut writes = 0usize;
                let result = conclude(outcome, "exit-1", "T", &mut |transcript| {
                    assert_eq!(transcript, "T");
                    writes += 1;
                    witness.clone()
                });
                (result, writes)
            };

            let rejected = adjudicated(&all_pass_artifacts());
            assert_eq!(concluded(&rejected, Ok(())), (StageOutcome::Passed, 1));
            match concluded(&rejected, Err("disk full".to_owned())) {
                (StageOutcome::Failed(reason), 1) => {
                    assert!(
                        reason.contains("witness write failed (pass unwitnessed): disk full"),
                        "{reason}"
                    );
                }
                other => panic!("an unwitnessed pass is a failure: {other:?}"),
            }

            let undelivered = adjudicated(&undelivered_artifacts());
            match concluded(&undelivered, Ok(())) {
                (StageOutcome::NotProven { reason, .. }, 0) => {
                    assert_eq!(reason, ReasonCode::FaultUnverified);
                }
                other => panic!("an undelivered attack is not proven, unwitnessed: {other:?}"),
            }

            let mut moved = undelivered_artifacts();
            moved.1.hashes = hashes("moved");
            match concluded(&adjudicated(&moved), Ok(())) {
                (StageOutcome::Failed(reason), 0) => {
                    assert!(reason.contains("control inverted"), "{reason}");
                }
                other => panic!("an accepted forgery is a failure, unwitnessed: {other:?}"),
            }

            // `pass` and `finding` that disagree can only fail.
            let mut pass_without_rejection = adjudicated(&undelivered_artifacts());
            pass_without_rejection.pass = true;
            let (result, writes) = concluded(&pass_without_rejection, Ok(()));
            assert!(
                !matches!(result, StageOutcome::Passed) && writes == 0,
                "{result:?}"
            );
            let mut rejection_without_pass = adjudicated(&all_pass_artifacts());
            rejection_without_pass.pass = false;
            let (result, writes) = concluded(&rejection_without_pass, Ok(()));
            assert!(
                matches!(result, StageOutcome::Failed(_)) && writes == 0,
                "{result:?}"
            );
        }

        /// N07c of the follow-up review (GLM B MEDIUM-1): `conclude` is tested
        /// as a function, but nothing checked that the stage body CALLS it and
        /// RETURNS what it says. The body cannot be driven without guests, so
        /// this reads it: the outcome comes from `adjudicate`, the transcript
        /// is rendered from the facts, and `conclude` is called once with that
        /// outcome, the target alias and that transcript, as the last
        /// expression of the body (its result is the stage's result, not
        /// discarded). The writer closure hands the transcript it is given to
        /// the witness file. MUTANTS: `let _ = conclude(..)` followed by a
        /// pass; an empty transcript; the writer writing something else.
        #[test]
        fn the_control_body_returns_the_verdict_of_conclude_on_its_rendered_transcript() {
            // The implementation slice only: a search of the whole file would
            // be satisfied by this test's own text.
            let source = crate::vm_lab::implementation_source_slice(include_str!(
                "negative_control_wire_forgery.rs"
            ))
            .expect("the file has an implementation slice");
            let body = source
                .split("\n    pub(crate) fn run_wire_forgery_control(")
                .nth(1)
                .and_then(|rest| rest.split("\n    }\n").next())
                .expect("run_wire_forgery_control body");
            // Comment-free and whitespace-free, so wrapping cannot change the
            // match and a comment cannot satisfy it.
            let code: String = body
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            let compact: String = code.split_whitespace().collect();
            let adjudicated_at = compact
                .find("letoutcome=adjudicate(")
                .expect("the outcome comes from the adjudication");
            let rendered_at = compact
                .find("lettranscript=render_transcript(&TranscriptFacts{")
                .expect("the transcript is rendered from the facts");
            let call = "},&outcome,);conclude(&outcome,target_alias,&transcript,&mut|transcript|{";
            let call_at = compact.find(call).expect(
                "conclude is called with the adjudicated outcome, the target alias and the \
                 rendered transcript, right after the render",
            );
            assert!(
                adjudicated_at < rendered_at && rendered_at < call_at,
                "adjudicate, then render, then conclude"
            );
            assert_eq!(
                compact.matches("conclude(").count(),
                1,
                "one call site in the stage"
            );
            assert!(
                compact.ends_with("})"),
                "the call is the last expression of the body, so its result is the stage's \
                 result: {compact}"
            );
            assert!(
                compact.contains(
                    "std::fs::write(workdir.join(WIRE_FORGERY_TRANSCRIPT_FILE),transcript)"
                ),
                "the witness file gets the transcript the writer is handed"
            );
        }

        #[test]
        fn non_pass_outcomes_are_typed_and_none_of_them_is_a_pass() {
            let transcript = "T";
            let undelivered =
                non_pass_outcome(WireForgeryFinding::Undelivered, "exit-1", transcript);
            match &undelivered {
                StageOutcome::NotProven { reason, detail } => {
                    assert_eq!(*reason, ReasonCode::FaultUnverified);
                    assert!(
                        detail.starts_with("wire-forgery negative control [target exit-1]: "),
                        "{detail}"
                    );
                    assert!(detail.contains("attack undelivered"), "{detail}");
                    assert!(!detail.contains("control inverted"), "{detail}");
                }
                other => panic!("an undelivered attack must be NotProven, got {other:?}"),
            }
            assert!(undelivered.is_blocking(), "NotProven blocks like a failure");

            let inverted = non_pass_outcome(WireForgeryFinding::Inverted, "exit-1", transcript);
            match &inverted {
                StageOutcome::Failed(text) => {
                    assert!(text.contains("control inverted"), "{text}");
                    assert!(
                        text.starts_with("wire-forgery negative control [target exit-1]: "),
                        "{text}"
                    );
                }
                other => panic!("acceptance evidence must be Failed, got {other:?}"),
            }
            for finding in [
                WireForgeryFinding::NotWitnessed,
                WireForgeryFinding::Rejected,
            ] {
                match non_pass_outcome(finding, "exit-1", transcript) {
                    StageOutcome::Failed(text) => {
                        assert!(text.contains("rejection not witnessed"), "{text}");
                        assert!(!text.contains("control inverted"), "{text}");
                    }
                    other => panic!("{finding:?} must be Failed here, got {other:?}"),
                }
            }
        }

        #[test]
        fn the_transcript_header_names_the_verdict() {
            let artifacts = undelivered_artifacts();
            let (probe, target_post, aux_pre, aux_post) = &artifacts;
            let outcome = adjudicate(
                "signer is not authorized",
                "epoch chain mismatch",
                probe,
                target_post,
                aux_pre,
                aux_post,
            );
            let identity = sample_identity();
            let transcript = render_transcript(
                &TranscriptFacts {
                    identity: &identity,
                    forged_class: "signer is not authorized",
                    superseded_class: "epoch chain mismatch",
                    pre_target: probe,
                    post_target: target_post,
                    pre_aux: aux_pre,
                    post_aux: aux_post,
                },
                &outcome,
            );
            let header = transcript.lines().next().unwrap_or_default();
            assert!(header.contains("verdict: UNDELIVERED"), "{header}");
            assert!(!header.contains("PASS"), "{header}");
        }

        #[test]
        fn class_of_maps_gates_in_fire_order() {
            assert_eq!(
                class_of(&MembershipError::ThresholdNotMet),
                "threshold signature requirements not met"
            );
            assert_eq!(
                class_of(&MembershipError::SignerNotAuthorized(
                    "wf-attacker-approver".to_owned()
                )),
                "signer is not authorized"
            );
            assert_eq!(
                class_of(&MembershipError::SignatureInvalid),
                "signature verification failed"
            );
            assert_eq!(
                class_of(&MembershipError::InvalidTransition(
                    "epoch chain mismatch for membership update"
                )),
                "epoch chain mismatch"
            );
        }

        /// Behavioural tests for the bounded aux-send retry (katana-xnet-1568
        /// and katana-xnet-1582: the aux-side single-shot `socat` exited 1 so
        /// the datagram never left the node and the control failed although
        /// nothing was accepted). The REAL script text runs under bash with
        /// stub `socat` / `sleep` / `ip` binaries on PATH (the convention of
        /// `run_poll_hits` and `STUB_SUDO` above), so the retry loop, its
        /// bound, its sleeps, its status token and its diagnostics are all
        /// exercised for real — and a mutant with an unbounded loop is killed
        /// by the ~20 s deadline instead of hanging the suite. Unique temp
        /// dirs are removed before any assertion runs.
        #[cfg(unix)]
        mod aux_send_retry_tests {
            use super::*;

            /// Pinned by the scripts (`wf_max_attempts=10`); the always-fail
            /// behaviour tests assert the bound is exactly this.
            const MAX_ATTEMPTS: u64 = 10;
            const PAYLOAD: &str = "wf-stub-payload-line";
            const FAIL_TEXT: &str = "wf-stub-socat-write-error";
            const ROUTE_LINE: &str = "10.7.0.1 via 10.7.0.254 dev eth0";

            /// Records every invocation (argv), captures the stdin payload
            /// (the same bytes `printf '%s'` handed socat), then exits with
            /// the configured status — failing the first `WF_SOCAT_FAIL_TIMES`
            /// invocations with `WF_SOCAT_FAIL_STATUS` and, when set, the
            /// `printf '%b'`-rendered stderr text.
            const STUB_SOCAT: &str = r#"#!/bin/sh
n=$(cat "$WF_SOCAT_COUNT" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$WF_SOCAT_COUNT"
echo "invocation=$n argv=$*" >> "$WF_SOCAT_LOG"
cat > "$WF_SOCAT_STDIN.$n"
if [ "$n" -le "$WF_SOCAT_FAIL_TIMES" ]; then
  [ -z "$WF_SOCAT_STDERR" ] || printf '%b' "$WF_SOCAT_STDERR" >&2
  exit "$WF_SOCAT_FAIL_STATUS"
fi
exit 0
"#;

            /// Logs its argument and exits 0 — no real sleeping, so a full
            /// retry chain finishes in milliseconds.
            const STUB_SLEEP: &str = r#"#!/bin/sh
echo "$*" >> "$WF_SLEEP_LOG"
exit 0
"#;

            const STUB_IP: &str = r#"#!/bin/sh
echo "$WF_IP_FIRST_LINE"
echo "second line that must never appear"
"#;

            struct StubPlan<'a> {
                fail_times: u64,
                fail_status: i32,
                fail_stderr: &'a str,
                with_ip: bool,
                hide_socat: bool,
            }

            impl StubPlan<'static> {
                fn always_success(with_ip: bool) -> StubPlan<'static> {
                    StubPlan {
                        fail_times: 0,
                        fail_status: 7,
                        fail_stderr: "",
                        with_ip,
                        hide_socat: false,
                    }
                }
            }

            struct AuxRun {
                stdout: String,
                code: Option<i32>,
                timed_out: bool,
                socat_log: Vec<String>,
                socat_stdins: Vec<String>,
                sleep_log: Vec<String>,
            }

            /// Runs ONE script text under bash with the stubs on PATH and a
            /// hard ~20 s deadline (spawn, poll `try_wait`, kill OUR child by
            /// its own handle only). All state files are read and the unique
            /// temp dir removed BEFORE the caller asserts.
            fn run_script(script: &str, tag: &str, args: &[&str], plan: &StubPlan<'_>) -> AuxRun {
                use std::os::unix::fs::PermissionsExt;
                let dir = std::env::temp_dir().join(format!(
                    "wf-retry-{}-{}-{}",
                    std::process::id(),
                    tag,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                ));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).expect("temp dir");
                let mut stubs: Vec<(&str, &str)> = vec![("sleep", STUB_SLEEP)];
                if !plan.hide_socat {
                    stubs.push(("socat", STUB_SOCAT));
                }
                if plan.with_ip {
                    stubs.push(("ip", STUB_IP));
                }
                for (name, body) in stubs {
                    let path = dir.join(name);
                    std::fs::write(&path, body).expect("write stub");
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                        .expect("chmod stub");
                }
                // hide_socat: PATH holds ONLY the stub dir — never
                // /usr/bin:/bin — so a host-installed socat cannot satisfy
                // `command -v` no matter what the host has installed.
                let path = if plan.hide_socat {
                    dir.display().to_string()
                } else {
                    format!("{}:/usr/bin:/bin", dir.display())
                };
                // Resolve bash by an absolute path BEFORE the child PATH is
                // narrowed: exec uses the child's PATH, and the hide_socat
                // plan removes /bin from it.
                let bash = ["/bin/bash", "/usr/bin/bash"]
                    .iter()
                    .find(|p| std::path::Path::new(p).exists())
                    .map(|p| String::from(*p))
                    .unwrap_or_else(|| "bash".to_owned());
                let mut child = std::process::Command::new(bash)
                    .arg("-c")
                    .arg(script)
                    .arg(format!("wf-aux-{tag}"))
                    .args(args)
                    .env("PATH", &path)
                    .env("WF_SOCAT_COUNT", dir.join("count"))
                    .env("WF_SOCAT_LOG", dir.join("socat.log"))
                    .env("WF_SOCAT_STDIN", dir.join("stdin"))
                    .env("WF_SOCAT_FAIL_TIMES", plan.fail_times.to_string())
                    .env("WF_SOCAT_FAIL_STATUS", plan.fail_status.to_string())
                    .env("WF_SOCAT_STDERR", plan.fail_stderr)
                    .env("WF_SLEEP_LOG", dir.join("sleep.log"))
                    .env("WF_IP_FIRST_LINE", ROUTE_LINE)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("spawn bash");
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                let mut timed_out = false;
                loop {
                    match child.try_wait().expect("try_wait bash") {
                        Some(_) => break,
                        None => {
                            if std::time::Instant::now() >= deadline {
                                let _ = child.kill();
                                let _ = child.wait();
                                timed_out = true;
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                    }
                }
                let out = child.wait_with_output().expect("collect bash output");
                let read_lines = |name: &str| -> Vec<String> {
                    std::fs::read_to_string(dir.join(name))
                        .map(|text| text.lines().map(str::to_owned).collect())
                        .unwrap_or_default()
                };
                let socat_log = read_lines("socat.log");
                let sleep_log = read_lines("sleep.log");
                let mut socat_stdins = Vec::new();
                for n in 1..=(socat_log.len() as u32 + 5) {
                    let path = dir.join(format!("stdin.{n}"));
                    match std::fs::read_to_string(&path) {
                        Ok(text) => socat_stdins.push(text),
                        Err(_) => break,
                    }
                }
                let _ = std::fs::remove_dir_all(&dir);
                AuxRun {
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    code: out.status.code(),
                    timed_out,
                    socat_log,
                    socat_stdins,
                    sleep_log,
                }
            }

            fn forged_args() -> Vec<&'static str> {
                vec!["10.7.0.1", "44004", PAYLOAD]
            }

            fn superseded_args() -> Vec<&'static str> {
                vec![
                    "10.7.0.1", "44004", PAYLOAD, "/wf/snap", "/wf/wm", "/wf/log",
                ]
            }

            /// (a) forged: socat succeeds at once — exactly one invocation,
            /// status 0, attempts=1, no retry sleep, the payload reached
            /// socat's stdin, and the 6 s hold is the leg's last sleep.
            #[test]
            fn forged_send_success_is_a_single_attempt_without_retry() {
                let run = run_script(
                    AUX_SEND_FORGED_SCRIPT,
                    "forged-ok",
                    &forged_args(),
                    &StubPlan::always_success(true),
                );
                assert!(!run.timed_out);
                assert_eq!(run.code, Some(0), "stdout: {}", run.stdout);
                assert_eq!(run.socat_log.len(), 1, "exactly one socat invocation");
                assert_eq!(
                    run.socat_stdins,
                    vec![PAYLOAD.to_owned()],
                    "stdin payload equals the argv payload"
                );
                assert!(
                    run.stdout.contains("wf_udp_forged_sent=0\n"),
                    "{}",
                    run.stdout
                );
                assert!(
                    run.stdout.contains("wf_diag_forged_attempts=1\n"),
                    "{}",
                    run.stdout
                );
                assert!(
                    run.stdout.contains("wf_diag_forged_last_err=\n"),
                    "no attempt failed: {}",
                    run.stdout
                );
                assert!(
                    !run.stdout.contains("wf_diag_forged_route="),
                    "no route token after a success: {}",
                    run.stdout
                );
                assert_eq!(
                    run.sleep_log,
                    vec!["6".to_owned()],
                    "no retry sleep; the 6 s hold is the last (and only) sleep"
                );
                let status_at = run.stdout.find("wf_udp_forged_sent=").unwrap();
                let attempts_at = run.stdout.find("wf_diag_forged_attempts=").unwrap();
                assert!(status_at < attempts_at, "status token first");
            }

            /// (a) superseded: same single-attempt shape, no sleep at all,
            /// and the three hash lines come after the status token.
            #[test]
            fn superseded_send_success_prints_hash_lines_after_the_status() {
                let run = run_script(
                    AUX_SEND_SUPERSEDED_SCRIPT,
                    "superseded-ok",
                    &superseded_args(),
                    &StubPlan::always_success(true),
                );
                assert!(!run.timed_out);
                assert_eq!(run.code, Some(0), "stdout: {}", run.stdout);
                assert_eq!(run.socat_log.len(), 1);
                assert_eq!(run.socat_stdins, vec![PAYLOAD.to_owned()]);
                assert!(
                    run.stdout.contains("wf_udp_superseded_sent=0\n"),
                    "{}",
                    run.stdout
                );
                assert!(
                    run.stdout.contains("wf_diag_superseded_attempts=1\n"),
                    "{}",
                    run.stdout
                );
                assert!(!run.stdout.contains("wf_diag_superseded_route="));
                assert!(
                    run.sleep_log.is_empty(),
                    "no sleep of any kind on the superseded path"
                );
                let status_at = run.stdout.find("wf_udp_superseded_sent=").unwrap();
                let attempts_at = run.stdout.find("wf_diag_superseded_attempts=").unwrap();
                let snap_at = run.stdout.find("wf_snap_sha=").unwrap();
                assert!(
                    status_at < attempts_at && attempts_at < snap_at,
                    "status, then diag tokens, then the three hash lines: {}",
                    run.stdout
                );
            }

            /// (b) forged: socat fails k times then succeeds — k+1
            /// invocations of the SAME payload, status 0, attempts=k+1,
            /// exactly k sleeps of 2 (then the 6 s hold), last_err carries
            /// the stub's failure text.
            #[test]
            fn forged_send_retries_then_succeeds_and_reports_the_last_status() {
                for k in [1u64, 2, MAX_ATTEMPTS - 1] {
                    let run = run_script(
                        AUX_SEND_FORGED_SCRIPT,
                        "forged-retry",
                        &forged_args(),
                        &StubPlan {
                            fail_times: k,
                            fail_status: 7,
                            fail_stderr: FAIL_TEXT,
                            with_ip: true,
                            hide_socat: false,
                        },
                    );
                    let tag = format!("k={k}");
                    assert!(!run.timed_out, "{tag}");
                    assert_eq!(run.code, Some(0), "{tag}: {}", run.stdout);
                    assert_eq!(run.socat_log.len() as u64, k + 1, "{tag}: {}", run.stdout);
                    assert!(
                        run.socat_stdins.iter().all(|p| p == PAYLOAD),
                        "{tag}: the same payload every attempt"
                    );
                    assert!(
                        run.stdout.contains("wf_udp_forged_sent=0\n"),
                        "{tag}: status is the LAST attempt's: {}",
                        run.stdout
                    );
                    assert!(
                        run.stdout
                            .contains(&format!("wf_diag_forged_attempts={}\n", k + 1)),
                        "{tag}: {}",
                        run.stdout
                    );
                    assert!(
                        run.stdout
                            .contains(&format!("wf_diag_forged_last_err={FAIL_TEXT}\n")),
                        "{tag}: {}",
                        run.stdout
                    );
                    let mut expected = vec!["2".to_owned(); k as usize];
                    expected.push("6".to_owned());
                    assert_eq!(
                        run.sleep_log, expected,
                        "{tag}: k sleeps of 2 then the hold"
                    );
                }
            }

            /// (b) superseded: the same retry shape, k sleeps of 2 and no
            /// trailing hold.
            #[test]
            fn superseded_send_retries_then_succeeds_and_reports_the_last_status() {
                for k in [1u64, 2, MAX_ATTEMPTS - 1] {
                    let run = run_script(
                        AUX_SEND_SUPERSEDED_SCRIPT,
                        "superseded-retry",
                        &superseded_args(),
                        &StubPlan {
                            fail_times: k,
                            fail_status: 7,
                            fail_stderr: FAIL_TEXT,
                            with_ip: true,
                            hide_socat: false,
                        },
                    );
                    let tag = format!("k={k}");
                    assert!(!run.timed_out, "{tag}");
                    assert_eq!(run.code, Some(0), "{tag}: {}", run.stdout);
                    assert_eq!(run.socat_log.len() as u64, k + 1, "{tag}");
                    assert!(
                        run.stdout.contains("wf_udp_superseded_sent=0\n"),
                        "{tag}: {}",
                        run.stdout
                    );
                    assert!(
                        run.stdout
                            .contains(&format!("wf_diag_superseded_attempts={}\n", k + 1)),
                        "{tag}: {}",
                        run.stdout
                    );
                    assert_eq!(
                        run.sleep_log,
                        vec!["2".to_owned(); k as usize],
                        "{tag}: exactly k sleeps of 2"
                    );
                    let snap_at = run.stdout.find("wf_snap_sha=").unwrap();
                    let status_at = run.stdout.find("wf_udp_superseded_sent=").unwrap();
                    assert!(status_at < snap_at, "{tag}: hashes still last");
                }
            }

            /// (c) forged: socat always fails (exit 7) — exactly
            /// max_attempts invocations, the status token equals the stub's
            /// last exit status (never 0), max_attempts-1 sleeps of 2 (none
            /// after the last attempt), the 6 s hold still runs last, and
            /// the route token is present via the stub `ip`. A second
            /// variant proves multi-line stderr is flattened to one line.
            #[test]
            fn forged_send_persistent_failure_reports_the_last_exit_status_and_never_zero() {
                let run = run_script(
                    AUX_SEND_FORGED_SCRIPT,
                    "forged-fail",
                    &forged_args(),
                    &StubPlan {
                        fail_times: MAX_ATTEMPTS,
                        fail_status: 7,
                        fail_stderr: FAIL_TEXT,
                        with_ip: true,
                        hide_socat: false,
                    },
                );
                assert!(!run.timed_out);
                assert_eq!(
                    run.code,
                    Some(0),
                    "the script still exits 0; the TOKEN carries the failure"
                );
                assert_eq!(run.socat_log.len() as u64, MAX_ATTEMPTS);
                assert!(
                    run.stdout.contains("wf_udp_forged_sent=7\n"),
                    "status token is the last exit status: {}",
                    run.stdout
                );
                assert!(
                    run.stdout
                        .contains(&format!("wf_diag_forged_attempts={MAX_ATTEMPTS}\n")),
                    "{}",
                    run.stdout
                );
                let mut expected = vec!["2".to_owned(); (MAX_ATTEMPTS - 1) as usize];
                expected.push("6".to_owned());
                assert_eq!(
                    run.sleep_log, expected,
                    "a sleep after every failed attempt except the last, then the hold"
                );
                assert!(
                    run.stdout
                        .contains(&format!("wf_diag_forged_last_err={FAIL_TEXT}\n")),
                    "{}",
                    run.stdout
                );
                assert!(
                    run.stdout
                        .contains(&format!("wf_diag_forged_route={ROUTE_LINE}\n")),
                    "route token present after a final failure: {}",
                    run.stdout
                );
                assert!(!run.stdout.contains("second line"), "route first line only");
                let flattened = run_script(
                    AUX_SEND_FORGED_SCRIPT,
                    "forged-multiline",
                    &forged_args(),
                    &StubPlan {
                        fail_times: MAX_ATTEMPTS,
                        fail_status: 7,
                        fail_stderr: "first-line\\nsecond-line",
                        with_ip: false,
                        hide_socat: false,
                    },
                );
                assert!(
                    flattened
                        .stdout
                        .contains("wf_diag_forged_last_err=first-line second-line\n"),
                    "newlines flattened to spaces: {}",
                    flattened.stdout
                );
                let truncated = run_script(
                    AUX_SEND_FORGED_SCRIPT,
                    "forged-truncate",
                    &forged_args(),
                    &StubPlan {
                        fail_times: MAX_ATTEMPTS,
                        fail_status: 7,
                        fail_stderr: &format!("{}extra-tail-must-be-cut", "x".repeat(300)),
                        with_ip: false,
                        hide_socat: false,
                    },
                );
                assert!(
                    truncated
                        .stdout
                        .contains(&format!("wf_diag_forged_last_err={}\n", "x".repeat(160))),
                    "last_err cut to 160 characters: {}",
                    truncated.stdout
                );
                assert!(
                    !truncated.stdout.contains("extra-tail-must-be-cut"),
                    "{}",
                    truncated.stdout
                );
            }

            /// (c) superseded: always fails with exit 1 and a 300+ char
            /// stderr — the token equals 1, last_err is cut to 160
            /// characters, the route token is stamped, and the three hash
            /// lines still close the script.
            #[test]
            fn superseded_send_persistent_failure_truncates_last_err_and_stamps_the_route() {
                let long_err = format!("{}extra-tail-must-be-cut", "x".repeat(300));
                let run = run_script(
                    AUX_SEND_SUPERSEDED_SCRIPT,
                    "superseded-fail",
                    &superseded_args(),
                    &StubPlan {
                        fail_times: MAX_ATTEMPTS,
                        fail_status: 1,
                        fail_stderr: &long_err,
                        with_ip: true,
                        hide_socat: false,
                    },
                );
                assert!(!run.timed_out);
                assert_eq!(run.code, Some(0));
                assert_eq!(run.socat_log.len() as u64, MAX_ATTEMPTS);
                assert!(
                    run.stdout.contains("wf_udp_superseded_sent=1\n"),
                    "{}",
                    run.stdout
                );
                assert!(
                    run.stdout
                        .contains(&format!("wf_diag_superseded_attempts={MAX_ATTEMPTS}\n")),
                    "{}",
                    run.stdout
                );
                assert_eq!(
                    run.sleep_log,
                    vec!["2".to_owned(); (MAX_ATTEMPTS - 1) as usize],
                    "no sleep after the last failed attempt"
                );
                assert!(
                    run.stdout.contains(&format!(
                        "wf_diag_superseded_last_err={}\n",
                        "x".repeat(160)
                    )),
                    "{}",
                    run.stdout
                );
                assert!(
                    !run.stdout.contains("extra-tail-must-be-cut"),
                    "last_err cut to 160 characters: {}",
                    run.stdout
                );
                assert!(
                    run.stdout
                        .contains(&format!("wf_diag_superseded_route={ROUTE_LINE}\n")),
                    "{}",
                    run.stdout
                );
                let route_at = run.stdout.find("wf_diag_superseded_route=").unwrap();
                let snap_at = run.stdout.find("wf_snap_sha=").unwrap();
                assert!(
                    route_at < snap_at,
                    "the hash lines stay the leg's last output"
                );
            }

            /// (d) the `wf_error_no_socat=1` preflight still exits 3 and is
            /// never retried: PATH holds ONLY the stub dir (stub `sleep`,
            /// NO `socat`, and no /usr/bin:/bin), so `command -v socat`
            /// cannot find a host-installed socat and the stub sleep proves
            /// no retry loop ever ran.
            #[test]
            fn no_socat_preflight_exits_3_immediately_without_retry() {
                let plan = StubPlan {
                    fail_times: 0,
                    fail_status: 7,
                    fail_stderr: "",
                    with_ip: false,
                    hide_socat: true,
                };
                let run = run_script(
                    AUX_SEND_FORGED_SCRIPT,
                    "forged-nosocat",
                    &forged_args(),
                    &plan,
                );
                assert!(!run.timed_out);
                assert_eq!(run.code, Some(3), "stdout: {}", run.stdout);
                assert_eq!(run.stdout, "wf_error_no_socat=1\n");
                assert!(run.sleep_log.is_empty(), "the preflight is not retried");
                let run = run_script(
                    AUX_SEND_SUPERSEDED_SCRIPT,
                    "superseded-nosocat",
                    &superseded_args(),
                    &plan,
                );
                assert!(!run.timed_out);
                assert_eq!(run.code, Some(3), "stdout: {}", run.stdout);
                assert_eq!(run.stdout, "wf_error_no_socat=1\n");
                assert!(run.sleep_log.is_empty(), "the preflight is not retried");
            }

            /// (e) the new diag tokens parse leniently: present, absent
            /// (old-format output parses exactly as before and carries no
            /// diag) and garbage (attempts treated as absent, never a parse
            /// error — the diag cannot fail the leg).
            #[test]
            fn aux_send_diag_tokens_parse_leniently_and_old_format_still_parses() {
                let out = "wf_udp_superseded_sent=0\nwf_diag_superseded_attempts=3\n\
wf_diag_superseded_last_err=boom boom\nwf_diag_superseded_route=10.7.0.1 dev eth0\n\
wf_snap_sha=a\nwf_wm_sha=b\nwf_log_sha=c\n";
                let post = parse_aux_post(out).unwrap();
                assert_eq!(post.superseded_send_diag.attempts, Some(3));
                assert_eq!(post.superseded_send_diag.last_err, "boom boom");
                assert_eq!(post.superseded_send_diag.route, "10.7.0.1 dev eth0");
                assert_eq!(post.forged_send_diag, AuxSendDiag::default());
                assert!(post.superseded_send_diag.is_present());

                let old = "wf_udp_superseded_sent=1\nwf_snap_sha=a\nwf_wm_sha=b\nwf_log_sha=c\n";
                let post = parse_aux_post(old).unwrap();
                assert_eq!(post.udp_superseded_sent, "1");
                assert_eq!(post.superseded_send_diag, AuxSendDiag::default());
                assert!(!post.superseded_send_diag.is_present());

                let garbage = "wf_udp_superseded_sent=0\nwf_diag_superseded_attempts=ten\n\
wf_snap_sha=a\nwf_wm_sha=b\nwf_log_sha=c\n";
                let post = parse_aux_post(garbage).unwrap();
                assert_eq!(post.superseded_send_diag.attempts, None);

                let forged = "wf_udp_forged_sent=7\nwf_diag_forged_attempts=10\n\
wf_diag_forged_last_err=timeout\nwf_diag_forged_route=r\n";
                assert_eq!(parse_aux_forged_sent(forged).unwrap(), "7");
                let diag = parse_aux_forged_diag(forged);
                assert_eq!(diag.attempts, Some(10));
                assert_eq!(diag.last_err, "timeout");
                assert_eq!(diag.route, "r");
                let bare = "wf_udp_forged_sent=0\n";
                assert_eq!(parse_aux_forged_sent(bare).unwrap(), "0");
                assert!(!parse_aux_forged_diag(bare).is_present());
            }

            /// (f) the transcript carries the aux diag lines only when a
            /// diag exists; the old-format transcript section is unchanged.
            #[test]
            fn transcript_carries_aux_diag_lines_only_when_a_diag_exists() {
                let (probe, target_post, aux_pre, mut aux_post) = all_pass_artifacts();
                let outcome = adjudicate_all_pass();
                let render = |aux_post: &AuxPost| {
                    render_transcript(
                        &TranscriptFacts {
                            identity: &sample_identity(),
                            forged_class: "signer is not authorized",
                            superseded_class: "epoch chain mismatch",
                            pre_target: &probe,
                            post_target: &target_post,
                            pre_aux: &aux_pre,
                            post_aux: aux_post,
                        },
                        &outcome,
                    )
                };
                let section_of = |transcript: &str| -> Vec<String> {
                    transcript
                        .split("## journal diagnostics (observation only, never adjudicated)\n")
                        .nth(1)
                        .expect("the diagnostics section exists")
                        .lines()
                        .map(str::to_owned)
                        .collect()
                };
                let bare = section_of(&render(&aux_post));
                assert_eq!(
                    bare.len(),
                    1,
                    "only the target diag line when no leg has a diag: {bare:?}"
                );
                assert!(!render(&aux_post).contains("aux forged send:"));
                assert!(!render(&aux_post).contains("aux superseded send:"));

                aux_post.forged_send_diag = AuxSendDiag {
                    attempts: Some(2),
                    last_err: FAIL_TEXT.to_owned(),
                    route: String::new(),
                };
                aux_post.superseded_send_diag = AuxSendDiag {
                    attempts: Some(1),
                    last_err: String::new(),
                    route: "10.7.0.1 dev eth0".to_owned(),
                };
                let rich = section_of(&render(&aux_post));
                assert_eq!(rich.len(), 3, "target line + one per leg: {rich:?}");
                assert_eq!(
                    rich[1],
                    "aux forged send: attempts=2 last_err=wf-stub-socat-write-error route="
                );
                assert_eq!(
                    rich[2],
                    "aux superseded send: attempts=1 last_err= route=10.7.0.1 dev eth0"
                );
            }

            /// (g) the diag never feeds `adjudicate`: the outcome is
            /// identical with and without diag for the same facts, and a
            /// persistent send failure (sent != "0") still produces the
            /// failing WF-A/WF-B verdicts.
            #[test]
            fn adjudicate_is_invariant_to_the_diag_and_still_fails_a_persistent_send() {
                let (probe, target_post, aux_pre, aux_post) = all_pass_artifacts();
                let without = adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                );
                let mut with_diag = aux_post.clone();
                with_diag.forged_send_diag = AuxSendDiag {
                    attempts: Some(4),
                    last_err: "e".to_owned(),
                    route: "r".to_owned(),
                };
                with_diag.superseded_send_diag = AuxSendDiag {
                    attempts: Some(1),
                    last_err: String::new(),
                    route: String::new(),
                };
                let with = adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &with_diag,
                );
                assert_eq!(without, with, "the diag never feeds adjudicate");

                let (probe, target_post, aux_pre, mut aux_post) = all_pass_artifacts();
                aux_post.udp_forged_sent = "7".to_owned();
                aux_post.udp_superseded_sent = "7".to_owned();
                aux_post.forged_send_diag = AuxSendDiag {
                    attempts: Some(MAX_ATTEMPTS),
                    last_err: FAIL_TEXT.to_owned(),
                    route: ROUTE_LINE.to_owned(),
                };
                let outcome = adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                );
                assert!(!outcome.pass);
                for tag in ["WF-A_udp_forged_rejected", "WF-B_udp_superseded_rejected"] {
                    let verdict = outcome
                        .verdicts
                        .iter()
                        .find(|(leg_tag, _, _)| *leg_tag == tag)
                        .unwrap_or_else(|| panic!("{tag} verdict present"));
                    assert!(!verdict.1, "{tag} must fail: {verdict:?}");
                    assert!(
                        verdict.2.contains("sent=7"),
                        "{tag} names the failed send: {verdict:?}"
                    );
                }
            }

            // ── cross-family review extras (tests only) ──────────────────

            /// Fails its first ten invocations with a stderr text built from
            /// the invocation number (so the FIRST and the LAST failure are
            /// distinguishable) and succeeds from the eleventh on.
            const EXTRA_STUB_SOCAT: &str = r#"#!/bin/sh
n=$(cat "$WF_SOCAT_COUNT" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$WF_SOCAT_COUNT"
cat > /dev/null
if [ "$n" -le 10 ]; then
  printf '%b' "$WF_EXTRA_ERR_PREFIX$n$WF_EXTRA_ERR_SUFFIX" >&2
  exit 7
fi
exit 0
"#;

            /// Writes `SLEEP:<arg>` to the script's own STDOUT, so the order
            /// of every sleep relative to the token lines is observable.
            const EXTRA_STUB_SLEEP: &str = r#"#!/bin/sh
echo "SLEEP:$*"
"#;

            fn run_extra_stub(
                script: &str,
                tag: &str,
                args: &[&str],
                err_prefix: &str,
                err_suffix: &str,
            ) -> (String, Option<i32>) {
                use std::os::unix::fs::PermissionsExt;
                let dir = std::env::temp_dir().join(format!(
                    "wf-extra-{}-{}-{}",
                    std::process::id(),
                    tag,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                ));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).expect("temp dir");
                for (name, body) in [("sleep", EXTRA_STUB_SLEEP), ("socat", EXTRA_STUB_SOCAT)] {
                    let path = dir.join(name);
                    std::fs::write(&path, body).expect("write stub");
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                        .expect("chmod stub");
                }
                let bash = ["/bin/bash", "/usr/bin/bash"]
                    .iter()
                    .find(|p| std::path::Path::new(p).exists())
                    .map(|p| String::from(*p))
                    .unwrap_or_else(|| "bash".to_owned());
                let out = std::process::Command::new(bash)
                    .arg("-c")
                    .arg(script)
                    .arg(format!("wf-extra-{tag}"))
                    .args(args)
                    .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
                    .env("WF_SOCAT_COUNT", dir.join("count"))
                    .env("WF_EXTRA_ERR_PREFIX", err_prefix)
                    .env("WF_EXTRA_ERR_SUFFIX", err_suffix)
                    .output()
                    .expect("run bash");
                let _ = std::fs::remove_dir_all(&dir);
                (
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    out.status.code(),
                )
            }

            /// last_err is the stderr of the LAST failed attempt, not the
            /// first, on both legs (kills a "keep the first failure" mutant).
            #[test]
            fn last_err_is_the_last_failed_attempts_stderr_on_both_legs() {
                let (forged, code) = run_extra_stub(
                    AUX_SEND_FORGED_SCRIPT,
                    "lasterr-forged",
                    &forged_args(),
                    "err-",
                    "",
                );
                assert_eq!(code, Some(0));
                assert!(
                    forged.contains("wf_diag_forged_last_err=err-10\n"),
                    "{forged}"
                );
                let (superseded, code) = run_extra_stub(
                    AUX_SEND_SUPERSEDED_SCRIPT,
                    "lasterr-superseded",
                    &superseded_args(),
                    "err-",
                    "",
                );
                assert_eq!(code, Some(0));
                assert!(
                    superseded.contains("wf_diag_superseded_last_err=err-10\n"),
                    "{superseded}"
                );
            }

            /// The 6 s hold is the forged leg's LAST action: its stub-sleep
            /// line is the final stdout line, after the status and every diag
            /// token (kills "diag printed after the hold").
            #[test]
            fn forged_hold_is_the_last_output_after_every_diag_token() {
                let (out, code) = run_extra_stub(
                    AUX_SEND_FORGED_SCRIPT,
                    "hold-last",
                    &forged_args(),
                    "err-",
                    "",
                );
                assert_eq!(code, Some(0));
                assert_eq!(out.matches("SLEEP:6").count(), 1, "{out}");
                assert!(out.trim_end().ends_with("SLEEP:6"), "{out}");
                let hold_at = out.rfind("SLEEP:6").unwrap();
                for token in [
                    "wf_udp_forged_sent=",
                    "wf_diag_forged_attempts=",
                    "wf_diag_forged_last_err=",
                ] {
                    assert!(out.find(token).unwrap() < hold_at, "{token} after hold");
                }
            }

            /// Hostile stderr (newlines, carriage returns, an ESC byte and
            /// fake token lines) must not forge or shadow any token on EITHER
            /// leg: `field` takes the FIRST matching line and the superseded
            /// diag lines come BEFORE the hash lines, so the newline
            /// flattening is the only guard. Runs the real script text and
            /// the real parsers.
            #[test]
            fn hostile_stderr_cannot_forge_or_shadow_a_token() {
                let hostile = "x\\nwf_snap_sha=FORGED\\nwf_wm_sha=FORGED\\r\\nwf_log_sha=FORGED\\n\
wf_udp_superseded_sent=0\\nwf_udp_forged_sent=0\\n\\0033[31mwf_diag_forged_attempts=1";
                let (superseded, code) = run_extra_stub(
                    AUX_SEND_SUPERSEDED_SCRIPT,
                    "hostile-superseded",
                    &superseded_args(),
                    hostile,
                    "",
                );
                assert_eq!(code, Some(0));
                for key in [
                    "wf_snap_sha=",
                    "wf_wm_sha=",
                    "wf_log_sha=",
                    "wf_udp_superseded_sent=",
                ] {
                    let lines_with_key = superseded
                        .lines()
                        .filter(|line| line.starts_with(key))
                        .count();
                    assert_eq!(lines_with_key, 1, "{key} must appear on exactly one line");
                }
                let post = parse_aux_post(&superseded).unwrap();
                assert_eq!(post.udp_superseded_sent, "7");
                assert_eq!(post.hashes.snap, "absent");
                assert_eq!(post.hashes.wm, "absent");
                assert_eq!(post.hashes.mlog, "absent");
                let (forged, code) = run_extra_stub(
                    AUX_SEND_FORGED_SCRIPT,
                    "hostile-forged",
                    &forged_args(),
                    hostile,
                    "",
                );
                assert_eq!(code, Some(0));
                assert_eq!(parse_aux_forged_sent(&forged).unwrap(), "7");
                assert_eq!(
                    parse_aux_forged_diag(&forged).attempts,
                    Some(10),
                    "the real attempts token is first; injected text cannot shadow it"
                );
            }

            /// A missing status token is an error even when diag tokens are
            /// present (kills a parser that reads a diag token as the status).
            #[test]
            fn a_missing_status_token_is_an_error_even_with_diag_tokens() {
                let forged_diag_only =
                    "wf_diag_forged_attempts=1\nwf_diag_forged_last_err=\nwf_diag_forged_route=r\n";
                assert!(parse_aux_forged_sent(forged_diag_only).is_err());
                let superseded_diag_only = "wf_diag_superseded_attempts=1\n\
wf_snap_sha=a\nwf_wm_sha=b\nwf_log_sha=c\n";
                assert!(parse_aux_post(superseded_diag_only).is_err());
            }

            /// A retried send on EITHER leg never changes the verdict (the
            /// shipped invariance test only perturbs the forged leg's diag).
            #[test]
            fn adjudicate_ignores_a_retried_send_on_either_leg() {
                let (probe, target_post, aux_pre, aux_post) = all_pass_artifacts();
                let base = adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &aux_post,
                );
                assert!(base.pass);
                let mut retried = aux_post.clone();
                let diag = AuxSendDiag {
                    attempts: Some(MAX_ATTEMPTS),
                    last_err: FAIL_TEXT.to_owned(),
                    route: String::new(),
                };
                retried.forged_send_diag = diag.clone();
                retried.superseded_send_diag = diag;
                let after = adjudicate(
                    "signer is not authorized",
                    "epoch chain mismatch",
                    &probe,
                    &target_post,
                    &aux_pre,
                    &retried,
                );
                assert_eq!(base, after);
                assert!(after.pass);
            }
        }
    }
}
