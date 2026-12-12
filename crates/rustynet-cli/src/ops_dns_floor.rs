//! `rustynet ops release-dns-floor`: the operator's way to remove the origin
//! DNS floor (`inet rustynet_protected_dns`) after rustynetd was stopped for
//! good.
//!
//! The daemon installs the floor before its first tunnel and never removes it
//! on rollback, fail-closed, crash, restart or shutdown: that is what keeps a
//! crash, a `kill -9`, a restart or an upgrade from ever opening DNS. The
//! other side of that rule is that a host whose rustynetd was stopped on
//! purpose keeps dropping every DNS packet to a non-loopback resolver. This
//! command is the one deliberate way out. It never runs by itself: no unit,
//! no stop hook and no daemon code path calls it.
//!
//! Rules:
//! * refused while rustynetd answers on its control socket (a running node
//!   needs the floor and re-verifies it on every generation). Both the
//!   configured socket (`RUSTYNET_SOCKET`) and the compiled default are
//!   probed, so a wrong environment variable cannot hide a running daemon; a
//!   probe that does not return within `PROBE_TIMEOUT` counts as answering (a
//!   wedged daemon is still a daemon), and the refusal names every path
//!   probed;
//! * the removal is the reviewed `remove` operation of the privileged
//!   helper's floor builtin, asked of the helper when it is running and run
//!   in process (as root) when it is not;
//! * success is reported only after a `verify` of the same builtin says the
//!   table is absent.
//!
//! Known limit: the probe and the removal are two steps, so a daemon started
//! between them is not seen. The floor is installed again by that daemon's next
//! apply. A daemon that has not yet bound its socket reads as not answering.

// Off Linux nothing calls the release logic below (the non-Linux stub does
// not), so it is dead code in the non-test binary, and the macOS CI job lints
// with `-D warnings`. The tests of the release logic still run on every
// target (follow-up review F-1).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(target_os = "linux")]
use rustynetd::daemon::DEFAULT_SOCKET_PATH;
use rustynetd::privileged_helper::PrivilegedCommandProgram;
#[cfg(target_os = "linux")]
use rustynetd::privileged_helper::{
    DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH, DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS,
    PrivilegedCommandClient, privileged_helper_client_timeout_ms, run_protected_dns_floor_as_root,
};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;

/// How long a probe of a control socket may take before it counts as an
/// answer: a daemon whose accept queue is full makes `connect` block, and a
/// daemon that cannot be probed is not one that may lose its floor.
#[cfg(target_os = "linux")]
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// The `ops` subcommand name. The daemon's stop notice names the same command
/// (`rustynetd::linux_protected_dns_floor::FLOOR_RELEASE_OPERATOR_COMMAND`); a
/// test pins the two together.
pub(crate) const RELEASE_DNS_FLOOR_SUBCOMMAND: &str = "release-dns-floor";

/// What the release needs from the host. The tests script it.
pub(crate) trait DnsFloorHost {
    /// The control sockets rustynetd could be listening on, in the order they
    /// are probed. An empty list is a host that cannot say, and is refused.
    fn control_sockets(&self) -> Vec<PathBuf>;
    /// True when something accepts a connection on `socket`, or does not
    /// answer in time.
    fn socket_answers(&mut self, socket: &Path) -> bool;
    /// Run one operation (`remove` or `verify`) of the floor builtin.
    fn floor_op(&mut self, selector: &str) -> Result<(), String>;
}

/// Remove the floor and confirm it is gone. `Ok` carries the operator message.
pub(crate) fn release_dns_floor(host: &mut dyn DnsFloorHost) -> Result<String, String> {
    let probed = host.control_sockets();
    if probed.is_empty() {
        return Err(
            "no control socket path to probe, so a stopped rustynetd cannot be confirmed: the \
             origin DNS floor was not touched"
                .to_owned(),
        );
    }
    let mut answering = Vec::new();
    for socket in &probed {
        if host.socket_answers(socket) {
            answering.push(socket.clone());
        }
    }
    if !answering.is_empty() {
        return Err(format!(
            "rustynetd is running (its control socket answers on {}; probed {}): a running node \
             needs the origin DNS floor. Stop it first (systemctl stop rustynetd.service), then \
             run this again",
            display_paths(&answering),
            display_paths(&probed)
        ));
    }
    host.floor_op("remove")
        .map_err(|err| format!("the origin DNS floor was not removed: {err}"))?;
    match host.floor_op("verify") {
        Err(err)
            if err.starts_with(rustynetd::privileged_helper::PROTECTED_DNS_FLOOR_NOT_INSTALLED) =>
        {
            Ok(
                "origin DNS floor removed: table inet rustynet_protected_dns is absent and this \
                 host's DNS is no longer filtered. rustynetd installs it again on its next start"
                    .to_owned(),
            )
        }
        Err(err) => Err(format!(
            "the removal ran, but the absence of the origin DNS floor could not be confirmed: {err}"
        )),
        Ok(()) => Err(
            "the removal ran, but the origin DNS floor is still installed (something installed \
             it again: is rustynetd starting?)"
                .to_owned(),
        ),
    }
}

fn display_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The control sockets to probe for a configured one: that one first, then the
/// compiled default, once when they are the same path.
pub(crate) fn probe_paths(configured: &Path, default: &Path) -> Vec<PathBuf> {
    let mut paths = vec![configured.to_path_buf()];
    if default != configured {
        paths.push(default.to_path_buf());
    }
    paths
}

/// How one operation of the floor builtin reaches nft: through the running
/// privileged helper, or in this process when the helper is stopped too. The
/// routing is one function over this trait so that it is tested without a
/// helper and without root.
pub(crate) trait FloorTransport {
    /// True when the privileged helper accepts a connection on its socket.
    fn helper_answers(&mut self) -> bool;
    /// Ask the running helper for one program with its arguments.
    fn ask_helper(
        &mut self,
        program: PrivilegedCommandProgram,
        args: &[&str],
    ) -> Result<(), String>;
    /// Run the same builtin in this process (root only).
    fn run_in_process(&mut self, selector: &str) -> Result<(), String>;
}

/// One operation (`remove` or `verify`) of the floor builtin, under its own
/// selector. The helper is the normal path (same socket, same peer check and
/// same builtin the daemon uses). A stopped helper leaves nothing to ask, and
/// root can run the identical builtin itself. A helper that answers but fails
/// is an error: the operation is not retried in process behind its back.
pub(crate) fn route_floor_op(
    transport: &mut dyn FloorTransport,
    selector: &str,
) -> Result<(), String> {
    if transport.helper_answers() {
        transport.ask_helper(PrivilegedCommandProgram::ProtectedDnsFloor, &[selector])
    } else {
        transport.run_in_process(selector)
    }
}

/// True when a connection to `socket` is accepted, or when the attempt has not
/// returned after `timeout` (a full accept queue blocks `connect`; the blocked
/// attempt is abandoned and ends with the process). A connect that fails (a
/// missing path, a stale socket file, a refused connection) is "not answering".
#[cfg(target_os = "linux")]
fn socket_answers_within(socket: &Path, timeout: Duration) -> bool {
    let (sender, receiver) = std::sync::mpsc::channel();
    let socket = socket.to_path_buf();
    std::thread::spawn(move || {
        let _ = sender.send(UnixStream::connect(&socket).is_ok());
    });
    receiver.recv_timeout(timeout).unwrap_or(true)
}

/// The production host of the command: the real control socket, the real
/// helper and the real nft behind it. The sockets are fields so that the
/// tests point them at sockets of their own.
#[cfg(target_os = "linux")]
pub(crate) struct LiveHost {
    control_sockets: Vec<PathBuf>,
    helper_socket: PathBuf,
}

#[cfg(target_os = "linux")]
impl LiveHost {
    /// rustynetd's control sockets are the configured one and the compiled
    /// default; the helper is at its default path.
    pub(crate) fn new(configured_socket: &Path) -> Self {
        LiveHost {
            control_sockets: probe_paths(configured_socket, Path::new(DEFAULT_SOCKET_PATH)),
            helper_socket: PathBuf::from(DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH),
        }
    }
}

#[cfg(target_os = "linux")]
impl DnsFloorHost for LiveHost {
    fn control_sockets(&self) -> Vec<PathBuf> {
        self.control_sockets.clone()
    }

    fn socket_answers(&mut self, socket: &Path) -> bool {
        socket_answers_within(socket, PROBE_TIMEOUT)
    }

    fn floor_op(&mut self, selector: &str) -> Result<(), String> {
        route_floor_op(self, selector)
    }
}

#[cfg(target_os = "linux")]
impl FloorTransport for LiveHost {
    fn helper_answers(&mut self) -> bool {
        // A wedged helper reads as answering: the client then fails on its own
        // timeout, where an unbounded connect here would hang the command.
        socket_answers_within(&self.helper_socket, PROBE_TIMEOUT)
    }

    fn ask_helper(
        &mut self,
        program: PrivilegedCommandProgram,
        args: &[&str],
    ) -> Result<(), String> {
        let timeout = std::time::Duration::from_millis(privileged_helper_client_timeout_ms(
            DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS,
        ));
        PrivilegedCommandClient::new(self.helper_socket.clone(), timeout)?
            .run_capture(program, args)
            .map(|_| ())
    }

    fn run_in_process(&mut self, selector: &str) -> Result<(), String> {
        run_protected_dns_floor_as_root(selector)
    }
}

/// `ops release-dns-floor` on the live host. The caller has checked for root.
#[cfg(target_os = "linux")]
pub(crate) fn execute_ops_release_dns_floor(configured_socket: &Path) -> Result<String, String> {
    release_dns_floor(&mut LiveHost::new(configured_socket))
}

/// The origin DNS floor is a Linux nftables table; other platforms have none.
#[cfg(not(target_os = "linux"))]
pub(crate) fn execute_ops_release_dns_floor(
    _daemon_socket: &std::path::Path,
) -> Result<String, String> {
    Err(
        "ops release-dns-floor applies to Linux only: the origin DNS floor is a Linux nftables \
         table"
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        DnsFloorHost, FloorTransport, Path, PathBuf, PrivilegedCommandProgram,
        RELEASE_DNS_FLOOR_SUBCOMMAND, probe_paths, release_dns_floor, route_floor_op,
    };

    const ABSENT: &str = "protected-dns-floor is not installed: nft list status=1 stderr=Error: No such file or directory";
    /// The two sockets a scripted host probes: the configured one (a wrong
    /// `RUSTYNET_SOCKET`, say) and the compiled default.
    const CONFIGURED: &str = "/run/odd/rustynetd.sock";
    const DEFAULT: &str = "/run/rustynet/rustynetd.sock";

    struct Scripted {
        sockets: Vec<PathBuf>,
        answering: Vec<PathBuf>,
        remove: Result<(), String>,
        verify: Result<(), String>,
        probes: Vec<PathBuf>,
        calls: Vec<String>,
    }

    impl Scripted {
        /// A host that probes `CONFIGURED` then `DEFAULT`; the sockets named
        /// in `answering` accept a connection.
        fn new(answering: &[&str], remove: Result<(), String>, verify: Result<(), String>) -> Self {
            Scripted {
                sockets: vec![PathBuf::from(CONFIGURED), PathBuf::from(DEFAULT)],
                answering: answering.iter().map(PathBuf::from).collect(),
                remove,
                verify,
                probes: Vec::new(),
                calls: Vec::new(),
            }
        }
    }

    impl DnsFloorHost for Scripted {
        fn control_sockets(&self) -> Vec<PathBuf> {
            self.sockets.clone()
        }

        fn socket_answers(&mut self, socket: &Path) -> bool {
            self.probes.push(socket.to_path_buf());
            self.answering.iter().any(|answering| answering == socket)
        }

        fn floor_op(&mut self, selector: &str) -> Result<(), String> {
            self.calls.push(selector.to_owned());
            match selector {
                "remove" => self.remove.clone(),
                "verify" => self.verify.clone(),
                other => Err(format!("unexpected selector {other}")),
            }
        }
    }

    /// The pass path: remove, then the verifier must say the table is absent.
    #[test]
    fn release_removes_the_floor_and_then_requires_it_to_be_absent() {
        let mut host = Scripted::new(&[], Ok(()), Err(ABSENT.to_owned()));
        let message = release_dns_floor(&mut host).expect("a removed floor is a success");
        assert!(message.contains("origin DNS floor removed"), "{message}");
        assert_eq!(host.calls, ["remove", "verify"]);
        assert_eq!(
            host.probes,
            [PathBuf::from(CONFIGURED), PathBuf::from(DEFAULT)],
            "both control sockets are probed before anything is removed"
        );
    }

    /// A running daemon keeps its floor, whichever of the two control sockets
    /// it listens on (GLM review A MEDIUM-1: a wrong `RUSTYNET_SOCKET` must not
    /// hide it), and the refusal names the socket that answered and every
    /// path probed. MUTANTS: drop the refusal; probe only the configured
    /// socket; probe only the default; leave the paths out of the text.
    #[test]
    fn release_is_refused_while_the_daemon_answers_on_either_socket_and_touches_nothing() {
        let both = format!("{CONFIGURED}, {DEFAULT}");
        for answering in [
            &[CONFIGURED][..],
            &[DEFAULT][..],
            &[CONFIGURED, DEFAULT][..],
        ] {
            let mut host = Scripted::new(answering, Ok(()), Err(ABSENT.to_owned()));
            let err = release_dns_floor(&mut host).expect_err("a running daemon keeps its floor");
            assert!(err.contains("rustynetd is running"), "{err}");
            assert!(
                err.contains(&format!(
                    "answers on {}; probed {both})",
                    answering.join(", ")
                )),
                "{answering:?}: {err}"
            );
            assert!(
                host.calls.is_empty(),
                "nothing is asked of the helper: {:?}",
                host.calls
            );
        }
    }

    /// A host that cannot name a socket to probe cannot prove the daemon is
    /// stopped: refused, nothing touched. MUTANT: treat an empty list as "no
    /// daemon".
    #[test]
    fn release_is_refused_when_there_is_no_socket_to_probe() {
        let mut host = Scripted::new(&[], Ok(()), Err(ABSENT.to_owned()));
        host.sockets.clear();
        let err = release_dns_floor(&mut host).expect_err("nothing to probe is a refusal");
        assert!(err.contains("no control socket path to probe"), "{err}");
        assert!(host.calls.is_empty(), "{:?}", host.calls);
    }

    /// The probe order and the duplicate rule: the configured socket first,
    /// the compiled default second, one probe when they are the same path.
    #[test]
    fn the_probed_paths_are_the_configured_socket_then_the_default_once() {
        let (a, b) = (Path::new("/run/a.sock"), Path::new("/run/b.sock"));
        assert_eq!(probe_paths(a, b), [a, b]);
        assert_eq!(probe_paths(b, a), [b, a]);
        assert_eq!(probe_paths(a, a), [a]);
    }

    /// A failed removal is an error and is not followed by a verify.
    #[test]
    fn a_failed_removal_is_reported_and_nothing_is_claimed() {
        let mut host = Scripted::new(&[], Err("nft status=1".to_owned()), Err(ABSENT.to_owned()));
        let err = release_dns_floor(&mut host).expect_err("a failed removal is an error");
        assert!(
            err.contains("was not removed") && err.contains("nft status=1"),
            "{err}"
        );
        assert_eq!(host.calls, ["remove"]);
    }

    /// Success needs the verifier's "not installed" answer. MUTANT: report
    /// success after `remove` alone and both cases here pass as success.
    #[test]
    fn release_does_not_claim_success_without_a_confirmed_absence() {
        let mut still_there = Scripted::new(&[], Ok(()), Ok(()));
        let err = release_dns_floor(&mut still_there).expect_err("a floor that is still there");
        assert!(err.contains("still installed"), "{err}");

        let mut unknown = Scripted::new(
            &[],
            Ok(()),
            Err("protected-dns-floor listing failed (timed out after 2000 ms)".to_owned()),
        );
        let err = release_dns_floor(&mut unknown).expect_err("an unanswered verify");
        assert!(err.contains("could not be confirmed"), "{err}");
        assert_eq!(unknown.calls, ["remove", "verify"]);
    }

    /// GLM review A LOW-1: the success text needs the verifier's own marker at
    /// the start of its error, not anywhere in it. A listing failure that
    /// merely quotes the marker is not a confirmed absence. MUTANT: `contains`
    /// instead of `starts_with`.
    #[test]
    fn a_failure_that_only_quotes_the_absence_marker_is_not_a_confirmed_absence() {
        let quoted = format!("protected-dns-floor listing failed after: {ABSENT}");
        assert!(
            !quoted.starts_with(rustynetd::privileged_helper::PROTECTED_DNS_FLOOR_NOT_INSTALLED)
        );
        let mut host = Scripted::new(&[], Ok(()), Err(quoted));
        let err = release_dns_floor(&mut host).expect_err("a quoted marker is not the marker");
        assert!(err.contains("could not be confirmed"), "{err}");
        assert_eq!(host.calls, ["remove", "verify"]);
    }

    /// The daemon's stop notice names this command, the parser accepts it,
    /// and the absence marker this file matches on is the helper's own text.
    #[test]
    fn the_stop_notice_names_this_command_and_the_absence_marker_is_the_helpers() {
        assert_eq!(
            rustynetd::linux_protected_dns_floor::FLOOR_RELEASE_OPERATOR_COMMAND,
            format!("rustynet ops {RELEASE_DNS_FLOOR_SUBCOMMAND}")
        );
        assert!(
            rustynetd::linux_protected_dns_floor::floor_stop_notice()
                .contains(rustynetd::linux_protected_dns_floor::FLOOR_RELEASE_OPERATOR_COMMAND)
        );
        assert!(
            ABSENT.starts_with(rustynetd::privileged_helper::PROTECTED_DNS_FLOOR_NOT_INSTALLED)
        );
        let parsed =
            crate::parse_command(&["ops".to_owned(), RELEASE_DNS_FLOOR_SUBCOMMAND.to_owned()]);
        assert!(
            format!("{parsed:?}").contains("ReleaseDnsFloor"),
            "{parsed:?}"
        );
        let refused = crate::parse_command(&[
            "ops".to_owned(),
            RELEASE_DNS_FLOOR_SUBCOMMAND.to_owned(),
            "--force".to_owned(),
        ]);
        assert!(
            !format!("{refused:?}").contains("ReleaseDnsFloor"),
            "{refused:?}"
        );
    }

    /// GLM review A MEDIUM-2 and Sonnet F-5: the command's help says that it
    /// is root only, which sockets it checks, that the check and the removal
    /// are two steps (a daemon started in between is not seen) and that a
    /// daemon which has not bound its socket yet reads as not answering.
    /// MUTANTS: each of those sentences dropped.
    #[test]
    fn the_help_text_states_the_limits_of_the_daemon_check() {
        let help = crate::help_text();
        let entry = help
            .split("\n  ops release-dns-floor\n")
            .nth(1)
            .and_then(|rest| rest.split("\n  ops ").next())
            .expect("the release-dns-floor entry of the help text");
        assert!(entry.contains("Root only."), "{entry}");
        assert!(
            entry.contains("RUSTYNET_SOCKET") && entry.contains("default control socket"),
            "{entry}"
        );
        assert!(
            entry.contains("a daemon started between them is not seen"),
            "{entry}"
        );
        assert!(
            entry.contains("has not bound its socket yet reads as not answering"),
            "{entry}"
        );
    }

    /// F-1 of the follow-up review: off Linux the release logic is unused, so
    /// the macOS CI job (clippy with `-D warnings`) would fail on dead code.
    /// This reads the module head for the allowance; the build proof is the
    /// emulated non-Linux clippy run in the fix report. MUTANT: delete the
    /// attribute and this test fails.
    #[test]
    fn the_release_logic_may_be_dead_code_off_linux() {
        let source = include_str!("ops_dns_floor.rs");
        let head = source
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("module head");
        assert!(
            head.contains("\n#![cfg_attr(not(target_os = \"linux\"), allow(dead_code))]\n"),
            "the module must allow dead code off Linux: the release logic is only called by the Linux path"
        );
    }

    /// A scripted `FloorTransport`: records what the routing asked of it.
    struct ScriptedTransport {
        helper_up: bool,
        helper_result: Result<(), String>,
        calls: Vec<String>,
    }

    impl ScriptedTransport {
        fn new(helper_up: bool, helper_result: Result<(), String>) -> Self {
            ScriptedTransport {
                helper_up,
                helper_result,
                calls: Vec::new(),
            }
        }
    }

    impl FloorTransport for ScriptedTransport {
        fn helper_answers(&mut self) -> bool {
            self.helper_up
        }

        fn ask_helper(
            &mut self,
            program: PrivilegedCommandProgram,
            args: &[&str],
        ) -> Result<(), String> {
            self.calls
                .push(format!("helper {} {}", program.as_str(), args.join(" ")));
            self.helper_result.clone()
        }

        fn run_in_process(&mut self, selector: &str) -> Result<(), String> {
            self.calls.push(format!("process {selector}"));
            Ok(())
        }
    }

    /// F-2 of the follow-up review: a running helper is asked for the
    /// floor builtin under the selector the caller named, never another one.
    /// MUTANT R09 (routing inverted: the in-process path while the helper
    /// answers) and MUTANT R10 (a fixed `remove` sent whatever the selector)
    /// fail here.
    #[test]
    fn a_floor_operation_goes_to_the_running_helper_under_its_own_selector() {
        let mut transport = ScriptedTransport::new(true, Ok(()));
        for selector in ["remove", "verify"] {
            route_floor_op(&mut transport, selector).expect("the helper accepted it");
        }
        assert_eq!(
            transport.calls,
            [
                "helper protected-dns-floor remove",
                "helper protected-dns-floor verify"
            ]
        );
    }

    /// With no helper the same builtin runs in this process, again under the
    /// selector the caller named. MUTANT R09 (inverted) and a fixed selector
    /// fail here.
    #[test]
    fn a_stopped_helper_leaves_the_operation_to_this_process_under_its_own_selector() {
        let mut transport = ScriptedTransport::new(false, Err("never asked".to_owned()));
        for selector in ["remove", "verify"] {
            route_floor_op(&mut transport, selector).expect("the in-process run answered");
        }
        assert_eq!(transport.calls, ["process remove", "process verify"]);
    }

    /// A helper that answers and fails is the result: the operation is not
    /// retried in process behind its back. MUTANT: fall back to the
    /// in-process path when the helper fails.
    #[test]
    fn a_helper_that_answers_but_fails_is_an_error_and_is_not_retried_in_process() {
        let mut transport = ScriptedTransport::new(true, Err("helper said no".to_owned()));
        let err = route_floor_op(&mut transport, "remove")
            .expect_err("the helper's refusal is the result");
        assert_eq!(err, "helper said no");
        assert_eq!(transport.calls, ["helper protected-dns-floor remove"]);
    }

    /// F-3 of the follow-up review, MUTANTS R11 and R13: the command is
    /// root-only by itself, through the real dispatch. A caller that is not
    /// root gets exactly "run as root". With the root check gone the same
    /// call goes on to the live host and fails with another text; with the
    /// dispatch replaced by a no-op it succeeds. (As root this would run the
    /// command for real: never from a unit test.)
    #[test]
    fn the_command_is_refused_for_a_caller_that_is_not_root() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let err = crate::execute_ops(crate::OpsCommand::ReleaseDnsFloor)
            .expect_err("a caller that is not root is refused");
        assert_eq!(err, "run as root");
    }

    /// F-3, MUTANTS R11, R13, R14: the glue in main.rs is three statements
    /// in one order (root check, the daemon's socket path from the same
    /// environment variable and default every other `ops` command uses, the
    /// call into this module) and the dispatch calls that wrapper. Read from
    /// the source, because the live path needs root. The dispatch arm is
    /// pinned as one line, so a rename or a reformat fails here on purpose.
    #[test]
    fn the_wrapper_checks_root_first_and_hands_the_daemons_socket_path_to_the_command() {
        let source = include_str!("main.rs");
        let signature = "\nfn execute_ops_release_dns_floor() -> Result<String, String> {\n";
        assert_eq!(
            source.matches(signature).count(),
            1,
            "one wrapper in main.rs"
        );
        let body = source
            .split(signature)
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("wrapper body");
        let statements: Vec<&str> = body.lines().map(str::trim).collect();
        assert_eq!(
            statements,
            [
                "require_root_execution()?;",
                "let socket_path = env_path_or_default(\"RUSTYNET_SOCKET\", DEFAULT_SOCKET_PATH)?;",
                "ops_dns_floor::execute_ops_release_dns_floor(socket_path.as_path())",
            ]
        );
        assert_eq!(
            source
                .matches(
                    "\n        OpsCommand::ReleaseDnsFloor => execute_ops_release_dns_floor(),\n"
                )
                .count(),
            1,
            "the dispatch calls the wrapper"
        );
    }
}

/// The production host against sockets of its own, as a normal user: nothing
/// here reaches nft or the real helper (follow-up review F-2: `LiveHost` had
/// no test, and mutants R08 to R10 survived the whole suite).
#[cfg(all(test, target_os = "linux"))]
mod live_host_tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::time::Instant;

    /// A private directory for the sockets of one test, removed afterwards.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            // A unix socket path is limited to about 108 bytes: keep it short.
            let base = std::env::temp_dir();
            let base = if base.as_os_str().len() > 40 {
                PathBuf::from("/tmp")
            } else {
                base
            };
            let dir = base.join(format!(
                "rnf-{}-{}-{tag}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).expect("scratch dir");
            Scratch(dir)
        }

        fn socket(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A live host that probes `control` and asks the helper at `helper`.
    fn host(control: &[&Path], helper: &Path) -> LiveHost {
        LiveHost {
            control_sockets: control.iter().map(|path| path.to_path_buf()).collect(),
            helper_socket: helper.to_path_buf(),
        }
    }

    /// A socket file that nothing listens on any more (a daemon that crashed).
    fn stale_socket(path: &Path) {
        drop(UnixListener::bind(path).expect("bind"));
        assert!(path.exists(), "the socket file stays after its listener");
    }

    /// F-2 of the follow-up review, MUTANT R08: a control socket answers
    /// exactly while something listens on it. A listener that never accepts
    /// still counts (the kernel completes the connect); a stale file and a
    /// missing path do not.
    #[test]
    fn a_control_socket_answers_only_while_something_listens_on_it() {
        let dir = Scratch::new("daemon");
        let (live, stale, missing) = (
            dir.socket("l.sock"),
            dir.socket("s.sock"),
            dir.socket("m.sock"),
        );
        let _listener = UnixListener::bind(&live).expect("bind");
        stale_socket(&stale);
        let mut probe = host(&[], &missing);
        assert!(probe.socket_answers(&live));
        assert!(!probe.socket_answers(&stale));
        assert!(!probe.socket_answers(&missing));
    }

    /// MUTANTS: only the configured socket, only the default, or the default
    /// twice. The host built for the command probes the configured socket and
    /// the compiled default, in that order, once when they are the same, and
    /// asks the helper at the helper's default path.
    #[test]
    fn a_live_host_probes_the_configured_socket_and_the_default() {
        let live = LiveHost::new(Path::new("/some/where/rustynetd.sock"));
        assert_eq!(
            live.control_sockets,
            [
                Path::new("/some/where/rustynetd.sock"),
                Path::new(DEFAULT_SOCKET_PATH)
            ]
        );
        assert_eq!(
            live.helper_socket,
            Path::new(DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH)
        );
        let same = LiveHost::new(Path::new(DEFAULT_SOCKET_PATH));
        assert_eq!(same.control_sockets, [Path::new(DEFAULT_SOCKET_PATH)]);
    }

    /// The whole command on a control socket it is given: something listens
    /// there, so it refuses before it asks for anything, and the refusal names
    /// the configured socket and the default. MUTANTS (the probe looks
    /// elsewhere) proceed to the removal instead; as a normal user that fails
    /// with another text. (Skipped as root: a regression here would remove a
    /// real floor.)
    #[test]
    fn the_command_refuses_on_the_control_socket_it_is_given_and_touches_nothing() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = Scratch::new("cmd");
        let socket = dir.socket("d.sock");
        let _listener = UnixListener::bind(&socket).expect("bind");
        let err =
            execute_ops_release_dns_floor(&socket).expect_err("a daemon answers on that socket");
        assert!(err.contains("rustynetd is running"), "{err}");
        assert!(
            err.contains(&format!("answers on {}", socket.display())),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "probed {}, {DEFAULT_SOCKET_PATH})",
                socket.display()
            )),
            "{err}"
        );
    }

    /// GLM review A MEDIUM-1, through real sockets: the configured socket is
    /// wrong (nothing there), the daemon listens on the other one. The
    /// release is still refused and the refusal names both paths. MUTANT:
    /// stop after the first socket. (Skipped as root: see above.)
    #[test]
    fn a_daemon_on_the_second_socket_is_found_when_the_first_is_wrong() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = Scratch::new("two");
        let (wrong, live, missing) = (
            dir.socket("w.sock"),
            dir.socket("l.sock"),
            dir.socket("m.sock"),
        );
        let _listener = UnixListener::bind(&live).expect("bind");
        let mut both = host(&[&wrong, &live], &missing);
        let err = release_dns_floor(&mut both).expect_err("the daemon answers on the second");
        assert!(
            err.contains(&format!(
                "answers on {}; probed {}, {})",
                live.display(),
                wrong.display(),
                live.display()
            )),
            "{err}"
        );
    }

    /// A full accept queue: `listener` is bound, nothing accepts, and clients
    /// that connect and hang up fill the queue until the next `connect`
    /// blocks. Returns when the filler is seen blocked.
    fn wedged_listener(path: &Path) -> UnixListener {
        const FILL_LIMIT: usize = 300_000;
        let listener = UnixListener::bind(path).expect("bind");
        let progress = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicBool::new(false));
        {
            let (path, progress, finished) = (
                path.to_path_buf(),
                Arc::clone(&progress),
                Arc::clone(&finished),
            );
            std::thread::spawn(move || {
                for _ in 0..FILL_LIMIT {
                    match UnixStream::connect(&path) {
                        Ok(stream) => {
                            drop(stream);
                            progress.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => break,
                    }
                }
                finished.store(true, Ordering::SeqCst);
            });
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last = usize::MAX;
        loop {
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                !finished.load(Ordering::SeqCst),
                "the accept queue never filled: connect did not block"
            );
            let now = progress.load(Ordering::SeqCst);
            if now == last && now > 0 {
                return listener;
            }
            last = now;
            assert!(
                Instant::now() < deadline,
                "the accept queue is still filling"
            );
        }
    }

    /// Run `probe` on its own thread and give it `limit`: a probe that hangs
    /// is the failure these tests exist for, and must not hang the test run.
    fn within<T: Send + 'static>(limit: Duration, probe: impl FnOnce() -> T + Send + 'static) -> T {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(probe());
        });
        receiver
            .recv_timeout(limit)
            .expect("the probe did not return: a wedged daemon must not hang the command")
    }

    /// GLM review A MEDIUM-1 and Sonnet F-4: a daemon that listens and never
    /// accepts (its queue is full) makes `connect` block. The probe returns
    /// within its timeout and counts that as an answer. MUTANTS: a timeout
    /// that reads "not answering"; no timeout at all.
    #[test]
    fn a_wedged_daemon_with_a_full_accept_queue_counts_as_answering_and_does_not_hang() {
        let dir = Scratch::new("wedge");
        let socket = dir.socket("w.sock");
        let _listener = wedged_listener(&socket);
        let started = Instant::now();
        let answered = within(Duration::from_secs(10), move || {
            socket_answers_within(&socket, Duration::from_millis(300))
        });
        assert!(answered, "a probe that timed out reads as an answer");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
    }

    /// The same through the host the command uses and the real timeout: a
    /// wedged first socket and a missing second one still refuse the release,
    /// in about `PROBE_TIMEOUT`. MUTANT: a timeout counted as "not answering"
    /// goes on to the removal, which as a normal user fails with another text.
    /// (Skipped as root: a regression here would remove a real floor.)
    #[test]
    fn the_command_refuses_a_wedged_daemon_instead_of_hanging_or_proceeding() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = Scratch::new("wedgecmd");
        let (wedged, missing) = (dir.socket("w.sock"), dir.socket("m.sock"));
        let _listener = wedged_listener(&wedged);
        let mut wedged_host = host(&[&wedged, &missing], &missing);
        let result = within(Duration::from_secs(30), move || {
            release_dns_floor(&mut wedged_host)
        });
        let err = result.expect_err("a daemon that does not answer in time is still a daemon");
        assert!(
            err.contains(&format!("answers on {};", wedged.display())),
            "{err}"
        );
    }

    /// A wedged helper must not hang the command either: the probe reads it
    /// as answering, and the helper client then fails on its own timeout.
    /// MUTANT: the helper probe without a timeout.
    #[test]
    fn a_wedged_helper_does_not_hang_the_helper_probe() {
        let dir = Scratch::new("wedgeh");
        let socket = dir.socket("h.sock");
        let _listener = wedged_listener(&socket);
        let mut wedged_helper = host(&[], &socket);
        let answers = within(Duration::from_secs(10), move || {
            wedged_helper.helper_answers()
        });
        assert!(
            answers,
            "a helper that does not answer in time reads as answering"
        );
    }

    /// "About 2 s": long enough for a loaded host to answer a connect, short
    /// enough that a wedged daemon makes the command refuse promptly. MUTANTS:
    /// zero, or a minute.
    #[test]
    fn the_probe_timeout_is_about_two_seconds() {
        assert!(PROBE_TIMEOUT >= Duration::from_secs(1), "{PROBE_TIMEOUT:?}");
        assert!(PROBE_TIMEOUT <= Duration::from_secs(3), "{PROBE_TIMEOUT:?}");
    }

    /// MUTANT R09 at its source: the helper is asked only while its own
    /// socket answers.
    #[test]
    fn the_helper_is_asked_only_while_its_socket_answers() {
        let dir = Scratch::new("helper");
        let (live, stale, missing) = (
            dir.socket("l.sock"),
            dir.socket("s.sock"),
            dir.socket("m.sock"),
        );
        let _listener = UnixListener::bind(&live).expect("bind");
        stale_socket(&stale);
        assert!(host(&[], &live).helper_answers());
        assert!(!host(&[], &stale).helper_answers());
        assert!(!host(&[], &missing).helper_answers());
        assert!(!host(&[&live], &missing).helper_answers());
    }

    /// With no helper the operation runs in this process, and a caller that
    /// is not root is refused there before anything runs. (As root this
    /// would run `nft list` for real: never from a unit test.) MUTANT R09
    /// (routing inverted) sends it to the helper client and fails here.
    #[test]
    fn with_no_helper_the_operation_runs_in_process_and_a_caller_that_is_not_root_is_refused() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = Scratch::new("noh");
        let daemon = dir.socket("d.sock");
        let mut live = host(&[&daemon], &dir.socket("h.sock"));
        let err = live
            .floor_op("verify")
            .expect_err("the in-process entry refuses a caller that is not root");
        assert!(err.contains("only as root"), "{err}");
    }

    /// With a helper listening the operation goes to the helper's client and
    /// not in process. The "helper" hangs up on the request, so the client
    /// reports an error that names the helper. MUTANT R09 (inverted) runs it
    /// in process instead and fails here. Only `verify` is used: a wrong
    /// route could at worst list the table.
    #[test]
    fn with_a_helper_listening_the_operation_goes_to_the_helper_and_not_in_process() {
        let dir = Scratch::new("hlis");
        let helper = dir.socket("h.sock");
        let listener = UnixListener::bind(&helper).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let accepter = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => drop(stream),
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };
        let daemon = dir.socket("d.sock");
        let mut live = host(&[&daemon], &helper);
        let result = live.floor_op("verify");
        stop.store(true, Ordering::SeqCst);
        accepter.join().expect("accepter thread");
        let err = result.expect_err("a helper that hangs up is an error");
        assert!(err.contains("privileged helper"), "{err}");
        assert!(!err.contains("only as root"), "{err}");
    }
}
