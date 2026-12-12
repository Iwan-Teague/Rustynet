//! LAB-ONLY (vm-lab feature): `ops vm-lab-nat-probe`, the guest half of the
//! vxlan NAT enforcement witness (`ops_cross_network_nat_witness`).
//!
//! Two verbs, both plain UDP over the std library, no shell, no privilege:
//!
//! - `send --bind <ip:port> --to <ip:port> [--to ...] --tag <tag>` sends ONE
//!   datagram `rnnatprobe <tag>` to every target from one socket bound to
//!   `--bind`, and prints one `rnnatprobe-sent from=<bind> to=<to> tag=<tag>`
//!   line per datagram.
//! - `observe --bind <ip:port> [--bind ...] --tag <tag> [--tag ...]
//!   --wait-ms <ms> [--ready <path>] [--out <path>]` binds every address,
//!   then (if asked) creates the ready file, then for `--wait-ms` records
//!   every datagram whose payload is exactly `rnnatprobe <tag>` for one of
//!   the accepted tags, as `rnnatprobe-seen local=<bind> peer=<src> tag=<tag>`,
//!   and ends with `rnnatprobe-done seen=<n> ignored=<m>`. Anything else that
//!   arrives is counted as ignored, never reported as seen. With `--out` the
//!   report is written to a new file (temporary name, then rename), so a
//!   reader that sees the file sees the whole report.
//!
//! The collector on the orchestrator host decides what the observations
//! mean; this tool only reports what one socket saw. It never claims a
//! delivery it did not receive, and a bind or send failure is an error exit.

use std::fs;
use std::io::Write as _;
use std::net::{SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The payload prefix every probe datagram carries.
pub const NAT_PROBE_PAYLOAD_PREFIX: &str = "rnnatprobe";
/// Longest accepted tag (a 32-hex phase nonce plus a case name fits).
const MAX_TAG_LEN: usize = 96;
/// Upper bound of one observation window.
const MAX_WAIT_MS: u64 = 60_000;
/// Most sockets one `observe` binds and most targets one `send` addresses.
const MAX_ENDPOINTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmLabNatProbeConfig {
    Send {
        bind: SocketAddrV4,
        to: Vec<SocketAddrV4>,
        tag: String,
    },
    Observe {
        binds: Vec<SocketAddrV4>,
        tags: Vec<String>,
        wait_ms: u64,
        ready: Option<PathBuf>,
        out: Option<PathBuf>,
    },
}

/// A tag is lower-case ASCII letters, digits, `:`, `_` and `-`, at most
/// [`MAX_TAG_LEN`] long: it is echoed into report lines that are parsed
/// by whitespace and `=`, so nothing else may appear in it.
pub fn validate_nat_probe_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > MAX_TAG_LEN {
        return Err(format!(
            "nat probe tag must be 1..={MAX_TAG_LEN} characters"
        ));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err(format!(
            "nat probe tag {tag:?} may only hold a-z, 0-9, ':', '_' and '-'"
        ));
    }
    Ok(())
}

fn parse_endpoint(flag: &str, value: &str) -> Result<SocketAddrV4, String> {
    value
        .parse::<SocketAddrV4>()
        .map_err(|_| format!("{flag} must be an IPv4 ip:port, got {value:?}"))
}

/// Parse the verb and its options (everything after `vm-lab-nat-probe`).
/// Unknown options, a missing required option or a repeated single-valued
/// option is an error.
pub fn parse_vm_lab_nat_probe_args(args: &[String]) -> Result<VmLabNatProbeConfig, String> {
    let (verb, rest) = args
        .split_first()
        .ok_or_else(|| "ops vm-lab-nat-probe needs a verb: send | observe".to_owned())?;
    let mut binds = Vec::new();
    let mut to = Vec::new();
    let mut tags = Vec::new();
    let mut wait_ms = None;
    let mut ready = None;
    let mut out = None;
    let mut index = 0;
    while index < rest.len() {
        let flag = rest[index].as_str();
        let value = rest
            .get(index + 1)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        match flag {
            "--bind" => binds.push(parse_endpoint(flag, value)?),
            "--to" => to.push(parse_endpoint(flag, value)?),
            "--tag" => {
                validate_nat_probe_tag(value)?;
                tags.push(value.clone());
            }
            "--wait-ms" => {
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| format!("--wait-ms must be a number, got {value:?}"))?;
                if parsed == 0 || parsed > MAX_WAIT_MS {
                    return Err(format!("--wait-ms must be 1..={MAX_WAIT_MS}"));
                }
                if wait_ms.replace(parsed).is_some() {
                    return Err("--wait-ms given twice".to_owned());
                }
            }
            "--ready" => {
                if ready.replace(PathBuf::from(value)).is_some() {
                    return Err("--ready given twice".to_owned());
                }
            }
            "--out" => {
                if out.replace(PathBuf::from(value)).is_some() {
                    return Err("--out given twice".to_owned());
                }
            }
            other => return Err(format!("unknown ops vm-lab-nat-probe option {other:?}")),
        }
        index += 2;
    }
    for path in ready.iter().chain(out.iter()) {
        if !path.is_absolute() {
            return Err(format!("{} must be an absolute path", path.display()));
        }
    }
    match verb.as_str() {
        "send" => {
            let [bind] = binds.as_slice() else {
                return Err("send needs exactly one --bind".to_owned());
            };
            let [tag] = tags.as_slice() else {
                return Err("send needs exactly one --tag".to_owned());
            };
            if to.is_empty() || to.len() > MAX_ENDPOINTS {
                return Err(format!("send needs 1..={MAX_ENDPOINTS} --to"));
            }
            if wait_ms.is_some() || ready.is_some() || out.is_some() {
                return Err("send takes no --wait-ms, --ready or --out".to_owned());
            }
            Ok(VmLabNatProbeConfig::Send {
                bind: *bind,
                to,
                tag: tag.clone(),
            })
        }
        "observe" => {
            if binds.is_empty() || binds.len() > MAX_ENDPOINTS {
                return Err(format!("observe needs 1..={MAX_ENDPOINTS} --bind"));
            }
            if tags.is_empty() {
                return Err("observe needs at least one --tag".to_owned());
            }
            if !to.is_empty() {
                return Err("observe takes no --to".to_owned());
            }
            let wait_ms = wait_ms.ok_or_else(|| "observe needs --wait-ms".to_owned())?;
            Ok(VmLabNatProbeConfig::Observe {
                binds,
                tags,
                wait_ms,
                ready,
                out,
            })
        }
        other => Err(format!(
            "unknown ops vm-lab-nat-probe verb {other:?}; expected send | observe"
        )),
    }
}

/// The payload of a probe datagram for `tag`.
pub fn nat_probe_payload(tag: &str) -> String {
    format!("{NAT_PROBE_PAYLOAD_PREFIX} {tag}")
}

/// The accepted tag a payload carries, or `None` for anything else.
fn accepted_tag<'a>(payload: &[u8], tags: &'a [String]) -> Option<&'a str> {
    let text = std::str::from_utf8(payload).ok()?;
    let tag = text
        .strip_prefix(NAT_PROBE_PAYLOAD_PREFIX)?
        .strip_prefix(' ')?;
    tags.iter()
        .find(|accepted| accepted.as_str() == tag)
        .map(String::as_str)
}

fn run_send(bind: SocketAddrV4, to: &[SocketAddrV4], tag: &str) -> Result<String, String> {
    let socket = UdpSocket::bind(bind).map_err(|err| format!("bind {bind}: {err}"))?;
    // Report the port the kernel actually bound (an ephemeral `:0` bind is
    // resolved here), never the requested spelling.
    let from = socket
        .local_addr()
        .map_err(|err| format!("local address of {bind}: {err}"))?;
    let payload = nat_probe_payload(tag);
    let mut report = String::new();
    for target in to {
        let sent = socket
            .send_to(payload.as_bytes(), target)
            .map_err(|err| format!("send {bind} -> {target}: {err}"))?;
        if sent != payload.len() {
            return Err(format!("send {bind} -> {target}: short write {sent}"));
        }
        report.push_str(&format!(
            "rnnatprobe-sent from={from} to={target} tag={tag}\n"
        ));
    }
    Ok(report)
}

fn run_observe(
    binds: &[SocketAddrV4],
    tags: &[String],
    wait: Duration,
    ready: Option<&Path>,
) -> Result<String, String> {
    let mut sockets = Vec::with_capacity(binds.len());
    for bind in binds {
        let socket = UdpSocket::bind(bind).map_err(|err| format!("bind {bind}: {err}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|err| format!("nonblocking {bind}: {err}"))?;
        sockets.push((*bind, socket));
    }
    if let Some(path) = ready {
        fs::File::create(path).map_err(|err| format!("ready file {}: {err}", path.display()))?;
    }
    let deadline = Instant::now() + wait;
    let mut report = String::new();
    let (mut seen, mut ignored) = (0u64, 0u64);
    let mut buffer = [0u8; 256];
    while Instant::now() < deadline {
        let mut idle = true;
        for (bind, socket) in &sockets {
            match socket.recv_from(&mut buffer) {
                Ok((len, std::net::SocketAddr::V4(peer))) => {
                    idle = false;
                    match accepted_tag(buffer.get(..len).unwrap_or(&[]), tags) {
                        Some(tag) => {
                            seen += 1;
                            report.push_str(&format!(
                                "rnnatprobe-seen local={bind} peer={peer} tag={tag}\n"
                            ));
                        }
                        None => ignored += 1,
                    }
                }
                Ok((_, std::net::SocketAddr::V6(_))) => {
                    idle = false;
                    ignored += 1;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(format!("receive on {bind}: {err}")),
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    report.push_str(&format!("rnnatprobe-done seen={seen} ignored={ignored}\n"));
    Ok(report)
}

/// Write `body` to `path` through a temporary sibling and a rename, refusing
/// to replace an existing file.
fn write_report_file(path: &Path, body: &str) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    let tmp = path.with_extension("partial");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|err| format!("create {}: {err}", tmp.display()))?;
    file.write_all(body.as_bytes())
        .map_err(|err| format!("write {}: {err}", tmp.display()))?;
    file.sync_all()
        .map_err(|err| format!("sync {}: {err}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|err| format!("rename to {}: {err}", path.display()))
}

/// `ops vm-lab-nat-probe`
pub fn execute_ops_vm_lab_nat_probe(config: VmLabNatProbeConfig) -> Result<String, String> {
    match config {
        VmLabNatProbeConfig::Send { bind, to, tag } => run_send(bind, &to, &tag),
        VmLabNatProbeConfig::Observe {
            binds,
            tags,
            wait_ms,
            ready,
            out,
        } => {
            let report = run_observe(
                &binds,
                &tags,
                Duration::from_millis(wait_ms),
                ready.as_deref(),
            )?;
            match out {
                Some(path) => {
                    write_report_file(&path, &report)?;
                    Ok(format!("rnnatprobe-report {}\n", path.display()))
                }
                None => Ok(report),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_both_verbs_and_refuses_every_malformed_shape() {
        assert_eq!(
            parse_vm_lab_nat_probe_args(&args(&[
                "send",
                "--bind",
                "0.0.0.0:51897",
                "--to",
                "172.20.3.13:40001",
                "--to",
                "198.18.3.13:40001",
                "--tag",
                "ab12:flat",
            ])),
            Ok(VmLabNatProbeConfig::Send {
                bind: "0.0.0.0:51897".parse().unwrap(),
                to: vec![
                    "172.20.3.13:40001".parse().unwrap(),
                    "198.18.3.13:40001".parse().unwrap()
                ],
                tag: "ab12:flat".to_owned(),
            })
        );
        assert_eq!(
            parse_vm_lab_nat_probe_args(&args(&[
                "observe",
                "--bind",
                "172.20.3.13:40001",
                "--tag",
                "x",
                "--tag",
                "y",
                "--wait-ms",
                "4000",
                "--ready",
                "/run/r",
                "--out",
                "/run/o",
            ])),
            Ok(VmLabNatProbeConfig::Observe {
                binds: vec!["172.20.3.13:40001".parse().unwrap()],
                tags: vec!["x".to_owned(), "y".to_owned()],
                wait_ms: 4000,
                ready: Some(PathBuf::from("/run/r")),
                out: Some(PathBuf::from("/run/o")),
            })
        );
        for bad in [
            &["send", "--bind", "0.0.0.0:1", "--tag", "x"][..],
            &["send", "--bind", "0.0.0.0:1", "--to", "1.2.3.4:5"],
            &[
                "send",
                "--bind",
                "0.0.0.0:1",
                "--to",
                "1.2.3.4:5",
                "--tag",
                "x",
                "--wait-ms",
                "5",
            ],
            &[
                "send",
                "--bind",
                "host:1",
                "--to",
                "1.2.3.4:5",
                "--tag",
                "x",
            ],
            &[
                "send",
                "--bind",
                "[::1]:1",
                "--to",
                "1.2.3.4:5",
                "--tag",
                "x",
            ],
            &[
                "send",
                "--bind",
                "0.0.0.0:1",
                "--to",
                "1.2.3.4:5",
                "--tag",
                "UPPER",
            ],
            &[
                "send",
                "--bind",
                "0.0.0.0:1",
                "--to",
                "1.2.3.4:5",
                "--tag",
                "a b",
            ],
            &["observe", "--bind", "0.0.0.0:1", "--tag", "x"],
            &["observe", "--bind", "0.0.0.0:1", "--wait-ms", "10"],
            &["observe", "--tag", "x", "--wait-ms", "10"],
            &[
                "observe",
                "--bind",
                "0.0.0.0:1",
                "--tag",
                "x",
                "--wait-ms",
                "0",
            ],
            &[
                "observe",
                "--bind",
                "0.0.0.0:1",
                "--tag",
                "x",
                "--wait-ms",
                "60001",
            ],
            &[
                "observe",
                "--bind",
                "0.0.0.0:1",
                "--tag",
                "x",
                "--wait-ms",
                "9",
                "--out",
                "rel",
            ],
            &[
                "observe",
                "--bind",
                "0.0.0.0:1",
                "--tag",
                "x",
                "--wait-ms",
                "9",
                "--wait-ms",
                "9",
            ],
            &[
                "observe",
                "--bind",
                "0.0.0.0:1",
                "--tag",
                "x",
                "--wait-ms",
                "9",
                "--to",
                "1.2.3.4:5",
            ],
            &["observe", "--bind", "0.0.0.0:1", "--tag", "x", "--wait-ms"],
            &[
                "observe",
                "--bind",
                "0.0.0.0:1",
                "--tag",
                "x",
                "--wait-ms",
                "9",
                "--nope",
                "1",
            ],
            &["listen"],
            &[],
        ] {
            assert!(
                parse_vm_lab_nat_probe_args(&args(bad)).is_err(),
                "accepted {bad:?}"
            );
        }
    }

    /// Loopback round trip: only datagrams with an accepted tag are reported
    /// as seen, with the sender's real source address and port; everything
    /// else is counted as ignored; the out file appears whole.
    #[test]
    fn observe_reports_exactly_the_tagged_datagrams_it_received() {
        let dir = std::env::temp_dir().join(format!(
            "rnnatprobe-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ready = dir.join("ready");
        let out = dir.join("report");
        let listen = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_addr = match listen.local_addr().unwrap() {
            std::net::SocketAddr::V4(addr) => addr,
            other => panic!("{other}"),
        };
        drop(listen);
        let observer = {
            let (ready, out) = (ready.clone(), out.clone());
            std::thread::spawn(move || {
                execute_ops_vm_lab_nat_probe(VmLabNatProbeConfig::Observe {
                    binds: vec![listen_addr],
                    tags: vec!["n1:return_exact".to_owned()],
                    wait_ms: 1500,
                    ready: Some(ready),
                    out: Some(out),
                })
            })
        };
        let started = Instant::now();
        while !ready.exists() {
            assert!(started.elapsed() < Duration::from_secs(5), "never ready");
            std::thread::sleep(Duration::from_millis(5));
        }
        let sender_bind: SocketAddrV4 = "127.0.0.1:0".parse().unwrap();
        let socket = UdpSocket::bind(sender_bind).unwrap();
        let sender = socket.local_addr().unwrap();
        socket
            .send_to(b"rnnatprobe n1:return_exact", listen_addr)
            .unwrap();
        socket
            .send_to(b"rnnatprobe n1:other_port", listen_addr)
            .unwrap();
        socket
            .send_to(b"rnnatprobe  n1:return_exact", listen_addr)
            .unwrap();
        socket.send_to(b"garbage", listen_addr).unwrap();
        let reply = observer.join().unwrap().unwrap();
        assert_eq!(reply, format!("rnnatprobe-report {}\n", out.display()));
        let report = fs::read_to_string(&out).unwrap();
        assert_eq!(
            report,
            format!(
                "rnnatprobe-seen local={listen_addr} peer={sender} tag=n1:return_exact\n\
                 rnnatprobe-done seen=1 ignored=3\n"
            )
        );
        assert!(!out.with_extension("partial").exists());
        // An existing report is never replaced.
        let again = execute_ops_vm_lab_nat_probe(VmLabNatProbeConfig::Observe {
            binds: vec!["127.0.0.1:0".parse().unwrap()],
            tags: vec!["x".to_owned()],
            wait_ms: 1,
            ready: None,
            out: Some(out.clone()),
        });
        assert!(again.is_err(), "{again:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn send_reports_every_datagram_and_fails_on_a_bind_error() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = match receiver.local_addr().unwrap() {
            std::net::SocketAddr::V4(addr) => addr,
            other => panic!("{other}"),
        };
        let report = execute_ops_vm_lab_nat_probe(VmLabNatProbeConfig::Send {
            bind: "127.0.0.1:0".parse().unwrap(),
            to: vec![target],
            tag: "t".to_owned(),
        })
        .unwrap();
        assert!(
            report.starts_with("rnnatprobe-sent from=127.0.0.1:"),
            "{report}"
        );
        assert!(
            !report.starts_with("rnnatprobe-sent from=127.0.0.1:0 "),
            "{report}"
        );
        assert!(report.ends_with(" tag=t\n"), "{report}");
        let mut buf = [0u8; 64];
        let (len, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"rnnatprobe t");
        // Binding an address this host does not own fails, it is never skipped.
        let err = execute_ops_vm_lab_nat_probe(VmLabNatProbeConfig::Send {
            bind: "192.0.2.77:0".parse().unwrap(),
            to: vec![target],
            tag: "t".to_owned(),
        })
        .unwrap_err();
        assert!(err.contains("bind 192.0.2.77:0"), "{err}");
    }
}
