#![forbid(unsafe_code)]
#![allow(clippy::uninlined_format_args)]
//! Live macOS anchor bundle-pull validator (sub-test A1.2 parity).
//!
//! This is the macOS-focused sibling of `live_linux_anchor_test`'s
//! `validate_anchor_bundle_pull` substage. It proves — against a real
//! macOS anchor host running the `com.rustynet.anchor` launchd profile —
//! that the loopback bundle-pull listener serves the signed membership
//! snapshot byte-for-byte to a peer presenting the authority token, and
//! that every fail-closed control holds live:
//!
//!   1. loopback pull byte-for-byte: token + "\n" over the
//!      SSH-tunnelled 127.0.0.1:51822 listener returns `OK <len>\n` +
//!      the membership snapshot bytes, and the body digest matches the
//!      on-disk snapshot digest exactly (verify-before-serve).
//!   2. token gate: a syntactically valid but wrong 32-byte token is
//!      rejected with `ERR unauthorized` (default-deny).
//!   3. short-token gate: a <32-byte token is rejected (the daemon's
//!      `load_anchor_bundle_pull_token` minimum-length rule, asserted
//!      from the request side).
//!   4. LAN-bind refusal: `rustynetd` started with a non-loopback
//!      bundle-pull addr and no `--anchor-bundle-pull-allow-lan` exits
//!      non-zero with the loopback-only diagnostic (the
//!      `validate_anchor_bundle_pull_addr` enforcement point).
//!   5. secrets hygiene: the served `OK <len>\n` header + bundle bytes
//!      never contain the raw token, and the response carries only the
//!      framed length — the daemon logs the token as a thumbprint only
//!      (enforcement in `daemon.rs`; the request-side proof here asserts
//!      the token never round-trips in the served bytes).
//!
//! All network + file I/O flows through the [`RemoteShellHost`] trait so
//! the bundle-pull probe is argv-only / base64-framed and never embeds
//! the token in a shell string. The bin emits a typed JSON report the
//! `validate_macos_anchor_bundle_pull` vm_lab stage consumes.

mod live_lab_bin_support;

use std::env;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use live_lab_bin_support as live_lab_support;
use live_lab_support::{
    LiveLabPlatform, Logger, REMOTE_RUSTYNET_BIN, RemoteShellHost, create_workspace,
    ensure_pinned_known_hosts_file, ensure_safe_token, git_head_commit, load_home_known_hosts_path,
    new_remote_shell_host, repo_root, require_command, seed_known_hosts, unix_now,
    verify_passwordless_sudo, write_file,
};
use serde_json::json;
use sha2::{Digest, Sha256};

const ANCHOR_BUNDLE_PULL_SUBSTAGES: &[(&str, &str)] = &[
    (
        "validate_macos_anchor_bundle_pull_loopback",
        "token-gated loopback bundle-pull returns the signed membership snapshot byte-for-byte",
    ),
    (
        "validate_macos_anchor_bundle_pull_token_gate",
        "wrong and short authority tokens are rejected fail-closed",
    ),
    (
        "validate_macos_anchor_bundle_pull_lan_refused",
        "non-loopback bundle-pull bind is refused without --anchor-bundle-pull-allow-lan",
    ),
    (
        "validate_macos_anchor_bundle_pull_secrets_hygiene",
        "served bytes never contain the raw token (thumbprint-only logging upstream)",
    ),
];

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let config = Config::parse(env::args().skip(1).collect())?;
    let git_commit = config
        .git_commit
        .clone()
        .or_else(|| env::var("RUSTYNET_EXPECTED_GIT_COMMIT").ok())
        .unwrap_or_else(|| {
            repo_root()
                .and_then(|root| git_head_commit(&root))
                .unwrap_or_else(|_| "unknown".to_owned())
        });

    let mut logger = Logger::new(&config.log_path)?;
    logger.line("[macos-anchor-live] starting macОS anchor bundle-pull validation harness")?;

    if config.dry_run {
        let report = render_report(&config, &git_commit, dry_run_subchecks(), None)?;
        write_file(&config.report_path, &report)?;
        logger.line(
            format!(
                "[macos-anchor-live] dry-run report written to {}",
                config.report_path.display()
            )
            .as_str(),
        )?;
        return Ok(());
    }

    for command in ["ssh", "ssh-keygen"] {
        require_command(command)?;
    }
    let identity = config
        .ssh_identity_file
        .as_ref()
        .ok_or_else(|| "--ssh-identity-file is required unless --dry-run is set".to_owned())?;
    validate_identity(identity)?;

    let pinned_known_hosts = match &config.pinned_known_hosts_file {
        Some(path) => path.clone(),
        None => load_home_known_hosts_path()?,
    };
    ensure_pinned_known_hosts_file(&pinned_known_hosts)?;

    let workspace = create_workspace("macos-anchor-live")?;
    let work_known_hosts = workspace.path().join("known_hosts");
    seed_known_hosts(&pinned_known_hosts, &work_known_hosts)?;

    // macOS uses passwordless sudo (no /etc/hosts hostname requirement).
    verify_passwordless_sudo(identity, &work_known_hosts, &config.anchor_host)?;

    let anchor_shell: Arc<dyn RemoteShellHost> = new_remote_shell_host(
        LiveLabPlatform::MacOs,
        identity.to_path_buf(),
        work_known_hosts.clone(),
        config.anchor_host.clone(),
    );

    let mut subchecks = Vec::new();

    let loopback = validate_bundle_pull_loopback(anchor_shell.as_ref(), &config)?;
    subchecks.push(Subcheck::pass(
        "validate_macos_anchor_bundle_pull_loopback",
        "loopback bundle-pull returned the membership snapshot byte-for-byte",
        json!({ "summary": loopback }),
    ));

    let token_gate = validate_token_gate(anchor_shell.as_ref(), &config)?;
    subchecks.push(Subcheck::pass(
        "validate_macos_anchor_bundle_pull_token_gate",
        "wrong and short authority tokens were rejected fail-closed",
        json!({ "summary": token_gate }),
    ));

    let lan_refused = validate_lan_bind_refused(anchor_shell.as_ref(), &config)?;
    subchecks.push(Subcheck::pass(
        "validate_macos_anchor_bundle_pull_lan_refused",
        "non-loopback bundle-pull bind was refused without --anchor-bundle-pull-allow-lan",
        json!({ "summary": lan_refused }),
    ));

    let hygiene = validate_secrets_hygiene(anchor_shell.as_ref(), &config)?;
    subchecks.push(Subcheck::pass(
        "validate_macos_anchor_bundle_pull_secrets_hygiene",
        "served bundle-pull bytes never contained the raw token",
        json!({ "summary": hygiene }),
    ));

    let report = render_report(&config, &git_commit, subchecks, None)?;
    write_file(&config.report_path, &report)?;
    logger.line(
        format!(
            "[macos-anchor-live] report written to {}",
            config.report_path.display()
        )
        .as_str(),
    )?;
    Ok(())
}

/// Control 1 + verify-before-serve: pull the bundle with a fresh
/// single-use pull token and assert the served body equals the on-disk
/// membership snapshot byte-for-byte (digest-checked).
fn validate_bundle_pull_loopback(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let _ = parse_addr(&config.anchor_bundle_pull_addr)?;
    let snapshot = shell
        .read_file(config.membership_snapshot_path.as_str())
        .map_err(|err| {
            format!(
                "read snapshot {} failed: {err}",
                config.membership_snapshot_path
            )
        })?;
    // One fresh mint per attempt: the listener accepts a pull token
    // exactly once, so an attempt that died in transport must re-mint.
    let (header, body) = pull_with_retry(shell, &config.anchor_bundle_pull_addr, &|| {
        mint_pull_request_line(shell, config)
    })?;
    if !header.starts_with(b"OK ") {
        // A hostile endpoint can echo the freshly minted pull token in
        // a refusal header; this error reaches the report JSON, so the
        // text carries only a redacted description, never the raw bytes.
        return Err(format!(
            "unexpected bundle-pull header: len={} thumbprint={}",
            header.len(),
            anchor_token_thumbprint(&header)
        ));
    }
    if body != snapshot {
        return Err(format!(
            "bundle-pull body ({} bytes) does not match snapshot ({} bytes) byte-for-byte",
            body.len(),
            snapshot.len()
        ));
    }
    let digest = sha256_hex(&snapshot);
    // The token is spent by the time this success summary is built, but
    // the header bytes are still endpoint-controlled (only the `OK `
    // prefix is gated), so the summary carries the redacted form. No
    // assertion needs the raw text (the digest pins the payload).
    Ok(format!(
        "bundle_digest={digest} bundle_bytes={} header_len={} header_thumbprint={}",
        body.len(),
        header.len(),
        anchor_token_thumbprint(&header)
    ))
}

/// Control 2 + 3: a wrong (valid-shape) token and a too-short token are
/// both rejected with `ERR unauthorized` / a non-OK header.
fn validate_token_gate(shell: &dyn RemoteShellHost, config: &Config) -> Result<String, String> {
    let _ = parse_addr(&config.anchor_bundle_pull_addr)?;
    // Wrong but well-shaped 32-byte token.
    let wrong: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n";
    let wrong_response = shell
        .tcp_send_recv(
            &config.anchor_bundle_pull_addr,
            wrong,
            Duration::from_secs(5),
        )
        .map_err(|err| format!("wrong-token probe failed: {err}"))?;
    let wrong_header = first_line_bytes(&wrong_response);
    if wrong_header != b"ERR unauthorized" {
        // A hostile endpoint saw the loopback's minted token earlier on
        // the wire and can plant it in ANY response header, including
        // this probe's refusal; the error reaches the report JSON, so
        // the text carries only a redacted description.
        return Err(format!(
            "wrong token was not rejected: len={} thumbprint={}",
            wrong_header.len(),
            anchor_token_thumbprint(wrong_header)
        ));
    }
    // Too-short token (< 32 bytes). The daemon refuses to serve.
    let short: &[u8] = b"tooshort\n";
    let short_response = shell
        .tcp_send_recv(
            &config.anchor_bundle_pull_addr,
            short,
            Duration::from_secs(5),
        )
        .map_err(|err| format!("short-token probe failed: {err}"))?;
    let short_header = first_line_bytes(&short_response);
    if short_header.starts_with(b"OK ") {
        // Same redaction rule as the wrong-token refusal above: the
        // only gate on this header is `!starts_with(OK )`, so its raw
        // bytes are attacker-chosen and must not reach the report.
        return Err(format!(
            "short token was unexpectedly served: len={} thumbprint={}",
            short_header.len(),
            anchor_token_thumbprint(short_header)
        ));
    }
    // `wrong_header` passed the exact-equality gate above, so it is the
    // constant `ERR unauthorized` and safe to echo verbatim;
    // `short_header` passed only the non-OK gate, so it stays redacted.
    Ok(format!(
        "wrong_token_rejected=true wrong_header={} short_token_rejected=true short_header_len={} short_header_thumbprint={}",
        String::from_utf8_lossy(wrong_header),
        short_header.len(),
        anchor_token_thumbprint(short_header)
    ))
}

/// Control 4: invoke `rustynetd daemon` with a non-loopback bundle-pull
/// addr and no `--anchor-bundle-pull-allow-lan`. `validate_daemon_config`
/// runs at the very start of `run_daemon`, BEFORE any socket / listener
/// bind or key-material preparation, and rejects a non-loopback addr via
/// the `validate_anchor_bundle_pull_addr` enforcement point. The process
/// therefore exits non-zero with the loopback-only diagnostic and never
/// mutates host state (it returns before the unix-socket bind).
///
/// The invocation mirrors the installed anchor plist's canonical flags
/// (so every other config check passes against the genesis-seeded
/// state) and changes ONLY the bind addr to the LAN probe addr — so the
/// first and only failure is the loopback-only rule. Runs argv-only via
/// the trait; the token path is referenced, not read, so no secret bytes
/// enter argv.
fn validate_lan_bind_refused(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let status = shell
        .run_argv(
            &[
                "rustynetd",
                "daemon",
                "--node-id",
                config.anchor_node_id.as_str(),
                "--node-role",
                "admin",
                "--backend",
                "macos-wireguard-userspace-shared",
                "--membership-snapshot",
                config.membership_snapshot_path.as_str(),
                "--anchor-bundle-pull-addr",
                config.lan_probe_addr.as_str(),
                "--anchor-bundle-pull-token-path",
                config.anchor_token_path.as_str(),
                "--anchor-bundle-pull-allow-lan",
                "false",
            ],
            &[],
            &[],
        )
        .map_err(|err| format!("LAN-bind probe run failed: {err}"))?;
    if status.is_success() {
        return Err(format!(
            "LAN bind {} was unexpectedly accepted without --anchor-bundle-pull-allow-lan",
            config.lan_probe_addr
        ));
    }
    let stderr = String::from_utf8_lossy(&status.stderr);
    let stdout = String::from_utf8_lossy(&status.stdout);
    let combined = format!("{stderr}{stdout}");
    if !combined.contains("loopback") {
        return Err(format!(
            "LAN bind rejection did not mention the loopback-only rule (exit={}): {combined}",
            status.code
        ));
    }
    Ok(format!(
        "lan_bind_refused=true probe_addr={} exit={}",
        config.lan_probe_addr, status.code
    ))
}

/// Control 5: re-pull with a fresh single-use pull token and assert
/// the served bytes (header + body) never contain the minted token.
/// A one-use token that round-trips through the served payload would
/// be replayable within its short validity window; this is the
/// request-side proof that the secret never round-trips.
fn validate_secrets_hygiene(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    // Every attempt presents a FRESHLY minted single-use token, exactly
    // like the loopback pull: a spent token must never be re-presented,
    // because once the listener has consumed it a lost reply would make
    // the retry serve only a refusal. Every minted line is recorded so
    // the leak scan covers each of them, and the subcheck fails unless
    // the final attempt was an actual successful serve — refusal bytes
    // would pass the leak scan trivially and prove nothing.
    let minted: std::cell::RefCell<Vec<Vec<u8>>> = std::cell::RefCell::new(Vec::new());
    let (header, body) = pull_with_retry(shell, &config.anchor_bundle_pull_addr, &|| {
        let token = mint_pull_request_line(shell, config)?;
        minted.borrow_mut().push(token.clone());
        Ok(token)
    })?;
    if !header.starts_with(b"OK ") {
        // Redact: the raw served header can carry anything a hostile
        // endpoint likes (including a token-shaped string), and this
        // text flows into the report JSON. Describe it by length and
        // the same thumbprint the summary already uses for tokens.
        return Err(format!(
            "secrets-hygiene scan had no successful serve to scan (unexpected bundle-pull header: len={} thumbprint={}); \
             refusal bytes cannot prove the token never round-trips",
            header.len(),
            anchor_token_thumbprint(&header)
        ));
    }
    let minted = minted.into_inner();
    for token in &minted {
        debug_assert!(token.last() == Some(&b'\n'));
        // Scan for the BARE token (the wire line is the bare token plus
        // the one `\n` the gate appends, so this covers both forms).
        let bare = &token[..token.len() - 1];
        if contains_subslice(&header, bare) {
            return Err("served bundle-pull header leaked the minted pull token".to_owned());
        }
        if contains_subslice(&body, bare) {
            return Err("served bundle-pull body leaked the minted pull token".to_owned());
        }
    }
    let thumbprint = minted
        .last()
        .map(|token| anchor_token_thumbprint(token))
        .unwrap_or_else(|| "none".to_owned());
    Ok(format!(
        "raw_token_in_served_bytes=false attempts_scanned={} token_thumbprint={thumbprint}",
        minted.len()
    ))
}

// ── helpers ──────────────────────────────────────────────────────────

/// Mint one single-use bundle-pull pull token ON the anchor and return
/// the request line (`<token>\n`). The anchor's own `rustynet anchor
/// mint-pull-token` verb runs there, with the anchor's clock and its
/// key file — the key never leaves the anchor for this flow. The
/// token's stdout is never put into an error text.
///
/// (The mint helper is copied verbatim from `live_linux_anchor_test.rs`
/// like the other Phase-29 helpers; macOS and Windows mint through the
/// same deployed CLI path, `REMOTE_RUSTYNET_BIN`.)
fn mint_pull_request_line(shell: &dyn RemoteShellHost, config: &Config) -> Result<Vec<u8>, String> {
    let argv = [
        REMOTE_RUSTYNET_BIN,
        "anchor",
        "mint-pull-token",
        "--key-path",
        config.anchor_token_path.as_str(),
    ];
    let status = shell
        .run_argv(&argv, &[], &[])
        .map_err(|err| format!("anchor mint-pull-token run_argv failed: {err}"))?;
    if !status.is_success() {
        return Err(format!(
            "anchor mint-pull-token exited {} (stderr: {})",
            status.code,
            String::from_utf8_lossy(&status.stderr).trim()
        ));
    }
    let token: Vec<u8> = status
        .stdout
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    bundle_pull_request_line_from_mint_stdout(&token)
}

/// Pure shape gate shared with the linux client: accept exactly
/// `v1.<32 hex>.<issued>.<expires>.<64 hex>` and return it with one
/// trailing `\n`. Anything else (the key itself, a usage text) is not
/// sent to the listener.
fn bundle_pull_request_line_from_mint_stdout(token: &[u8]) -> Result<Vec<u8>, String> {
    let lower_hex = |field: &[u8], len: usize| {
        field.len() == len
            && field
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    let unix_time =
        |field: &[u8]| (1..=20).contains(&field.len()) && field.iter().all(u8::is_ascii_digit);
    let fields: Vec<&[u8]> = token.split(|byte| *byte == b'.').collect();
    let well_formed = matches!(
        fields.as_slice(),
        [version, id, issued, expires, tag]
            if *version == b"v1"
                && lower_hex(id, 32)
                && unix_time(issued)
                && unix_time(expires)
                && lower_hex(tag, 64)
    );
    if !well_formed {
        return Err("anchor mint-pull-token did not print a v1 pull token".to_owned());
    }
    let mut line = token.to_vec();
    line.push(b'\n');
    Ok(line)
}

/// Probe the bundle-pull listener up to 3 times (2s between attempts) to
/// tolerate the daemon being briefly between restart cycles, then split
/// the response into header + body. Each attempt presents a freshly
/// minted pull token from `mint_request` (single-use tokens: a spent
/// token must never be retried).
fn pull_with_retry(
    shell: &dyn RemoteShellHost,
    addr: &str,
    mint_request: &dyn Fn() -> Result<Vec<u8>, String>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let max_attempts = 3u32;
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let request = mint_request()?;
        let response = shell
            .tcp_send_recv(addr, &request, Duration::from_secs(5))
            .map_err(|err| format!("bundle-pull tcp probe failed: {err}"))?;
        match split_response(&response) {
            Ok((header, body)) => return Ok((header.to_vec(), body.to_vec())),
            Err(err) => {
                if attempt >= max_attempts {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

fn split_response(response: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if response.is_empty() {
        return Err("bundle-pull response was empty".to_owned());
    }
    let header = first_line_bytes(response);
    let body = if response.len() > header.len() {
        let mut start = header.len();
        if start < response.len() && response[start] == b'\r' {
            start += 1;
        }
        if start < response.len() && response[start] == b'\n' {
            start += 1;
        }
        &response[start..]
    } else {
        &[][..]
    };
    Ok((header, body))
}

fn first_line_bytes(bytes: &[u8]) -> &[u8] {
    if let Some(idx) = bytes.iter().position(|b| *b == b'\n') {
        let end = if idx > 0 && bytes[idx - 1] == b'\r' {
            idx - 1
        } else {
            idx
        };
        &bytes[..end]
    } else {
        bytes
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn anchor_token_thumbprint(token: &[u8]) -> String {
    sha256_hex(token)[..16].to_owned()
}

fn dry_run_subchecks() -> Vec<Subcheck> {
    ANCHOR_BUNDLE_PULL_SUBSTAGES
        .iter()
        .map(|(name, detail)| Subcheck::skipped(name, detail))
        .collect()
}

fn render_report(
    config: &Config,
    git_commit: &str,
    subchecks: Vec<Subcheck>,
    note: Option<&str>,
) -> Result<String, String> {
    let status = if subchecks.iter().any(|check| check.status == "fail") {
        "fail"
    } else {
        "pass"
    };
    let checks = subchecks
        .into_iter()
        .map(|check| {
            json!({
                "name": check.name,
                "status": check.status,
                "detail": check.detail,
                "evidence": check.evidence,
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_string_pretty(&json!({
        "schema_version": 1,
        "stage": "live_macos_anchor_bundle_pull",
        "status": status,
        "dry_run": config.dry_run,
        "generated_at_unix": unix_now(),
        "git_commit": git_commit,
        "platform": "macos",
        "anchor_host": config.anchor_host,
        "anchor_node_id": config.anchor_node_id,
        "anchor_bundle_pull_addr": config.anchor_bundle_pull_addr,
        "lan_probe_addr": config.lan_probe_addr,
        "anchor_token_path": config.anchor_token_path,
        "membership_snapshot_path": config.membership_snapshot_path,
        "subchecks": checks,
        "note": note,
    }))
    .map_err(|err| format!("serialize macОS anchor bundle-pull report failed: {err}"))
}

fn validate_identity(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|err| format!("identity file {} is not readable: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("identity file {} is not a file", path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct Subcheck {
    name: String,
    status: String,
    detail: String,
    evidence: serde_json::Value,
}

impl Subcheck {
    fn pass(name: &str, detail: &str, evidence: serde_json::Value) -> Self {
        Self {
            name: name.to_owned(),
            status: "pass".to_owned(),
            detail: detail.to_owned(),
            evidence,
        }
    }

    fn skipped(name: &str, detail: &str) -> Self {
        Self {
            name: name.to_owned(),
            status: "skipped".to_owned(),
            detail: detail.to_owned(),
            evidence: json!({}),
        }
    }
}

#[derive(Debug, Clone)]
struct Config {
    anchor_host: String,
    anchor_node_id: String,
    anchor_bundle_pull_addr: String,
    lan_probe_addr: String,
    anchor_token_path: String,
    membership_snapshot_path: String,
    ssh_identity_file: Option<PathBuf>,
    pinned_known_hosts_file: Option<PathBuf>,
    report_path: PathBuf,
    log_path: PathBuf,
    git_commit: Option<String>,
    dry_run: bool,
}

impl Config {
    fn parse(args: Vec<String>) -> Result<Self, String> {
        let mut config = Self {
            anchor_host: "admin@192.168.64.10".to_owned(),
            anchor_node_id: "macos-anchor-1".to_owned(),
            anchor_bundle_pull_addr: "127.0.0.1:51822".to_owned(),
            lan_probe_addr: "0.0.0.0:51822".to_owned(),
            anchor_token_path: "/usr/local/var/rustynet/anchor-bundle-pull.token".to_owned(),
            membership_snapshot_path: "/usr/local/var/rustynet/membership/membership.snapshot"
                .to_owned(),
            ssh_identity_file: None,
            pinned_known_hosts_file: None,
            report_path: PathBuf::from(
                "artifacts/phase10/live_macos_anchor_bundle_pull_report.json",
            ),
            log_path: PathBuf::from("artifacts/phase10/live_macos_anchor_bundle_pull.log"),
            git_commit: None,
            dry_run: false,
        };

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--anchor-host" => config.anchor_host = next_value(&mut iter, &arg)?,
                "--anchor-node-id" => config.anchor_node_id = next_value(&mut iter, &arg)?,
                "--anchor-bundle-pull-addr" => {
                    config.anchor_bundle_pull_addr = next_value(&mut iter, &arg)?
                }
                "--lan-probe-addr" => config.lan_probe_addr = next_value(&mut iter, &arg)?,
                "--anchor-token-path" => config.anchor_token_path = next_value(&mut iter, &arg)?,
                "--membership-snapshot-path" => {
                    config.membership_snapshot_path = next_value(&mut iter, &arg)?
                }
                "--ssh-identity-file" => {
                    config.ssh_identity_file = Some(PathBuf::from(next_value(&mut iter, &arg)?))
                }
                "--known-hosts" => {
                    config.pinned_known_hosts_file =
                        Some(PathBuf::from(next_value(&mut iter, &arg)?))
                }
                "--report-path" => config.report_path = PathBuf::from(next_value(&mut iter, &arg)?),
                "--log-path" => config.log_path = PathBuf::from(next_value(&mut iter, &arg)?),
                "--git-commit" => config.git_commit = Some(next_value(&mut iter, &arg)?),
                "--dry-run" => config.dry_run = true,
                "--help" | "-h" => return Err(usage()),
                other => return Err(format!("unknown argument: {other}\n{}", usage())),
            }
        }

        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        ensure_safe_token("anchor host", &self.anchor_host)?;
        ensure_safe_token("anchor node id", &self.anchor_node_id)?;
        ensure_safe_token("anchor bundle-pull addr", &self.anchor_bundle_pull_addr)?;
        ensure_safe_token("lan probe addr", &self.lan_probe_addr)?;
        parse_addr(&self.anchor_bundle_pull_addr)?;
        let lan = parse_addr(&self.lan_probe_addr)?;
        // Defence-in-depth: the LAN-probe addr MUST be non-loopback so
        // the refusal assertion is meaningful. A loopback probe addr
        // would always be accepted and silently pass the test.
        if lan.host == "127.0.0.1" || lan.host == "::1" || lan.host == "localhost" {
            return Err(
                "--lan-probe-addr must be a non-loopback address so the refusal proof is meaningful"
                    .to_owned(),
            );
        }
        if !self.anchor_token_path.starts_with('/') {
            return Err("--anchor-token-path must be absolute".to_owned());
        }
        if !self.membership_snapshot_path.starts_with('/') {
            return Err("--membership-snapshot-path must be absolute".to_owned());
        }
        if !self.dry_run && self.ssh_identity_file.is_none() {
            return Err("--ssh-identity-file is required unless --dry-run is set".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAddr {
    host: String,
    port: String,
}

fn parse_addr(value: &str) -> Result<ParsedAddr, String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "bundle-pull addr must be host:port".to_owned())?;
    if host.is_empty()
        || port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
    {
        return Err("bundle-pull addr must be host:port".to_owned());
    }
    Ok(ParsedAddr {
        host: host.to_owned(),
        port: port.to_owned(),
    })
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing required value for {flag}"))
}

fn usage() -> String {
    "usage: live_macos_anchor_test --ssh-identity-file <path> [options]\n\noptions:\n  --anchor-host <user@host>\n  --anchor-node-id <id>\n  --anchor-bundle-pull-addr <host:port>\n  --lan-probe-addr <host:port>\n  --anchor-token-path <path>\n  --membership-snapshot-path <path>\n  --known-hosts <path>\n  --report-path <path>\n  --log-path <path>\n  --git-commit <sha>\n  --dry-run".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use live_lab_support::RemoteExitStatus;
    use live_lab_support::testing::MockShellHost;

    fn base_config() -> Config {
        Config::parse(vec!["--dry-run".to_owned()]).expect("dry-run config parses")
    }

    #[test]
    fn parse_dry_run_does_not_require_identity() {
        let cfg = base_config();
        assert!(cfg.dry_run);
        assert_eq!(cfg.anchor_node_id, "macos-anchor-1");
        assert_eq!(cfg.anchor_bundle_pull_addr, "127.0.0.1:51822");
        assert_eq!(cfg.lan_probe_addr, "0.0.0.0:51822");
    }

    #[test]
    fn parse_rejects_missing_identity_without_dry_run() {
        let err = Config::parse(Vec::new()).expect_err("identity required");
        assert!(err.contains("--ssh-identity-file"));
    }

    #[test]
    fn parse_rejects_loopback_lan_probe_addr() {
        let err = Config::parse(vec![
            "--dry-run".to_owned(),
            "--lan-probe-addr".to_owned(),
            "127.0.0.1:51822".to_owned(),
        ])
        .expect_err("loopback lan probe addr must be rejected");
        assert!(err.contains("non-loopback"), "unexpected error: {err}");
    }

    #[test]
    fn dry_run_report_lists_all_substages() {
        let cfg = base_config();
        let report = render_report(&cfg, "abc123", dry_run_subchecks(), None).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(parsed["stage"], "live_macos_anchor_bundle_pull");
        assert_eq!(parsed["platform"], "macos");
        assert_eq!(parsed["status"], "pass");
        let names = parsed["subchecks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![
                "validate_macos_anchor_bundle_pull_loopback",
                "validate_macos_anchor_bundle_pull_token_gate",
                "validate_macos_anchor_bundle_pull_lan_refused",
                "validate_macos_anchor_bundle_pull_secrets_hygiene",
            ]
        );
    }

    fn ok_status(stdout: &[u8]) -> RemoteExitStatus {
        RemoteExitStatus {
            code: 0,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        }
    }

    fn fail_status(stderr: &[u8]) -> RemoteExitStatus {
        RemoteExitStatus {
            code: 1,
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
        }
    }

    fn programmed_host(token: &[u8], snapshot: &[u8]) -> (MockShellHost, Config) {
        let mut cfg = base_config();
        cfg.dry_run = false;
        let host = MockShellHost::new();
        host.write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        host.write_file(cfg.membership_snapshot_path.as_str(), snapshot, 0o600)
            .unwrap();
        (host, cfg)
    }

    /// A well-shaped single-use pull token (matches the `v1.<32 hex>.
    /// <issued>.<expires>.<64 hex>` grammar the listener verifies).
    const SAMPLE_PULL_TOKEN: &str = "v1.abababababababababababababababab.1800000000.1800000060.cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    /// Program the mock's `rustynet anchor mint-pull-token --key-path`
    /// run to print `token` (the macOS bundle-pull helpers mint on the
    /// anchor before every pull).
    fn program_mint(host: &MockShellHost, cfg: &Config, token: &[u8]) {
        host.program_run_response(
            &[
                REMOTE_RUSTYNET_BIN,
                "anchor",
                "mint-pull-token",
                "--key-path",
                cfg.anchor_token_path.as_str(),
            ],
            ok_status(token),
        );
    }

    fn sample_request_line() -> Vec<u8> {
        format!("{SAMPLE_PULL_TOKEN}\n").into_bytes()
    }

    #[test]
    fn loopback_pull_matches_snapshot_byte_for_byte() {
        let snapshot = b"\x00\x01SIGNED-MEMBERSHIP-SNAPSHOT-BYTES\xff".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);

        let summary = validate_bundle_pull_loopback(&host, &cfg).expect("loopback pull passes");
        assert!(
            summary.contains(&sha256_hex(&snapshot)),
            "summary: {summary}"
        );
        // The wire payload is exactly the minted token line — not the
        // key material.
        let tcp_log = host.tcp_log();
        assert_eq!(tcp_log.len(), 1);
        assert_eq!(tcp_log[0].payload, sample_request_line());
        let run_log = host.run_log();
        assert!(
            run_log
                .iter()
                .any(|inv| inv.argv.contains(&"mint-pull-token".to_string()))
        );
    }

    #[test]
    fn loopback_pull_mints_again_on_retry() {
        let snapshot = b"SNAPSHOT".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        // First probe answers empty (listener not ready) → retry; the
        // retried attempt must present a freshly minted token.
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, Vec::new());
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());

        let summary = validate_bundle_pull_loopback(&host, &cfg).expect("retry passes");
        assert!(
            summary.contains(&sha256_hex(&snapshot)),
            "summary: {summary}"
        );
        let mint_count = host
            .run_log()
            .iter()
            .filter(|inv| inv.argv.contains(&"mint-pull-token".to_string()))
            .count();
        assert_eq!(mint_count, 2, "one mint per attempt");
        assert_eq!(host.tcp_log().len(), 2);
    }

    #[test]
    fn loopback_pull_fails_on_body_mismatch() {
        let snapshot = b"REAL-SNAPSHOT".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = b"OK 7\n".to_vec();
        framed.extend_from_slice(b"TAMPERD"); // 7 bytes, wrong content
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);

        let err =
            validate_bundle_pull_loopback(&host, &cfg).expect_err("body mismatch must fail closed");
        assert!(err.contains("byte-for-byte"), "unexpected error: {err}");
    }

    #[test]
    fn mint_pull_request_line_rejects_non_token_stdout() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("the raw authority key itself", b"a".repeat(64)),
            (
                "a CLI usage text",
                b"usage: rustynet anchor <verb> [flags]".to_vec(),
            ),
            ("empty stdout", Vec::new()),
            (
                "uppercase hex tag",
                format!(
                    "v1.{}.1800000000.1800000060.{}",
                    "a".repeat(32),
                    "C".repeat(64)
                )
                .into_bytes(),
            ),
            (
                "an unknown token version",
                format!(
                    "v2.{}.1800000000.1800000060.{}",
                    "a".repeat(32),
                    "c".repeat(64)
                )
                .into_bytes(),
            ),
            (
                "a non-numeric issued time",
                format!("v1.{}.issued.1800000060.{}", "a".repeat(32), "c".repeat(64)).into_bytes(),
            ),
        ];
        for (what, stdout) in cases {
            let err = bundle_pull_request_line_from_mint_stdout(&stdout).expect_err(what);
            assert!(
                err.contains("did not print a v1 pull token"),
                "{what}: got {err}"
            );
        }
        let line = bundle_pull_request_line_from_mint_stdout(SAMPLE_PULL_TOKEN.as_bytes())
            .expect("sample token accepted");
        assert_eq!(line, sample_request_line());
    }

    #[test]
    fn token_gate_rejects_wrong_and_short_tokens() {
        let token = b"0123456789abcdef0123456789abcdef".to_vec();
        let snapshot = b"snap".to_vec();
        let (host, cfg) = programmed_host(&token, &snapshot);
        // Both the wrong-token and short-token probes hit the same addr;
        // queue ERR responses for each.
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"ERR unauthorized\n".to_vec());
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"ERR unauthorized\n".to_vec());

        let summary = validate_token_gate(&host, &cfg).expect("token gate passes");
        assert!(summary.contains("wrong_token_rejected=true"));
        assert!(summary.contains("short_token_rejected=true"));
    }

    #[test]
    fn token_gate_fails_if_wrong_token_served() {
        let token = b"0123456789abcdef0123456789abcdef".to_vec();
        let snapshot = b"snap".to_vec();
        let (host, cfg) = programmed_host(&token, &snapshot);
        // Wrong token erroneously served an OK header → must fail.
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"OK 4\nsnap".to_vec());
        let err =
            validate_token_gate(&host, &cfg).expect_err("served wrong token must fail closed");
        assert!(err.contains("not rejected"), "unexpected error: {err}");
    }

    #[test]
    fn lan_bind_refusal_passes_when_daemon_exits_nonzero_with_loopback_diagnostic() {
        let token = b"0123456789abcdef0123456789abcdef".to_vec();
        let snapshot = b"snap".to_vec();
        let (host, cfg) = programmed_host(&token, &snapshot);
        host.program_default_run_response(fail_status(
            b"anchor bundle-pull listener must bind loopback only; set --anchor-bundle-pull-allow-lan to permit LAN bind",
        ));
        let summary = validate_lan_bind_refused(&host, &cfg).expect("lan refusal passes");
        assert!(
            summary.contains("lan_bind_refused=true"),
            "summary: {summary}"
        );
    }

    #[test]
    fn lan_bind_refusal_fails_if_daemon_accepts_lan_bind() {
        let token = b"0123456789abcdef0123456789abcdef".to_vec();
        let snapshot = b"snap".to_vec();
        let (host, cfg) = programmed_host(&token, &snapshot);
        host.program_default_run_response(ok_status(b"config ok"));
        let err =
            validate_lan_bind_refused(&host, &cfg).expect_err("accepted LAN bind must fail closed");
        assert!(
            err.contains("unexpectedly accepted"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn secrets_hygiene_passes_when_token_absent_from_served_bytes() {
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let summary = validate_secrets_hygiene(&host, &cfg).expect("hygiene passes");
        assert!(summary.contains("raw_token_in_served_bytes=false"));
        assert!(summary.contains(&anchor_token_thumbprint(&sample_request_line())));
    }

    #[test]
    fn secrets_hygiene_fails_if_served_body_leaks_token() {
        // Pathological server that echoes the minted token into the body.
        let mut snapshot = b"LEAK:".to_vec();
        snapshot.extend_from_slice(SAMPLE_PULL_TOKEN.as_bytes());
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let err = validate_secrets_hygiene(&host, &cfg)
            .expect_err("minted token leak in body must fail closed");
        assert!(
            err.contains("leaked the minted pull token"),
            "unexpected error: {err}"
        );
    }

    /// Grammar-valid mint tokens (the shape gate enforces
    /// `v1.<32 lower hex>.<issued>.<expires>.<64 lower hex>`), distinct
    /// so a stale/cached token can never satisfy the fresh-mint assert.
    const SPENT_MINT_TOKEN: &str = "v1.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.1800000000.1800000060.dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const FRESH_MINT_TOKEN: &str = "v1.ffffffffffffffffffffffffffffffff.1800000000.1800000060.cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn secrets_hygiene_mints_fresh_per_attempt_and_fails_without_ok_serve() {
        // First pull returns nothing (forces a retry); the retry serves an
        // ERR refusal because the FIRST token was already spent. The scan
        // must mint a fresh token per attempt (never re-present the spent
        // one) and must fail: refusal bytes pass the leak scan trivially,
        // so a refusal verdict cannot prove the token never round-trips.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SPENT_MINT_TOKEN.as_bytes());
        program_mint(&host, &cfg, FRESH_MINT_TOKEN.as_bytes());
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, Vec::new());
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"ERR unauthorized\n".to_vec());
        let err = validate_secrets_hygiene(&host, &cfg)
            .expect_err("a refusal verdict must not be reported as a proven-hygienic serve");
        assert!(
            err.contains("no successful serve"),
            "unexpected error: {err}"
        );
        let mint_count = host
            .run_log()
            .iter()
            .filter(|run| run.argv.contains(&"mint-pull-token".to_owned()))
            .count();
        assert_eq!(mint_count, 2, "each attempt must mint its own fresh token");
    }

    #[test]
    fn secrets_hygiene_scans_the_success_after_a_retry() {
        // First pull returns nothing (forces a retry); the retry succeeds.
        // The scan must cover BOTH minted tokens and report how many
        // attempts it scanned, thumbprinting the last one.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SPENT_MINT_TOKEN.as_bytes());
        program_mint(&host, &cfg, FRESH_MINT_TOKEN.as_bytes());
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, Vec::new());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let summary = validate_secrets_hygiene(&host, &cfg).expect("hygiene passes");
        assert!(summary.contains("raw_token_in_served_bytes=false"));
        assert!(summary.contains("attempts_scanned=2"), "summary: {summary}");
        assert!(
            summary.contains(&anchor_token_thumbprint(
                &format!("{FRESH_MINT_TOKEN}\n").into_bytes()
            )),
            "summary must thumbprint the LAST minted token: {summary}"
        );
        let mint_count = host
            .run_log()
            .iter()
            .filter(|run| run.argv.contains(&"mint-pull-token".to_owned()))
            .count();
        assert_eq!(mint_count, 2, "each attempt must mint its own fresh token");
    }

    #[test]
    fn secrets_hygiene_scans_every_minted_token_not_just_the_last() {
        // Attempt 1 mints a token the listener consumes/loses (empty
        // reply — that token is spent and never retried); attempt 2 is
        // served with an OK header whose BODY echoes attempt 1's token.
        // The leak scan covers EVERY minted token, so a success whose
        // payload carries an EARLIER attempt's token must still fail
        // closed: a scan limited to the last minted token would call
        // this hygienic.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SPENT_MINT_TOKEN.as_bytes());
        program_mint(&host, &cfg, FRESH_MINT_TOKEN.as_bytes());
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, Vec::new());
        let mut body = b"LEAKED-EARLIER-ATTEMPT-TOKEN:".to_vec();
        body.extend_from_slice(SPENT_MINT_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", body.len()).into_bytes();
        framed.extend_from_slice(&body);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let err = validate_secrets_hygiene(&host, &cfg).expect_err(
            "the served body echoed attempt 1's token: the scan covers every minted token",
        );
        assert!(
            err.contains("leaked the minted pull token"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn secrets_hygiene_scans_the_ok_header_of_the_success_too() {
        // Attempt 1's token goes spent (empty reply forces the retry);
        // the OK header of attempt 2's serve echoes attempt 1's token
        // (the body is clean): the header scan must run, so the subcheck
        // must fail closed even though the verdict line says OK.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SPENT_MINT_TOKEN.as_bytes());
        program_mint(&host, &cfg, FRESH_MINT_TOKEN.as_bytes());
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, Vec::new());
        let mut framed = format!("OK {} {}\n", snapshot.len(), SPENT_MINT_TOKEN).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let err = validate_secrets_hygiene(&host, &cfg)
            .expect_err("the OK header echoed attempt 1's token: the header scan must run");
        assert!(
            err.contains("header leaked the minted pull token"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn secrets_hygiene_fails_closed_when_a_mint_fails() {
        // A mint that FAILS inside the subcheck must abort it with the
        // mint error (`?`), never present an empty or stale request line
        // and scan whatever the listener then serves: even with a clean
        // OK serve queued behind it, the failed mint is the verdict.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        host.program_default_run_response(fail_status(b"key file missing"));
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let err = validate_secrets_hygiene(&host, &cfg)
            .expect_err("a failed mint must abort the subcheck");
        assert!(
            err.contains("mint-pull-token exited"),
            "unexpected error: {err}"
        );
        assert!(
            host.tcp_log().is_empty(),
            "the subcheck must stop before any pull attempt: {:?}",
            host.tcp_log()
        );
    }

    #[test]
    fn secrets_hygiene_refusal_error_redacts_the_served_header() {
        // A hostile endpoint can put a token-shaped string into its
        // refusal header; the OK-header gate's error flows into the
        // report JSON, so the error text must carry only the redacted
        // description (length + thumbprint), never the raw bytes.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let refusal = format!("ERR serve {}\n", SAMPLE_PULL_TOKEN).into_bytes();
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, refusal);
        let err = validate_secrets_hygiene(&host, &cfg)
            .expect_err("a refusal verdict must fail the subcheck");
        assert!(
            err.contains("no successful serve"),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error text must not carry the raw served header: {err}"
        );
    }

    #[test]
    fn loopback_pull_fails_on_same_length_body_flip() {
        // A body of the SAME LENGTH as the snapshot but with one flipped
        // byte must still fail: the comparison is byte-for-byte, not a
        // length-only (or fuzzy) equality. The earlier mismatch test used
        // a differently-sized body, which a length-only mutant survives.
        let snapshot = b"REAL-SNAPSHOT".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(b"REAL-SNAPSHPT");
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let err = validate_bundle_pull_loopback(&host, &cfg)
            .expect_err("a one-byte flip in an equal-length body must fail");
        assert!(err.contains("byte-for-byte"), "unexpected error: {err}");
    }

    #[test]
    fn loopback_pull_rejects_non_ok_header() {
        // Any header that is not exactly `OK <len>` must be refused: an
        // ERR verdict, an empty header, and lookalike success headers
        // (different verb, different case) must all fail closed. The
        // OKAY/ok cases carry a byte-perfect body so ONLY the header
        // check can refuse them — dropping the check returns Ok.
        let snapshot = b"REAL-SNAPSHOT".to_vec();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("ERR verdict", b"ERR unauthorized\n".to_vec()),
            ("empty header", b"\n".to_vec()),
            (
                "OKAY verb",
                [b"OKAY 13\n".to_vec(), snapshot.clone()].concat(),
            ),
            (
                "lowercase ok",
                [b"ok 13\n".to_vec(), snapshot.clone()].concat(),
            ),
        ];
        for (label, response) in cases {
            let (host, cfg) = programmed_host(b"unused-key", &snapshot);
            program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
            host.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);
            let err = validate_bundle_pull_loopback(&host, &cfg)
                .expect_err("{label}: a non-OK header must be refused, not accepted");
            assert!(
                err.contains("unexpected bundle-pull header"),
                "{label}: unexpected error: {err}"
            );
        }
    }

    #[test]
    fn loopback_pull_refusal_header_redacts_token_shaped_bytes() {
        // A hostile endpoint on the loopback path can echo the freshly
        // minted, not-yet-consumed pull token in a refusal header; the
        // OK-gate error flows into the report JSON, so it must carry
        // only the redacted description (exact length + thumbprint of
        // the served header), never the raw bytes.
        let snapshot = b"REAL-SNAPSHOT".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let refusal_header = format!("ERR serve {SAMPLE_PULL_TOKEN}");
        host.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("{refusal_header}\n").into_bytes(),
        );
        let err = validate_bundle_pull_loopback(&host, &cfg)
            .expect_err("a token-echoing refusal must be refused");
        assert!(
            err.contains("unexpected bundle-pull header"),
            "unexpected error: {err}"
        );
        assert!(
            err.contains(&format!(
                "len={} thumbprint={}",
                refusal_header.len(),
                anchor_token_thumbprint(refusal_header.as_bytes())
            )),
            "error must carry the exact redacted description: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error text must not carry the token-echoing served header: {err}"
        );
    }

    #[test]
    fn loopback_pull_success_summary_redacts_the_header() {
        // Even on a successful serve the header bytes are endpoint-
        // controlled (only the `OK ` prefix is gated), so the summary
        // reports the redacted form; the digest still pins the payload.
        let snapshot = b"REAL-SNAPSHOT".to_vec();
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        program_mint(&host, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut framed = format!("OK {}\n", snapshot.len()).into_bytes();
        framed.extend_from_slice(&snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, framed);
        let summary = validate_bundle_pull_loopback(&host, &cfg).expect("loopback pull passes");
        assert!(
            summary.contains(&format!(
                "header_len={} header_thumbprint={}",
                format!("OK {}", snapshot.len()).len(),
                anchor_token_thumbprint(format!("OK {}", snapshot.len()).as_bytes())
            )),
            "summary must carry the redacted header description: {summary}"
        );
        assert!(!summary.contains("header=OK"), "got: {summary}");
    }

    #[test]
    fn token_gate_probes_redact_token_shaped_header_bytes() {
        // The token-gate probes are fabricated constants, but the
        // RESPONSE headers are endpoint-controlled: a hostile endpoint
        // that saw the loopback's minted token earlier on the wire can
        // plant it in any probe reply. Every probe path that reaches
        // the report must therefore carry only the redacted form.
        let snapshot = b"SIGNED-SNAPSHOT-NO-TOKEN".to_vec();
        // Case 1: the wrong-token probe is "not rejected" by a header
        // that echoes the minted token -> Err must redact.
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        let wrong_echo = format!("ERR serve {SAMPLE_PULL_TOKEN}");
        host.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("{wrong_echo}\n").into_bytes(),
        );
        let err = validate_token_gate(&host, &cfg)
            .expect_err("a wrong-token acceptance must fail the subcheck");
        assert!(
            err.contains("wrong token was not rejected")
                && err.contains(&format!(
                    "len={} thumbprint={}",
                    wrong_echo.len(),
                    anchor_token_thumbprint(wrong_echo.as_bytes())
                )),
            "error must carry the exact redacted description: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error must not carry the echoed token: {err}"
        );
        // Case 2: the short-token probe is "unexpectedly served" by an
        // OK header that echoes the minted token -> Err must redact.
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"ERR unauthorized\n".to_vec());
        let served_echo = format!("OK serve {SAMPLE_PULL_TOKEN}");
        host.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("{served_echo}\n").into_bytes(),
        );
        let err = validate_token_gate(&host, &cfg)
            .expect_err("a short-token serve must fail the subcheck");
        assert!(
            err.contains("short token was unexpectedly served")
                && err.contains(&format!(
                    "len={} thumbprint={}",
                    served_echo.len(),
                    anchor_token_thumbprint(served_echo.as_bytes())
                )),
            "error must carry the exact redacted description: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error must not carry the echoed token: {err}"
        );
        // Case 3: both gates pass, but the short-token header is still
        // arbitrary non-OK bytes -> the summary redacts it while the
        // equality-gated wrong_header stays verbatim.
        let (host, cfg) = programmed_host(b"unused-key", &snapshot);
        host.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"ERR unauthorized\n".to_vec());
        let short_echo = format!("ERR serve {SAMPLE_PULL_TOKEN}");
        host.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("{short_echo}\n").into_bytes(),
        );
        let summary = validate_token_gate(&host, &cfg).expect("both probes rejected");
        assert!(
            summary.contains("wrong_header=ERR unauthorized"),
            "the equality-gated constant header stays verbatim: {summary}"
        );
        assert!(
            summary.contains(&format!(
                "short_header_len={} short_header_thumbprint={}",
                short_echo.len(),
                anchor_token_thumbprint(short_echo.as_bytes())
            )),
            "summary must carry the redacted short_header: {summary}"
        );
        assert!(
            !summary.contains(SAMPLE_PULL_TOKEN),
            "summary must not carry the echoed token: {summary}"
        );
    }

    #[test]
    fn mint_pull_request_line_refuses_failing_run_even_with_token_stdout() {
        // A failing mint run whose stdout HAPPENS to carry a well-formed
        // token (e.g. a backend that logs the token before dying) must
        // still be refused: a non-zero exit is an error naming the mint
        // (`mint-pull-token exited`), and the error text must not carry
        // the token bytes. (The check's ORDER relative to the shape gate
        // is NOT pinned here: this stdout is well-formed, so a mutant
        // that runs the shape gate first still reaches the exit check
        // and produces the same refusal.)
        let (host, cfg) = programmed_host(b"unused-key", b"snap");
        host.program_run_response(
            &[
                REMOTE_RUSTYNET_BIN,
                "anchor",
                "mint-pull-token",
                "--key-path",
                cfg.anchor_token_path.as_str(),
            ],
            RemoteExitStatus {
                code: 3,
                stdout: SAMPLE_PULL_TOKEN.as_bytes().to_vec(),
                stderr: b"backend hsm busy".to_vec(),
            },
        );
        let err = mint_pull_request_line(&host, &cfg)
            .expect_err("a non-zero mint exit must refuse even with token stdout");
        assert!(
            err.contains("mint-pull-token exited"),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error must not carry the minted token: {err}"
        );
    }

    #[test]
    fn contains_subslice_finds_embedded_token() {
        assert!(contains_subslice(b"abcTOKENdef", b"TOKEN"));
        assert!(!contains_subslice(b"abcdef", b"TOKEN"));
        assert!(!contains_subslice(b"short", b"longneedle"));
    }

    #[test]
    fn split_response_separates_header_and_body() {
        let (header, body) = split_response(b"OK 5\nhello").unwrap();
        assert_eq!(header, b"OK 5");
        assert_eq!(body, b"hello");
        assert!(split_response(b"").is_err());
    }
}
