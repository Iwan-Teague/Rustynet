//! RN-30 pinning gate: the pinned toolchain must stay consistent across the
//! three places in the repo that name it.
//!
//! `documents/operations/active/SecurityReview_2026-05-24.md` RN-30 (ledger
//! line 198): "Toolchain mismatch: `rust-toolchain.toml` 1.88 vs CI 1.85 —
//! single source of truth; honor `rust-toolchain.toml` in CI". The divergence
//! was fixed in code (hub `SECURITY-STATUS.md` RN-30 row; READ
//! `rust-toolchain.toml:2`, READ
//! `crates/rustynet-cli/src/bin/bootstrap_ci_tools.rs:19`, READ
//! `.github/workflows/cross-platform-ci.yml:464-465`), but
//! nothing FAILED the next time the three drifted apart. This module pins the
//! agreement as a `cargo test` gate, following the workspace-sweep pattern of
//! `secret_log_audit.rs` (the deprecated-crypto-imports gate): a pure scanner
//! plus a real-tree sweep test and fixture self-tests.
//!
//! Scope is RN-30's contract plus the D5 toolchain-audit extensions (a driver
//! decision: no owner ruling is recorded for them) documented
//! at the bottom of this doc. The three sources:
//!
//! 1. `rust-toolchain.toml` `channel` — the source of truth,
//! 2. `crates/rustynet-cli/src/bin/bootstrap_ci_tools.rs`
//!    `DEFAULT_SECURITY_TOOLCHAIN`,
//! 3. `.github/workflows/cross-platform-ci.yml`: every line-leading
//!    `rustup toolchain install <v>` / `rustup default <v>` version token.
//!
//! All three must exist, parse, and agree exactly; the workflow must pin at
//! least once and must not carry a second, divergent version (the removed
//! 1.85.0 back-compat leg must stay removed).
//!
//! Known blind spot (documented, not a false positive of an existing check):
//! a workflow that pins a toolchain through a setup action (e.g.
//! `dtolnay/rust-toolchain@...`) or a non-line-leading `rustup` call is
//! invisible to this scanner. Today `cross-platform-ci.yml` pins with
//! line-leading `rustup` invocations only (measured at the time of writing),
//! so the rule covers what is actually there.
//!
//! # D5 toolchain-audit extension (2026-11-25, driver decision): floating channels and toolchain tokens
//!
//! Two extensions, neither weakening the rules above:
//!
//! 1. `FLOATING_CHANNEL` — the channel of `rust-toolchain.toml`,
//!    `DEFAULT_SECURITY_TOOLCHAIN` and every workflow `rustup` pin must be an
//!    exact `MAJOR.MINOR.PATCH` version (three dot-separated all-digit
//!    components). `stable`, `beta`, `nightly`, `nightly-2026-01-01`,
//!    `latest` and `1.88` are FLOATING and are flagged even when all three
//!    files agree on them (agreement on a moving target pins nothing).
//!    `channel_is_shell_safe` is kept: shell-safety and exactness are
//!    different properties.
//! 2. `TOOLCHAIN_TOKEN_MISMATCH` / `FLOATING_TOOLCHAIN_TOKEN` — a token scan
//!    over every `.github/workflows/*.yml`, `scripts/ci/*.sh`,
//!    `scripts/dev/*.sh` and `scripts/bootstrap/linux/*.sh` (directories
//!    listed with `std::fs::read_dir`, entries sorted; a missing directory is
//!    skipped; an unreadable file is a violation — fail closed). On every
//!    non-comment line, ANYWHERE on the line (after `run:`, `&&`, `;`, `|`,
//!    `sudo`, inside quotes), these forms are read and the token after them
//!    taken: `rustup default T`, `rustup toolchain install T` (skipping flags
//!    and the values of `--profile`/`-c`/`--component`/`-t`/`--target`),
//!    `rustup override set T`, `rustup run T`,
//!    `cargo|rustc|rustfmt|rustdoc|cargo-clippy|cargo-fmt|clippy-driver +T`,
//!    `--toolchain T`, `--default-toolchain T`, `RUSTUP_TOOLCHAIN=T`. A token
//!    that looks like a toolchain spec (after stripping quotes: starts with
//!    `stable`, `beta`, `nightly` or a digit) must equal the pinned channel
//!    exactly: a floating spec is `FLOATING_TOOLCHAIN_TOKEN`, a different
//!    exact version is `TOOLCHAIN_TOKEN_MISMATCH`.
//!
//! Accepted limits of the token scan (named, not silently missed):
//! - Variable references (`$X`, `${X}`, `"${X}"`, `${{ matrix.x }}`) are NOT
//!   followed: the scanner cannot resolve what they expand to. The real
//!   scripts read their channel from `rust-toolchain.toml` into such a
//!   variable, which the three-file agreement check above pins at the source.
//! - Tokens not shaped like a spec (`none` in `--default-toolchain none`,
//!   `%s`, `minimal`, and floating words outside the spec prefixes such as
//!   `latest` used as a token) are NOT followed.
//! - `scripts/bootstrap/macos/` is deliberately OUTSIDE the scan:
//!   `Bootstrap-RustyNetMacos.sh` uses `--toolchain stable` / `rustup run
//!   stable` for a brew-rustup lookup; whether that leg must pin is an owner
//!   question, not a scanner decision.
//! - Only `.yml` workflows and `.sh` scripts in the four listed directories
//!   are read; a toolchain token elsewhere (other directories, `.yaml`,
//!   Rust code, Makefiles) is out of scope.
//! - Only WHOLE-LINE comments are skipped: a form inside a trailing inline
//!   comment is read as code (the scan is anywhere-on-the-line by design).
//! - Path-qualified tool invocations (`/usr/bin/cargo +nightly`) are not
//!   matched; the forms name the bare commands, which is what the real tree
//!   uses.

/// File that carries the workspace's real toolchain pin, relative to the
/// workspace root.
pub(crate) const TOOLCHAIN_FILE: &str = "rust-toolchain.toml";
/// Bootstrap helper binary whose constant duplicates the pin, relative to the
/// workspace root.
pub(crate) const BOOTSTRAP_TOOLS_FILE: &str = "crates/rustynet-cli/src/bin/bootstrap_ci_tools.rs";
/// CI workflow whose inline Windows pin duplicates the pin, relative to the
/// workspace root.
pub(crate) const CI_WORKFLOW_FILE: &str = ".github/workflows/cross-platform-ci.yml";

/// Parse `channel = "1.88.0"` (the shape `rust-toolchain.toml` uses; quoting
/// is stripped, surrounding whitespace tolerated). Same tolerant parse as the
/// vm-lab `pinned_toolchain_channel` helper, minus the shell-interpolation
/// rejection, which lives in the sweep below.
pub(crate) fn parse_toolchain_channel(body: &str) -> Option<String> {
    body.lines().find_map(|line| {
        let line = line.trim();
        let rest = line
            .strip_prefix("channel")?
            .trim_start()
            .strip_prefix('=')?;
        Some(rest.trim().trim_matches('"').to_owned())
    })
}

/// Parse `const DEFAULT_SECURITY_TOOLCHAIN: &str = "1.88.0";` — the first
/// quoted token on the line that declares the constant.
pub(crate) fn parse_default_security_toolchain(body: &str) -> Option<String> {
    body.lines().find_map(|line| {
        let line = line.trim();
        if !line.starts_with("const DEFAULT_SECURITY_TOOLCHAIN") {
            return None;
        }
        line.split('"').nth(1).map(str::to_owned)
    })
}

/// `rustup toolchain install` flags that take exactly one separate value
/// argument: the value must be skipped together with the flag, or the value
/// (`minimal` in `install --profile minimal 1.88.0`) surfaces as the pin.
const VALUE_FLAGS: &[&str] = &["--profile"];

/// The version token of one `rustup toolchain install <v> ...` /
/// `rustup default <v>` invocation: the first token that is not a flag, so
/// `--force` / `--component clippy` style flags are skipped and `1.88.0` is
/// returned. Known value-taking flags skip their argument as well.
///
/// REVIEW-FOLLOWUP (Qwen G4, glm-fix-flash-notes-a-20261124): `--profile
/// minimal` before the version used to surface `minimal` as the pin. Flags
/// with an argument the parser does not know about (e.g. `-c rustfmt`) keep
/// failing closed: their argument surfaces as the pin token, which reads as
/// a mismatch violation — never a silent pass.
fn first_version_token(rest: &str) -> Option<String> {
    let mut tokens = rest.split_whitespace();
    while let Some(token) = tokens.next() {
        if VALUE_FLAGS.contains(&token) {
            // Consume the flag's value argument with it.
            let _ = tokens.next();
        } else if !token.starts_with('-') {
            return Some(token.to_owned());
        }
    }
    None
}

/// Every version pinned by line-leading `rustup toolchain install <v>` /
/// `rustup default <v>` lines, in file order. Comment lines are ignored.
/// Returns the version token together with the 1-based line number, or a
/// parse error for a pin line that names no version (fail closed: a pin line
/// the scanner cannot read must not silently pass).
/// One parsed pin: the 1-based source line plus the version token, or the
/// fail-closed error text for a pin line the scanner cannot read.
pub(crate) type PinEntry = Result<(usize, String), String>;

pub(crate) fn parse_workflow_rustup_pins(body: &str) -> Vec<PinEntry> {
    let mut pins = Vec::new();
    for (idx, line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let rest = trimmed
            .strip_prefix("rustup toolchain install ")
            .or_else(|| trimmed.strip_prefix("rustup default "));
        if let Some(rest) = rest {
            match first_version_token(rest) {
                Some(version) => pins.push(Ok((line_no, version))),
                None => pins.push(Err(format!(
                    "line {line_no}: `rustup` pin line names no version token: {trimmed:?}"
                ))),
            }
        }
    }
    pins
}

/// Bounded-word containment: `word` counts only when the characters on both
/// sides are outside `[A-Za-z0-9._-]` (or there is none), so
/// `rust-toolchain` inside `rust-toolchains-example` does not match.
fn contains_bounded_word(hay: &str, word: &str) -> bool {
    let mut rest = hay;
    let bounded = |ch: Option<char>| {
        ch.map(|ch| !ch.is_ascii_alphanumeric() && ch != '-' && ch != '_' && ch != '.')
            .unwrap_or(true)
    };
    while let Some(pos) = rest.find(word) {
        if bounded(rest[..pos].chars().next_back())
            && bounded(rest[pos + word.len()..].chars().next())
        {
            return true;
        }
        rest = &rest[pos + word.len()..];
    }
    false
}

/// Every `uses:` step of one CI workflow that installs a toolchain via a
/// GitHub action (`dtolnay/rust-toolchain@…`, `actions-rs/toolchain@…`):
/// the 1-based line plus the full action ref.
///
/// REVIEW-FOLLOWUP (Qwen G5, glm-fix-flash-notes-a-20261124): an action step
/// sets the CI toolchain without any `rustup` pin line, so the workflow gate
/// (which only reads `rustup toolchain install` / `rustup default` lines)
/// would not see what the action installs. The audit refuses to interpret
/// action inputs (even an `input` agreeing with the channel proves nothing
/// about which ref the action itself resolves) and fails closed instead.
pub(crate) fn parse_workflow_toolchain_actions(body: &str) -> Vec<(usize, String)> {
    let mut actions = Vec::new();
    for (idx, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        let step = trimmed
            .strip_prefix("- uses: ")
            .or_else(|| trimmed.strip_prefix("uses: "));
        let Some(step) = step else {
            continue;
        };
        let step = step.trim();
        if contains_bounded_word(step, "rust-toolchain")
            || contains_bounded_word(step, "actions-rs/toolchain")
        {
            actions.push((idx + 1, step.to_owned()));
        }
    }
    actions
}

/// Is the channel interpolatable as a bare token (same character class the
/// vm-lab guest-script interpolation requires)? A channel with anything
/// outside `[A-Za-z0-9._-]` fails the gate even if all three sources agree.
fn channel_is_shell_safe(channel: &str) -> bool {
    !channel.is_empty()
        && channel
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_')
}

/// D5 toolchain-audit extension: an exact pin is `MAJOR.MINOR.PATCH` — exactly three
/// dot-separated components, each non-empty and all ASCII digits. `stable`,
/// `nightly-2026-01-01`, `latest` and `1.88` are floating even when every
/// audited file agrees on them.
fn channel_is_exact_version(channel: &str) -> bool {
    let parts: Vec<&str> = channel.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Directories swept by the toolchain-token scan (D5 toolchain-audit extension), with
/// the file extension read in each. Sorted by directory name; entries inside
/// each directory are sorted too. A missing directory is skipped; an
/// unreadable file is a violation (fail closed).
const TOKEN_SCAN_DIRS: &[(&str, &str)] = &[
    (".github/workflows", "yml"),
    ("scripts/bootstrap/linux", "sh"),
    ("scripts/ci", "sh"),
    ("scripts/dev", "sh"),
];

/// Commands whose `+<channel>` argument selects a toolchain.
const PLUS_TOOL_NAMES: &[&str] = &[
    "cargo",
    "rustc",
    "rustfmt",
    "rustdoc",
    "cargo-clippy",
    "cargo-fmt",
    "clippy-driver",
];

/// `rustup toolchain install` flags whose separate value argument is skipped
/// together with the flag by the TOKEN scan. Deliberately wider than the
/// workflow pin parser's `VALUE_FLAGS`: that parser keeps its narrower set
/// and its fail-closed unknown-flag behavior (an unknown flag's argument
/// surfaces as a mismatch), which its existing tests pin.
const INSTALL_VALUE_FLAGS: &[&str] = &["--profile", "-c", "--component", "-t", "--target"];

/// The version token of a `rustup toolchain install` argument list: the first
/// non-flag word, skipping known value-taking flags with their argument.
fn first_install_version_token(words: &[&str]) -> Option<String> {
    let mut iter = words.iter();
    while let Some(token) = iter.next() {
        if INSTALL_VALUE_FLAGS.contains(token) {
            let _ = iter.next();
        } else if !token.starts_with('-') {
            return Some((*token).to_owned());
        }
    }
    None
}

/// Every toolchain token named by the scanned forms on ONE line, anywhere on
/// the line. Shell separators (`;`, `|`, `&`, parentheses) become spaces so
/// forms are found after `run:`, `&&`, `;`, `|`, `sudo` and inside command
/// substitutions; surrounding quotes are stripped from each word.
fn toolchain_tokens_on_line(line: &str) -> Vec<String> {
    let normalized: String = line
        .chars()
        .map(|ch| match ch {
            ';' | '|' | '&' | '(' | ')' => ' ',
            _ => ch,
        })
        .collect();
    let words: Vec<&str> = normalized
        .split_whitespace()
        .map(|word| word.trim_matches(|ch| ch == '\'' || ch == '"'))
        .collect();
    let mut tokens = Vec::new();
    for (idx, word) in words.iter().enumerate() {
        let rest = &words[idx + 1..];
        if *word == "rustup" {
            match rest.first().copied() {
                Some("default") | Some("run") => {
                    if let Some(token) = rest.get(1) {
                        tokens.push((*token).to_owned());
                    }
                }
                Some("override") if rest.get(1).copied() == Some("set") => {
                    if let Some(token) = rest.get(2) {
                        tokens.push((*token).to_owned());
                    }
                }
                Some("toolchain") if rest.get(1).copied() == Some("install") => {
                    if let Some(token) = first_install_version_token(&rest[2..]) {
                        tokens.push(token);
                    }
                }
                _ => {}
            }
        } else if PLUS_TOOL_NAMES.contains(word) {
            if let Some(spec) = rest.first().and_then(|next| next.strip_prefix('+')) {
                tokens.push(spec.to_owned());
            }
        } else if *word == "--toolchain" || *word == "--default-toolchain" {
            if let Some(token) = rest.first() {
                tokens.push((*token).to_owned());
            }
        } else if let Some(value) = word
            .strip_prefix("--toolchain=")
            .or_else(|| word.strip_prefix("--default-toolchain="))
            .or_else(|| word.strip_prefix("RUSTUP_TOOLCHAIN="))
        {
            tokens.push(value.to_owned());
        }
    }
    tokens
}

/// Classify one extracted token against the pinned channel. `None` = not
/// followed (variable reference, GitHub expression, or not spec-shaped —
/// the accepted limits named in the module doc).
fn classify_toolchain_token(token: &str, channel: &str) -> Option<&'static str> {
    let spec = token.trim_matches(|ch| ch == '\'' || ch == '"');
    if spec.starts_with('$') {
        return None;
    }
    let looks_like_spec = spec.starts_with("stable")
        || spec.starts_with("beta")
        || spec.starts_with("nightly")
        || spec.starts_with(|ch: char| ch.is_ascii_digit());
    if !looks_like_spec {
        return None;
    }
    if !channel_is_exact_version(spec) {
        return Some("FLOATING_TOOLCHAIN_TOKEN");
    }
    if spec != channel {
        return Some("TOOLCHAIN_TOKEN_MISMATCH");
    }
    None
}

/// The D5 token scan over one workspace root: every violation, one string
/// per finding. Read failures are violations (fail closed).
fn toolchain_token_violations(root: &std::path::Path, channel: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (dir, ext) in TOKEN_SCAN_DIRS {
        let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        let mut files: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file() && path.extension().and_then(|e| e.to_str()) == Some(*ext)
            })
            .collect();
        files.sort();
        for path in files {
            let display = path
                .strip_prefix(root)
                .unwrap_or(path.as_path())
                .display()
                .to_string();
            let body = match std::fs::read_to_string(&path) {
                Ok(body) => body,
                Err(err) => {
                    violations.push(format!("{display}: unreadable (fail closed): {err}"));
                    continue;
                }
            };
            for (idx, line) in body.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') {
                    continue;
                }
                for token in toolchain_tokens_on_line(trimmed) {
                    if let Some(rule) = classify_toolchain_token(&token, channel) {
                        violations.push(format!(
                            "{display}:{}: {rule}: toolchain token {token:?} \
                             (pinned channel {channel:?})",
                            idx + 1
                        ));
                    }
                }
            }
        }
    }
    violations
}

/// Full RN-30 audit of one workspace root: every violation, one string per
/// finding (empty = consistent). Read failures are violations (fail closed):
/// any of the three files being dropped must fail the gate, not pass it.
pub(crate) fn toolchain_pin_violations(root: &std::path::Path) -> Vec<String> {
    let mut violations = Vec::new();

    let toolchain_body = std::fs::read_to_string(root.join(TOOLCHAIN_FILE))
        .map_err(|err| format!("{TOOLCHAIN_FILE}: unreadable or dropped (fail closed): {err}"));
    let channel = match toolchain_body {
        Err(err) => {
            violations.push(err);
            return violations;
        }
        Ok(body) => parse_toolchain_channel(&body),
    };
    let Some(channel) = channel else {
        violations.push(format!(
            "{TOOLCHAIN_FILE}: no parsable `channel` line — the source of truth is missing"
        ));
        return violations;
    };
    if !channel_is_shell_safe(&channel) {
        violations.push(format!(
            "{TOOLCHAIN_FILE}: channel {channel:?} is not a safe bare token \
             (allowed: [A-Za-z0-9._-])"
        ));
    }
    if !channel_is_exact_version(&channel) {
        violations.push(format!(
            "{TOOLCHAIN_FILE}: FLOATING_CHANNEL: channel {channel:?} is not an exact \
             MAJOR.MINOR.PATCH version — agreement on a floating channel pins nothing"
        ));
    }

    match std::fs::read_to_string(root.join(BOOTSTRAP_TOOLS_FILE)) {
        Err(err) => violations.push(format!(
            "{BOOTSTRAP_TOOLS_FILE}: unreadable or dropped (fail closed): {err}"
        )),
        Ok(body) => match parse_default_security_toolchain(&body) {
            Some(pinned) if pinned != channel => violations.push(format!(
                "{BOOTSTRAP_TOOLS_FILE}: DEFAULT_SECURITY_TOOLCHAIN = {pinned:?} \
                 != rust-toolchain.toml channel {channel:?}"
            )),
            Some(pinned) if !channel_is_exact_version(&pinned) => violations.push(format!(
                "{BOOTSTRAP_TOOLS_FILE}: FLOATING_CHANNEL: DEFAULT_SECURITY_TOOLCHAIN = \
                 {pinned:?} is not an exact MAJOR.MINOR.PATCH version"
            )),
            Some(_) => {}
            None => violations.push(format!(
                "{BOOTSTRAP_TOOLS_FILE}: no parsable `const DEFAULT_SECURITY_TOOLCHAIN` line"
            )),
        },
    }

    match std::fs::read_to_string(root.join(CI_WORKFLOW_FILE)) {
        Err(err) => violations.push(format!(
            "{CI_WORKFLOW_FILE}: unreadable or dropped (fail closed): {err}"
        )),
        Ok(body) => {
            let pins = parse_workflow_rustup_pins(&body);
            if pins.is_empty() {
                violations.push(format!(
                    "{CI_WORKFLOW_FILE}: no line-leading `rustup toolchain install` / \
                     `rustup default` pin found — CI no longer honors the repo channel \
                     via rustup (RN-30's original divergence shape)"
                ));
            }
            for pin in pins {
                match pin {
                    Err(err) => violations.push(format!("{CI_WORKFLOW_FILE}: {err}")),
                    Ok((line_no, version)) => {
                        if version != channel {
                            violations.push(format!(
                                "{CI_WORKFLOW_FILE}:{line_no}: `rustup` pins {version:?} \
                                 != rust-toolchain.toml channel {channel:?}"
                            ));
                        }
                        if !channel_is_exact_version(&version) {
                            violations.push(format!(
                                "{CI_WORKFLOW_FILE}:{line_no}: FLOATING_CHANNEL: `rustup` pins \
                                 {version:?}, not an exact MAJOR.MINOR.PATCH version"
                            ));
                        }
                    }
                }
            }
            for (line_no, action) in parse_workflow_toolchain_actions(&body) {
                violations.push(format!(
                    "{CI_WORKFLOW_FILE}:{line_no}: TOOLCHAIN_SETUP_ACTION: `uses:` step \
                     {action:?} installs a toolchain the rustup-pin gate cannot verify \
                     — extend the audit before trusting this step (fail closed)"
                ));
            }
        }
    }

    violations.extend(toolchain_token_violations(root, &channel));

    violations
}

#[cfg(test)]
mod tests {
    use super::{
        BOOTSTRAP_TOOLS_FILE, CI_WORKFLOW_FILE, TOOLCHAIN_FILE, channel_is_exact_version,
        channel_is_shell_safe, parse_default_security_toolchain, parse_toolchain_channel,
        parse_workflow_rustup_pins, parse_workflow_toolchain_actions, toolchain_pin_violations,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Same workspace-root resolution as `secret_log_audit::tests`:
    /// `CARGO_MANIFEST_DIR` (set by `cargo test` at runtime, so a fixture copy
    /// can override it) points at `crates/rustynetd`; the workspace root is
    /// two ancestors up.
    fn workspace_root() -> PathBuf {
        let manifest_dir =
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR set by cargo test");
        PathBuf::from(manifest_dir)
            .parent()
            .and_then(|p| p.parent())
            .map(PathBuf::from)
            .expect("workspace root is two ancestors above the crate manifest dir")
    }

    fn temp_dir(label: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rustynetd-{label}-{unique}"));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn write(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(path, body).expect("write fixture file");
    }

    /// A minimal consistent workspace: the three files, all pinning 1.88.0,
    /// in the shapes the real tree uses.
    fn consistent_fixture(root: &Path) {
        write(
            &root.join(TOOLCHAIN_FILE),
            "[toolchain]\nchannel = \"1.88.0\"\nprofile = \"minimal\"\n",
        );
        write(
            &root.join(BOOTSTRAP_TOOLS_FILE),
            "const DEFAULT_SECURITY_TOOLCHAIN: &str = \"1.88.0\";\n",
        );
        write(
            &root.join(CI_WORKFLOW_FILE),
            "steps:\n  - name: pin\n    run: |\n      rustup toolchain install 1.88.0 \
             --profile minimal --component clippy\n      rustup default 1.88.0\n",
        );
    }

    const CHANNEL_BODY: &str = "[toolchain]\nchannel = \"1.88.0\"\n";
    const CONST_BODY: &str = "const DEFAULT_SECURITY_TOOLCHAIN: &str = \"1.88.0\";\n";
    const WORKFLOW_BODY: &str = "jobs:\n  windows:\n    steps:\n      - run: |\n          \
         rustup toolchain install 1.88.0 --profile minimal\n          \
         rustup default 1.88.0\n";

    #[test]
    fn channel_parser_reads_quoted_channel() {
        assert_eq!(
            parse_toolchain_channel(CHANNEL_BODY).as_deref(),
            Some("1.88.0")
        );
        assert_eq!(
            parse_toolchain_channel("channel=\"1.89.0\"").as_deref(),
            Some("1.89.0")
        );
        assert_eq!(parse_toolchain_channel("[toolchain]\n"), None);
    }

    #[test]
    fn const_parser_reads_the_security_toolchain_constant() {
        assert_eq!(
            parse_default_security_toolchain(CONST_BODY).as_deref(),
            Some("1.88.0")
        );
        // A comment mentioning the constant is not a declaration.
        assert_eq!(
            parse_default_security_toolchain(
                "// const DEFAULT_SECURITY_TOOLCHAIN: &str = \"0.0.0\";\n"
            ),
            None
        );
        assert_eq!(
            parse_default_security_toolchain("const OTHER: &str = \"1.88.0\";\n"),
            None
        );
    }

    #[test]
    fn workflow_parser_skips_flags_and_comments() {
        let pins = parse_workflow_rustup_pins(WORKFLOW_BODY);
        assert_eq!(pins.len(), 2, "both pin lines surface: {pins:?}");
        assert!(
            pins.iter()
                .all(|pin| matches!(pin, Ok((_, v)) if v == "1.88.0"))
        );
        // Flags after the version never shadow it.
        let pins =
            parse_workflow_rustup_pins("rustup toolchain install 1.90.0 --profile minimal\n");
        assert!(matches!(pins.first(), Some(Ok((1, v))) if v == "1.90.0"));
        // REVIEW-FOLLOWUP (Qwen G4): a known value-taking flag before the
        // version skips its argument too — `minimal` is not read as the pin.
        let pins =
            parse_workflow_rustup_pins("rustup toolchain install --profile minimal 1.88.0\n");
        assert!(matches!(pins.first(), Some(Ok((1, v))) if v == "1.88.0"));
        let pins =
            parse_workflow_rustup_pins("rustup toolchain install --profile=minimal 1.88.0\n");
        assert!(matches!(pins.first(), Some(Ok((1, v))) if v == "1.88.0"));
        // An unknown flag keeps failing closed: its argument surfaces as the
        // pin token (a mismatch violation), never a silent pass.
        let pins = parse_workflow_rustup_pins("rustup toolchain install -c rustfmt 1.88.0\n");
        assert!(matches!(pins.first(), Some(Ok((1, v))) if v == "rustfmt"));
        // Comment lines are prose, not pins.
        assert!(parse_workflow_rustup_pins("# rustup default 1.85.0\n").is_empty());
        // A pin line with only flags is a parse error, never a silent skip.
        assert!(matches!(
            parse_workflow_rustup_pins("rustup default --force\n").first(),
            Some(Err(_))
        ));
        // Other rustup subcommands are not pins.
        assert!(parse_workflow_rustup_pins("rustup update 1.88.0\n").is_empty());
    }

    /// REVIEW-FOLLOWUP (Qwen G5): an action-installed toolchain is flagged.
    #[test]
    fn toolchain_setup_actions_are_flagged() {
        // dtolnay/rust-toolchain — including an input that AGREES with the
        // channel: the gate cannot verify what ref the action resolves, so
        // agreement proves nothing and the step is still a violation.
        assert!(
            parse_workflow_toolchain_actions("      - uses: dtolnay/rust-toolchain@stable\n")
                .iter()
                .any(|(line, action)| *line == 1 && action == "dtolnay/rust-toolchain@stable")
        );
        // The reported line number is the physical line, in order.
        assert_eq!(
            parse_workflow_toolchain_actions(
                "  - uses: actions/checkout@v4\n  - uses: dtolnay/rust-toolchain@stable\n"
            ),
            vec![(2, "dtolnay/rust-toolchain@stable".to_owned())]
        );
        assert!(
            parse_workflow_toolchain_actions(
                "      - uses: dtolnay/rust-toolchain@master\n        with:\n          \
                 toolchain: 1.88.0\n"
            )
            .len()
                == 1
        );
        // actions-rs/toolchain and a sha-pinned action ref hit too.
        assert_eq!(
            parse_workflow_toolchain_actions("  uses: actions-rs/toolchain@v1\n"),
            vec![(1, "actions-rs/toolchain@v1".to_owned())]
        );
        assert_eq!(
            parse_workflow_toolchain_actions(
                "uses: dtolnay/rust-toolchain@11bd5992eab7c3b0ef7bd0ab05eea10b6a27d0c8\n"
            )
            .len(),
            1
        );
        // Unrelated `uses:` steps and prose mentioning the file do not.
        assert!(parse_workflow_toolchain_actions("uses: actions/checkout@v4\n").is_empty());
        assert!(
            parse_workflow_toolchain_actions("  - uses: dtolnay/rust-toolchains-example@v1\n")
                .is_empty()
        );
        assert!(
            parse_workflow_toolchain_actions("        toolchain: rust-toolchain.toml\n").is_empty()
        );
        // Non-`uses:` mention of the action name in a run script is prose.
        assert!(
            parse_workflow_toolchain_actions("      run: echo dtolnay/rust-toolchain\n").is_empty()
        );
    }

    /// Wiring: an action step added to an otherwise consistent fixture
    /// surfaces TOOLCHAIN_SETUP_ACTION through `toolchain_pin_violations`.
    #[test]
    fn an_action_installed_toolchain_is_a_violation() {
        let root = temp_dir("toolchain-action");
        consistent_fixture(&root);
        write(
            &root.join(CI_WORKFLOW_FILE),
            "steps:\n  - uses: actions/checkout@v4\n  - uses: dtolnay/rust-toolchain@stable\n  \
             - run: |\n      rustup toolchain install 1.88.0 --profile minimal\n      \
             rustup default 1.88.0\n",
        );
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("TOOLCHAIN_SETUP_ACTION")
                    && v.contains("dtolnay/rust-toolchain@stable")),
            "action step must surface TOOLCHAIN_SETUP_ACTION: {violations:?}"
        );
        // checkout does not trip the rule.
        assert!(violations.iter().all(|v| !v.contains("actions/checkout")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn channel_must_be_a_shell_safe_token() {
        assert!(channel_is_shell_safe("1.88.0"));
        assert!(channel_is_shell_safe("stable-2025-01-01"));
        // killer for mutant T1 (xr-pb2): `_` is in the allowed class
        assert!(channel_is_shell_safe("nightly_2025"));
        assert!(!channel_is_shell_safe("a b"));
        assert!(!channel_is_shell_safe(""));
        assert!(!channel_is_shell_safe("1.88.0; rm -rf /"));
    }

    #[test]
    fn consistent_fixture_has_no_violations() {
        let root = temp_dir("toolchain-ok");
        consistent_fixture(&root);
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations.is_empty(),
            "consistent fixture must pass: {violations:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_divergent_toolchain_in_any_source_is_a_violation() {
        // The RN-30 shape, one divergence at a time.
        type Mutation = (&'static str, fn(&Path), &'static str);
        let cases: [Mutation; 3] = [
            (
                "rust-toolchain.toml channel drifts",
                |root: &Path| {
                    write(
                        &root.join(TOOLCHAIN_FILE),
                        "[toolchain]\nchannel = \"1.89.0\"\n",
                    );
                },
                "rust-toolchain.toml",
            ),
            (
                "bootstrap const drifts",
                |root: &Path| {
                    write(
                        &root.join(BOOTSTRAP_TOOLS_FILE),
                        "const DEFAULT_SECURITY_TOOLCHAIN: &str = \"1.85.0\";\n",
                    );
                },
                "DEFAULT_SECURITY_TOOLCHAIN",
            ),
            (
                "CI workflow drifts (the original RN-30 defect)",
                |root: &Path| {
                    write(
                        &root.join(CI_WORKFLOW_FILE),
                        "      rustup toolchain install 1.85.0\n      rustup default 1.85.0\n",
                    );
                },
                "1.85.0",
            ),
        ];
        for (label, mutate, needle) in cases {
            let root = temp_dir("toolchain-drift");
            consistent_fixture(&root);
            mutate(&root);
            let violations = toolchain_pin_violations(&root);
            assert!(
                violations.iter().any(|v| v.contains(needle)),
                "{label} must surface ({needle}): {violations:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn a_reintroduced_divergent_ci_leg_is_a_violation_even_with_matching_defaults() {
        // The exact regression RN-30 warns about: everything agrees on 1.88.0
        // but the workflow keeps a second `rustup` leg on 1.85.0.
        let root = temp_dir("toolchain-second-leg");
        consistent_fixture(&root);
        write(
            &root.join(CI_WORKFLOW_FILE),
            "      rustup toolchain install 1.88.0\n      rustup default 1.88.0\n      \
             rustup toolchain install 1.85.0\n      rustup default 1.85.0\n",
        );
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations.iter().any(|v| v.contains("1.85.0")),
            "second leg must surface: {violations:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dropping_any_of_the_three_files_is_a_violation() {
        for (label, drop_file) in [
            ("rust-toolchain.toml dropped", TOOLCHAIN_FILE),
            ("bootstrap_ci_tools.rs dropped", BOOTSTRAP_TOOLS_FILE),
            ("cross-platform-ci.yml dropped", CI_WORKFLOW_FILE),
        ] {
            let root = temp_dir("toolchain-drop");
            consistent_fixture(&root);
            fs::remove_file(root.join(drop_file)).expect("drop fixture file");
            let violations = toolchain_pin_violations(&root);
            assert!(
                violations
                    .iter()
                    .any(|v| v.contains("unreadable or dropped")),
                "{label} must fail the gate: {violations:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn the_real_tree_is_consistent() {
        let violations = toolchain_pin_violations(&workspace_root());
        assert!(
            violations.is_empty(),
            "RN-30: pinned toolchain sources must agree; found:\n  {}",
            violations.join("\n  ")
        );
    }

    // --- D5 toolchain-audit extension: floating channels and toolchain tokens ---

    #[test]
    fn exact_version_means_major_minor_patch_digits_only() {
        // Mutation caught: accepting `1.88` (two components) or `stable` as
        // exact lets an agreeing floating channel pass the gate; deleting the
        // all-digit requirement lets `1.88.x` through.
        assert!(channel_is_exact_version("1.88.0"));
        assert!(channel_is_exact_version("1.100.12"));
        for floating in [
            "stable",
            "beta",
            "nightly",
            "nightly-2026-01-01",
            "latest",
            "1.88",
            "1.88.0.1",
            "1.88.x",
            "1.88.0-beta",
            "1..0",
            "",
        ] {
            assert!(
                !channel_is_exact_version(floating),
                "{floating:?} must be floating"
            );
        }
    }

    #[test]
    fn a_floating_channel_agreeing_in_all_three_files_is_flagged() {
        // Mutation caught: without FLOATING_CHANNEL the three-file agreement
        // check passes every one of these fixtures (all sources agree on a
        // moving target); the pre-D5 audit let an agreeing `stable` through.
        for floating in [
            "stable",
            "beta",
            "nightly",
            "nightly-2026-01-01",
            "latest",
            "1.88",
        ] {
            let root = temp_dir("toolchain-floating-agree");
            write(
                &root.join(TOOLCHAIN_FILE),
                &format!("[toolchain]\nchannel = \"{floating}\"\n"),
            );
            write(
                &root.join(BOOTSTRAP_TOOLS_FILE),
                &format!("const DEFAULT_SECURITY_TOOLCHAIN: &str = \"{floating}\";\n"),
            );
            write(
                &root.join(CI_WORKFLOW_FILE),
                &format!(
                    "steps:\n  - run: |\n      rustup toolchain install {floating}\n      \
                     rustup default {floating}\n"
                ),
            );
            let violations = toolchain_pin_violations(&root);
            assert!(
                violations.iter().any(|v| v.contains("FLOATING_CHANNEL")),
                "agreeing floating channel {floating:?} must be flagged: {violations:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn rustup_default_after_run_and_after_double_ampersand_is_flagged() {
        // Mutation caught: a scanner that only reads line-leading rustup calls
        // (the old workflow-pin shape) misses both forms; the comment line
        // must stay prose (a scanner that forgets to skip comments flags it).
        let root = temp_dir("toolchain-token-positions");
        consistent_fixture(&root);
        write(
            &root.join("scripts/ci/positions.sh"),
            "#!/bin/bash\n\
             # rustup default nightly\n\
             run: rustup default stable\n\
             cargo build && rustup default nightly\n",
        );
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("FLOATING_TOOLCHAIN_TOKEN") && v.contains("stable")),
            "`rustup default stable` after `run:` must be flagged: {violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("FLOATING_TOOLCHAIN_TOKEN") && v.contains("nightly")),
            "`rustup default nightly` after `&&` must be flagged: {violations:?}"
        );
        assert!(
            violations.iter().all(|v| !v.contains("positions.sh:2:")),
            "the comment line is prose, not a token: {violations:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plus_channel_and_rustup_run_tokens_are_flagged() {
        // Mutation caught: dropping the `+T` form or the `rustup run T` form
        // from the scan lets a nightly build leg hide in scripts/dev.
        let root = temp_dir("toolchain-token-plus");
        consistent_fixture(&root);
        write(
            &root.join("scripts/dev/plus.sh"),
            "cargo +nightly fmt\nrustup run nightly cargo build\nrustc +beta --version\n",
        );
        let violations = toolchain_pin_violations(&root);
        for needle in ["nightly", "beta"] {
            assert!(
                violations
                    .iter()
                    .any(|v| v.contains("FLOATING_TOOLCHAIN_TOKEN") && v.contains(needle)),
                "floating token {needle:?} must be flagged: {violations:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exact_pinned_tokens_are_clean() {
        // Mutation caught: comparing tokens against anything but the exact
        // pinned channel (or skipping install value-flags wrongly, surfacing
        // `minimal`/`rustfmt` as a token) flags these clean lines.
        let root = temp_dir("toolchain-token-clean");
        consistent_fixture(&root);
        write(
            &root.join("scripts/ci/clean.sh"),
            "rustup default 1.88.0\n\
             cargo +1.88.0 build\n\
             rustup toolchain install --profile minimal -c rustfmt 1.88.0\n\
             rustup toolchain install --component clippy --target x86_64-unknown-linux-gnu 1.88.0\n\
             rustup override set 1.88.0\n\
             RUSTUP_TOOLCHAIN=1.88.0 cargo test\n\
             rustup run 1.88.0 cargo build\n\
             cargo clippy --all-targets -- -D warnings\n",
        );
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations.is_empty(),
            "exact pinned tokens must be clean: {violations:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn variable_and_expression_tokens_are_not_followed() {
        // Mutation caught: following variable references flags the real
        // scripts' legal `rustup default "${RUST_TOOLCHAIN_CHANNEL}"` shape;
        // following non-spec tokens flags `--default-toolchain none` and `%s`.
        let root = temp_dir("toolchain-token-vars");
        consistent_fixture(&root);
        write(
            &root.join("scripts/ci/vars.sh"),
            "rustup default \"${X}\"\n\
             rustup run \"$CHANNEL\" cargo build\n\
             cargo +${TOOLCHAIN} build\n\
             RUSTUP_TOOLCHAIN=${{ matrix.toolchain }} cargo test\n\
             rustup default none\n\
             printf '%s' \"$X\"\n",
        );
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations.is_empty(),
            "variable/expression/non-spec tokens must not be followed: {violations:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_different_exact_version_token_is_a_mismatch() {
        // Mutation caught: treating every spec-shaped token as floating (or
        // skipping exact versions) loses the TOOLCHAIN_TOKEN_MISMATCH rule.
        let root = temp_dir("toolchain-token-mismatch");
        consistent_fixture(&root);
        write(
            &root.join("scripts/ci/drift.sh"),
            "rustup default 1.89.0\ncargo +1.85.0 build\n",
        );
        let violations = toolchain_pin_violations(&root);
        for needle in ["1.89.0", "1.85.0"] {
            assert!(
                violations
                    .iter()
                    .any(|v| v.contains("TOOLCHAIN_TOKEN_MISMATCH") && v.contains(needle)),
                "divergent exact token {needle:?} must be flagged: {violations:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn b6_every_scanned_form_yields_exactly_its_floating_token() {
        // Mutation caught: deleting the `default | run` arm's `run`, the
        // `override set`, `toolchain install`, `--toolchain`, `--default-toolchain`
        // (space and `=` spellings) or `RUSTUP_TOOLCHAIN=` arm of
        // toolchain_tokens_on_line drops the matching token below; deleting the
        // INSTALL_VALUE_FLAGS skipping returns `minimal` / `clippy` instead of
        // the version, so the floating `stable` / `beta` is never seen.
        for (line, token) in [
            ("rustup default stable", "stable"),
            ("rustup run nightly cargo build", "nightly"),
            (
                "rustup override set nightly-2026-01-01",
                "nightly-2026-01-01",
            ),
            ("rustup toolchain install stable", "stable"),
            (
                "rustup toolchain install --profile minimal -c rustfmt stable",
                "stable",
            ),
            (
                "rustup toolchain install --component clippy --target x86_64-unknown-linux-gnu beta",
                "beta",
            ),
            (
                "sh rustup-init.sh -y --default-toolchain nightly",
                "nightly",
            ),
            ("./rustup-init -y --default-toolchain=stable", "stable"),
            ("cargo build --toolchain nightly", "nightly"),
            ("cargo build --toolchain=beta", "beta"),
            ("export RUSTUP_TOOLCHAIN=nightly", "nightly"),
            ("RUSTUP_TOOLCHAIN=stable cargo test", "stable"),
            ("sudo rustup default stable && rustc --version", "stable"),
        ] {
            assert_eq!(
                super::toolchain_tokens_on_line(line),
                vec![token.to_owned()],
                "{line}"
            );
        }
        // One `+T` body per name in PLUS_TOOL_NAMES: deleting a name from the
        // list leaves its body without a token.
        for name in [
            "cargo",
            "rustc",
            "rustfmt",
            "rustdoc",
            "cargo-clippy",
            "cargo-fmt",
            "clippy-driver",
        ] {
            let line = format!("{name} +nightly --version");
            assert_eq!(
                super::toolchain_tokens_on_line(&line),
                vec!["nightly".to_owned()],
                "{line}"
            );
        }
        assert_eq!(super::PLUS_TOOL_NAMES.len(), 7);
    }

    #[test]
    fn b7_token_classification_table() {
        // Mutation caught: any spec-shaped token treated as exact (or as
        // floating) loses one of the two rules; following `$X` is harmless
        // (it never looks spec-shaped, so the early `$` return is an
        // equivalent mutant and stays), but `stable$X` must still be floating;
        // non-spec words such as `minimal`, `none` and a target triple must
        // never be reported.
        let channel = "1.88.0";
        for (token, want) in [
            ("stable", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("beta", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("nightly", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("nightly-2026-01-01", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("1.88", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("\"stable", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("'nightly'", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("stable$X", Some("FLOATING_TOOLCHAIN_TOKEN")),
            ("1.89.0", Some("TOOLCHAIN_TOKEN_MISMATCH")),
            ("1.88.0", None),
            ("'1.88.0'", None),
            ("$X", None),
            ("${TOOLCHAIN}", None),
            ("minimal", None),
            ("none", None),
            ("rustfmt", None),
            ("x86_64-unknown-linux-gnu", None),
        ] {
            assert_eq!(
                super::classify_toolchain_token(token, channel),
                want,
                "{token}"
            );
        }
    }

    #[test]
    fn b8_floating_tokens_in_scripts_are_reported_with_their_line() {
        // Mutation caught: each line is one scanned form; deleting the arm of
        // toolchain_tokens_on_line for it drops that line number from the
        // report of the real directory walk (scripts/ci is a scanned directory).
        let root = temp_dir("toolchain-token-forms");
        consistent_fixture(&root);
        write(
            &root.join("scripts/ci/forms.sh"),
            "rustup toolchain install --profile minimal -c rustfmt stable\n\
             ./rustup-init -y --default-toolchain nightly\n\
             rustup override set beta\n\
             RUSTUP_TOOLCHAIN=stable cargo test\n\
             cargo-fmt +nightly\n\
             rustup run nightly cargo build\n",
        );
        let violations = toolchain_pin_violations(&root);
        for line in 1..=6 {
            assert!(
                violations
                    .iter()
                    .any(|v| v.contains(&format!("forms.sh:{line}:"))
                        && v.contains("FLOATING_TOOLCHAIN_TOKEN")),
                "line {line} must be flagged: {violations:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_unreadable_scan_file_is_a_violation() {
        // Mutation caught: skipping read errors (fail open) lets an unreadable
        // script hide its tokens. Invalid UTF-8 makes read_to_string fail for
        // ANY user; a permission-denied file hits the same fail-closed branch.
        let root = temp_dir("toolchain-token-unreadable");
        consistent_fixture(&root);
        fs::create_dir_all(root.join("scripts/ci")).expect("create scan dir");
        fs::write(root.join("scripts/ci/binary.sh"), [0xff, 0xfe, 0x00])
            .expect("write unreadable fixture");
        let violations = toolchain_pin_violations(&root);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("binary.sh") && v.contains("unreadable")),
            "an unreadable scan file must fail the gate: {violations:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
