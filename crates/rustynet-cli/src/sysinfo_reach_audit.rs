use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

// Privilege-check audit for owner decision D4(c2), RN-20 (2026-11-25).
// Test-only: registered through `#[cfg(test)] mod sysinfo_reach_audit;` in
// main.rs. It checks, on the real tree, that (P1) the `rustynet ops` verbs of
// the systemd units are exactly the reviewed seven, (P2) no main.rs fn
// name-reachable from the seven handlers uses the sysinfo crate, and (P3)
// only the five reviewed rustynet-cli files name the crate.
//
// What it does NOT prove (reviewer M4): that no code the root units run
// reaches the sysinfo crate. P2 reads only main.rs and follows names; it does
// not follow a call that leaves main.rs (into another module and back), an
// indented impl method, a macro-generated fn or name, or dispatch through a
// function pointer or trait object under another name. The full list is in
// the P2 gaps comment of top_level_fns_parser.
//
// The crate name is assembled from fragments so this audit file itself never
// contains the contiguous identifier on a code line: P3 walks EVERY .rs file
// of rustynet-cli/src (including this one) and must find exactly the five
// reviewed users. Full-line comments are stripped by code_text; synthetic
// sources mentioning the crate are built with .concat() around SYSINFO.
const SYSINFO: &str = concat!("rustynet_", "sysinfo");
const SYSINFO_USE_PREFIX: &str = concat!("use ", "rustynet_", "sysinfo::");

// The seven `rustynet ops` verbs of scripts/systemd (hub fact F3) and their
// column-0 handlers in main.rs. A new unit verb or a renamed handler fails
// P1/P2 until a human reviews it.
const ROOT_UNIT_HANDLERS: [(&str, &str); 7] = [
    (
        "apply-managed-dns-routing",
        "execute_ops_apply_managed_dns_routing",
    ),
    (
        "clear-managed-dns-routing",
        "execute_ops_clear_managed_dns_routing",
    ),
    ("disconnect-cleanup", "execute_ops_disconnect_cleanup"),
    ("refresh-assignment", "execute_ops_refresh_assignment"),
    ("refresh-trust", "execute_ops_refresh_trust"),
    (
        "state-refresh-if-socket-present",
        "execute_ops_state_refresh_if_socket_present",
    ),
    (
        "verify-runtime-binary-custody",
        "execute_ops_verify_runtime_binary_custody",
    ),
];

// The only rustynet-cli src files that may mention the sysinfo crate (F4).
const SYSINFO_USER_FILES: [&str; 5] = [
    "main.rs",
    "install/mod.rs",
    "install/live_linux.rs",
    "install/preflight.rs",
    "install/uninstall.rs",
];

// The install files may import only these pure-fact items (no spawn).
const INSTALL_SYSINFO_ITEMS: [&str; 4] = ["OsFamily", "PkgFamily", "HostFacts", "host_facts"];

const FN_PREFIXES: [&str; 8] = [
    "fn ",
    "pub fn ",
    "pub(crate) fn ",
    "pub(super) fn ",
    "async fn ",
    "pub async fn ",
    "pub(crate) async fn ",
    "pub(super) async fn ",
];

fn top_level_fn_name(line: &str) -> Option<String> {
    let rest = FN_PREFIXES
        .iter()
        .find_map(|prefix| line.strip_prefix(*prefix))?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    Some(name)
}

/// (name, text) for every column-0 fn line; the text runs to the line before
/// the next column-0 fn line (or the end). A name may repeat: keep all.
/// Not handled: `const fn`, `extern "C" fn`, `pub(in path) fn`, a column-0
/// `fn` line inside a multiline string or block comment, macro-generated fns.
fn top_level_fns(src: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in src.lines() {
        if let Some(name) = top_level_fn_name(line) {
            out.push((name, line.to_string()));
        } else if let Some(last) = out.last_mut() {
            last.1.push('\n');
            last.1.push_str(line);
        }
    }
    out
}

/// The body without lines whose first non-blank characters are `//`.
/// Block comments and trailing comments on code lines are NOT stripped.
fn code_text(body: &str) -> String {
    body.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<&str>>()
        .join("\n")
}

/// Every identifier (ASCII letters, digits, `_`; first char not a digit)
/// followed, after optional whitespace, by `(`. Pure text: string contents
/// are not excluded; reach() filters to column-0 fn names.
fn called_names(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if !c.is_ascii_alphabetic() && c != '_' {
            continue;
        }
        let mut name = String::from(c);
        while let Some(&n) = chars.peek() {
            if n.is_ascii_alphanumeric() || n == '_' {
                name.push(n);
                chars.next();
            } else {
                break;
            }
        }
        let mut lookahead = chars.clone();
        while let Some(&w) = lookahead.peek() {
            if w.is_ascii_whitespace() {
                lookahead.next();
            } else {
                break;
            }
        }
        if lookahead.peek() == Some(&'(') {
            out.insert(name);
        }
    }
    out
}

fn sysinfo_fns(fns: &[(String, String)]) -> BTreeSet<String> {
    fns.iter()
        .filter(|(_, text)| code_text(text).contains(SYSINFO))
        .map(|(name, _)| name.clone())
        .collect()
}

/// Breadth-first over names: start at roots (each must be a column-0 fn),
/// follow every identifier mentioned outside comments, strings and char
/// literals that is itself a column-0 fn name (value references and turbofish
/// included), taking ALL texts of a repeated name. Returns the visited set,
/// roots included. A scanner error (unterminated literal/comment) is an Err.
fn reach(fns: &[(String, String)], roots: &[&str]) -> Result<BTreeSet<String>, String> {
    let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, text) in fns {
        by_name
            .entry(name.as_str())
            .or_default()
            .push(text.as_str());
    }
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for root in roots {
        if !by_name.contains_key(*root) {
            return Err(format!("handler fn {root} not found"));
        }
        queue.push_back((*root).to_string());
    }
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        if let Some(texts) = by_name.get(name.as_str()) {
            for text in texts {
                for called in mentioned_names(text)? {
                    if by_name.contains_key(called.as_str()) && !visited.contains(&called) {
                        queue.push_back(called);
                    }
                }
            }
        }
    }
    Ok(visited)
}

/// The verb of an `Exec*=` line that runs `<path>/rustynet ops <verb>`,
/// honouring the systemd exec prefixes `-`, `+`, `!`, `@`, `:`.
fn exec_rustynet_ops_verb(line: &str) -> Option<String> {
    let (key, value) = line.trim().split_once('=')?;
    if !key.starts_with("Exec") {
        return None;
    }
    let mut value = value.trim_start();
    let mut at_argv0 = false;
    while let Some(rest) = value.strip_prefix(['-', '+', '!', '@', ':']) {
        if value.starts_with('@') {
            at_argv0 = true;
        }
        value = rest.trim_start();
    }
    let mut words = value.split_whitespace();
    let program = words.next()?;
    if !program.ends_with("/rustynet") {
        return None;
    }
    if at_argv0 {
        let _ = words.next()?;
    }
    if words.next()? != "ops" {
        return None;
    }
    Some(words.next()?.to_string())
}

/// (name, body) of every `*.service` file of the directory AND of every
/// `*.conf` drop-in inside every `*.service.d` directory. Err if the directory
/// is unreadable or holds no `.service` file.
fn unit_files(units_dir: &Path) -> Result<Vec<(String, String)>, String> {
    let read = std::fs::read_dir(units_dir).map_err(|e| format!("{}: {e}", units_dir.display()))?;
    let mut units = Vec::new();
    let mut services = 0usize;
    for entry in read {
        let entry = entry.map_err(|e| format!("{}: {e}", units_dir.display()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".service") {
            services += 1;
            let body = std::fs::read_to_string(entry.path()).map_err(|e| format!("{name}: {e}"))?;
            units.push((name, body));
        } else if name.ends_with(".service.d") {
            let drop_dir = entry.path();
            let drop_read =
                std::fs::read_dir(&drop_dir).map_err(|e| format!("{}: {e}", drop_dir.display()))?;
            for drop_entry in drop_read {
                let drop_entry = drop_entry.map_err(|e| format!("{}: {e}", drop_dir.display()))?;
                let drop_name = drop_entry.file_name().to_string_lossy().to_string();
                if !drop_name.ends_with(".conf") {
                    continue;
                }
                let body = std::fs::read_to_string(drop_entry.path())
                    .map_err(|e| format!("{name}/{drop_name}: {e}"))?;
                units.push((format!("{name}/{drop_name}"), body));
            }
        }
    }
    if services == 0 {
        return Err(format!("{}: no .service file found", units_dir.display()));
    }
    Ok(units)
}

/// All `.rs` files under dir, recursively, as (path relative to dir, text).
fn rs_files(dir: &Path, rel: &str, out: &mut Vec<(String, String)>) -> Result<(), String> {
    let read = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut entries = read
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let file_type = entry.file_type().map_err(|e| format!("{child_rel}: {e}"))?;
        if file_type.is_dir() {
            rs_files(&entry.path(), &child_rel, out)?;
        } else if name.ends_with(".rs") {
            let body =
                std::fs::read_to_string(entry.path()).map_err(|e| format!("{child_rel}: {e}"))?;
            out.push((child_rel, body));
        }
    }
    Ok(())
}

/// Every `use rustynet_sysinfo::...;` item of the code text (the item runs
/// from the prefix to the next `;`, so multiline grouped imports work).
fn sysinfo_use_items(code: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut rest = code;
    while let Some(pos) = rest.find(SYSINFO_USE_PREFIX) {
        let after = &rest[pos..];
        let end = after.find(';').map_or(after.len(), |i| i + 1);
        items.push(after[..end].to_string());
        rest = &after[end..];
    }
    items
}

/// The imported names of one use item: split the braces on `,`, keep the
/// first path segment of each part (an `as` alias keeps the imported name).
fn imported_names(item: &str) -> Vec<String> {
    let tail = item.strip_prefix(SYSINFO_USE_PREFIX).unwrap_or(item);
    let tail = tail.strip_suffix(';').unwrap_or(tail).trim();
    let inner = match tail.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
        Some(inner) => inner,
        None => tail,
    };
    inner
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

fn cli_main_text() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
    match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => panic!("cannot read {}: {e}", path.display()),
    }
}

#[test]
fn run_command_capture_routes_table_programs_through_the_resolver() {
    // Mutation caught: E4 reverted (the helper spawns every program bare
    // again), or a second spawn added inside the helper.
    let fns = top_level_fns(&cli_main_text());
    let bodies: Vec<&str> = fns
        .iter()
        .filter(|(name, _)| name == "run_command_capture")
        .map(|(_, text)| text.as_str())
        .collect();
    let body = match bodies.as_slice() {
        [only] => match code_compact(only) {
            Ok(code) => code,
            Err(e) => panic!("run_command_capture: {e}"),
        },
        _ => panic!(
            "expected exactly one column-0 fn run_command_capture, got {}",
            bodies.len()
        ),
    };
    assert!(
        body.contains("crate::root_exec::candidates(program).is_some()"),
        "run_command_capture no longer consults the root table"
    );
    assert!(
        body.contains("crate::root_exec::command(program)?"),
        "run_command_capture no longer routes table programs through the resolver"
    );
    assert_eq!(
        body.matches("Command::new(program)").count(),
        1,
        "run_command_capture must keep exactly one (non-table) bare spawn"
    );
}

#[test]
fn unit_verbs_are_the_reviewed_seven() {
    // Mutation caught: a new `rustynet ops` verb in scripts/systemd that
    // nobody reviewed, or a reviewed verb dropped from ROOT_UNIT_HANDLERS.
    let units = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/systemd");
    let verbs = match unit_verbs(&units) {
        Ok(verbs) => verbs,
        Err(e) => panic!("cannot read the systemd units: {e}"),
    };
    let expected: BTreeSet<String> = [
        "apply-managed-dns-routing",
        "clear-managed-dns-routing",
        "disconnect-cleanup",
        "refresh-assignment",
        "refresh-trust",
        "state-refresh-if-socket-present",
        "verify-runtime-binary-custody",
    ]
    .iter()
    .map(|verb| (*verb).to_string())
    .collect();
    assert_eq!(
        verbs, expected,
        "scripts/systemd ops verbs drifted from the reviewed seven"
    );
    let table: BTreeSet<String> = ROOT_UNIT_HANDLERS
        .iter()
        .map(|(verb, _)| (*verb).to_string())
        .collect();
    assert_eq!(
        verbs, table,
        "ROOT_UNIT_HANDLERS drifted from scripts/systemd"
    );
}

#[test]
fn root_unit_handlers_reach_no_sysinfo_code() {
    // Mutation caught: a root-unit handler or any main.rs fn it reaches
    // starting to use the sysinfo crate.
    let fns = top_level_fns(&cli_main_text());
    let users = sysinfo_fns(&fns);
    assert!(
        users.len() >= 50,
        "only {} sysinfo-using fns found; a parser that finds nothing must not pass",
        users.len()
    );
    let roots: Vec<&str> = ROOT_UNIT_HANDLERS
        .iter()
        .map(|(_, handler)| *handler)
        .collect();
    let reached = match reach(&fns, &roots) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    assert!(
        reached.len() >= 20,
        "only {} fns reached from the seven root-unit handlers",
        reached.len()
    );
    let offenders: Vec<&String> = reached.intersection(&users).collect();
    assert!(
        offenders.is_empty(),
        "root-unit code reaches the sysinfo crate through: {offenders:?}"
    );
}

#[test]
fn sysinfo_is_referenced_only_by_the_reviewed_files() {
    // Mutation caught: a new rustynet-cli file (for example an ops_*.rs)
    // mentioning the sysinfo crate, or an install file importing a spawning
    // item instead of the four reviewed pure-fact items.
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    if let Err(e) = rs_files(&src, "", &mut files) {
        panic!("cannot walk rustynet-cli src: {e}");
    }
    let mut users: BTreeSet<String> = BTreeSet::new();
    for (rel, body) in &files {
        if code_text(body).contains(SYSINFO) {
            users.insert(rel.clone());
        }
    }
    let expected: BTreeSet<String> = SYSINFO_USER_FILES
        .iter()
        .map(|file| (*file).to_string())
        .collect();
    assert_eq!(
        users, expected,
        "the rustynet-cli files mentioning the sysinfo crate drifted"
    );
    for (rel, body) in &files {
        if rel == "main.rs" || !expected.contains(rel) {
            continue;
        }
        let code = code_text(body);
        let total = code.matches(SYSINFO).count();
        let items = sysinfo_use_items(&code);
        let in_items: usize = items.iter().map(|item| item.matches(SYSINFO).count()).sum();
        assert_eq!(
            total, in_items,
            "{rel}: a sysinfo mention outside a use item"
        );
        for item in &items {
            for name in imported_names(item) {
                assert!(
                    INSTALL_SYSINFO_ITEMS.contains(&name.as_str()),
                    "{rel}: imports {SYSINFO}::{name}, outside the reviewed pure-fact items"
                );
            }
        }
    }
}

#[test]
fn reach_helpers_on_synthetic_text() {
    // Mutation caught: following only one call level, reading comment lines
    // as calls, silently ignoring a missing handler, or following only the
    // first of two same-named fns.
    let leaf = [
        "fn leaf() {\n    let _ = ",
        SYSINFO,
        "::system_info();\n}\n",
    ]
    .concat();
    let text = [
        "fn h() {\n    helper();\n}\nfn helper() {\n    leaf();\n}\n",
        leaf.as_str(),
    ]
    .concat();
    let fns = top_level_fns(&text);
    let reached = match reach(&fns, &["h"]) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    for name in ["h", "helper", "leaf"] {
        assert!(reached.contains(name), "reach lost {name}");
    }
    let users = sysinfo_fns(&fns);
    assert!(users.contains("leaf"));
    assert!(reached.intersection(&users).next().is_some());

    let commented = [
        "fn h() {\n    // helper();\n}\nfn helper() {\n    leaf();\n}\n",
        leaf.as_str(),
    ]
    .concat();
    let fns = top_level_fns(&commented);
    let reached = match reach(&fns, &["h"]) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(
        reached.len(),
        1,
        "a commented-out call must not be followed"
    );
    assert!(reached.intersection(&sysinfo_fns(&fns)).next().is_none());

    let err = match reach(&fns, &["absent"]) {
        Ok(_) => panic!("a missing handler must be an error"),
        Err(e) => e,
    };
    assert!(err.contains("handler fn absent not found"), "{err}");

    let dup = "fn h() {\n    dup();\n}\nfn dup() {\n    a();\n}\nfn dup() {\n    b();\n}\nfn a() {}\nfn b() {}\n";
    let fns = top_level_fns(dup);
    let reached = match reach(&fns, &["h"]) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    assert!(
        reached.contains("a") && reached.contains("b"),
        "both same-named fns must be followed"
    );
}

#[test]
fn top_level_fns_parser() {
    // Mutation caught: dropping a visibility/async prefix, treating an
    // indented fn as top level, or losing the nested fn from its parent.
    let text = "pub(crate) fn a() {\n    fn nested() {}\n}\nasync fn b() {}\npub fn c() {}\npub(super) fn d() {}\npub async fn e() {}\npub(crate) async fn f() {}\npub(super) async fn g() {}\nfn h() {}\n";
    let fns = top_level_fns(text);
    let names: Vec<&str> = fns.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c", "d", "e", "f", "g", "h"]);
    let a_body = match fns.iter().find(|(name, _)| name == "a") {
        Some((_, text)) => text,
        None => panic!("fn a missing"),
    };
    assert!(
        a_body.contains("fn nested()"),
        "the nested fn must stay inside its parent's text"
    );
    assert!(!names.contains(&"nested"));
    // Not handled (documented): `const fn`, `extern "C" fn`, `pub(in path) fn`,
    // a column-0 `fn` line inside a multiline string or block comment, and
    // macro-generated fns. main.rs is rustfmt-formatted, so the listed
    // prefixes cover its column-0 fns (hub fact F4).
    // P2 reach gaps (documented, name-based under-approximation): a handler
    // that calls an INDENTED impl method (not a column-0 fn name) is not
    // followed; a call that leaves main.rs and comes back through
    // `crate::execute_*` from another file is not followed; macro-generated
    // fns and names are not seen; fn text boundaries are coarse (items between
    // two column-0 fns, such as impl blocks, consts and statics, belong to the
    // PRECEDING fn; execute_config_subcommand swallows the 12962-line test tail
    // and parse_ops_command holds 3650 lines); the string/char skipper is not a
    // full lexer; the 28 sudo-run execute_ops_* verbs outside the seven unit
    // verbs are not P2 roots (none reaches sysinfo code today); only main.rs is
    // read by P2.
}

#[test]
fn code_text_strips_full_comment_lines_only() {
    // Mutation caught: keeping comment lines, or stripping code lines that
    // merely carry a trailing comment.
    let body = "fn f() {\n    // helper();\n    real(); // trailing\n}";
    let code = code_text(body);
    assert!(!code.contains("// helper()"));
    assert!(code.contains("real(); // trailing"));
}

#[test]
fn called_names_finds_identifiers_before_parens() {
    // Mutation caught: missing a call with spaces before the paren, or
    // collecting path segments that are not the called name.
    let names = called_names("alpha(); beta (); gamma::delta(); let _ = epsilon;");
    let expected: BTreeSet<String> = ["alpha", "beta", "delta"]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    assert_eq!(names, expected);
}

#[test]
fn exec_lines_yield_only_rustynet_ops_verbs() {
    // Mutation caught: accepting rustynetd or non-ops invocations, missing
    // the '-' failure-tolerant prefix, or reading commented-out Exec lines.
    assert_eq!(
        exec_rustynet_ops_verb("ExecStart=/usr/local/bin/rustynet ops refresh-trust"),
        Some("refresh-trust".to_string())
    );
    assert_eq!(
        exec_rustynet_ops_verb("ExecStopPost=-/usr/local/bin/rustynet ops disconnect-cleanup"),
        Some("disconnect-cleanup".to_string())
    );
    assert_eq!(
        exec_rustynet_ops_verb(
            "ExecStartPre=+/usr/local/bin/rustynet ops verify-runtime-binary-custody"
        ),
        Some("verify-runtime-binary-custody".to_string())
    );
    assert_eq!(
        exec_rustynet_ops_verb("ExecStart=/usr/local/bin/rustynetd daemon"),
        None
    );
    assert_eq!(
        exec_rustynet_ops_verb("ExecStart=/usr/bin/test -f /x"),
        None
    );
    assert_eq!(
        exec_rustynet_ops_verb("ExecStart=/usr/local/bin/rustynet info"),
        None
    );
    assert_eq!(
        exec_rustynet_ops_verb("#ExecStart=/usr/local/bin/rustynet ops refresh-trust"),
        None
    );
    assert_eq!(exec_rustynet_ops_verb("Environment=X=1"), None);
}

/// Every identifier (ASCII letter or `_`, then letters, digits, `_`) that
/// occurs OUTSIDE comments, string literals, char literals and raw strings.
/// Ported from the hub-verified reference scanner; an unterminated comment,
/// string, char or raw string is an Err (fail closed).
fn mentioned_names(body: &str) -> Result<BTreeSet<String>, String> {
    let cs: Vec<char> = body.chars().collect();
    let n = cs.len();
    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while i < n {
        let c = cs[i];
        if i + 1 < n && cs[i] == '/' && cs[i + 1] == '/' {
            while i < n && cs[i] != '\n' {
                i += 1;
            }
        } else if i + 1 < n && cs[i] == '/' && cs[i + 1] == '*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && cs[i] == '/' && cs[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && cs[i] == '*' && cs[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err("unterminated block comment".to_string());
            }
        } else if c == '"' {
            i += 1;
            let mut closed = false;
            while i < n {
                if cs[i] == '\\' {
                    i += 2;
                } else if cs[i] == '"' {
                    closed = true;
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err("unterminated string".to_string());
            }
        } else if c == '\'' {
            if i + 1 < n && cs[i + 1] == '\\' {
                i += 3;
                let mut closed = false;
                while i < n {
                    if cs[i] == '\'' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated char".to_string());
                }
            } else if i + 2 < n && cs[i + 2] == '\'' {
                i += 3;
            } else {
                i += 1;
            }
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < n && (cs[i].is_ascii_alphanumeric() || cs[i] == '_') {
                i += 1;
            }
            let w: String = cs[start..i].iter().collect();
            let mut h = 0usize;
            let mut j = i;
            while j < n && cs[j] == '#' {
                h += 1;
                j += 1;
            }
            let is_raw_prefix =
                w == "r" || w == "br" || w == "cr" || ((w == "b" || w == "c") && h > 0);
            if is_raw_prefix && j < n && cs[j] == '"' {
                i = j + 1;
                let mut closed = false;
                while i < n {
                    if cs[i] == '"' {
                        let mut k = i + 1;
                        let mut hashes = 0usize;
                        while k < n && hashes < h && cs[k] == '#' {
                            hashes += 1;
                            k += 1;
                        }
                        if hashes == h {
                            closed = true;
                            i = k;
                            break;
                        }
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated raw string".to_string());
                }
            } else {
                out.insert(w);
            }
        } else {
            i += 1;
        }
    }
    Ok(out)
}

/// Column-0 (or pre-first-fn) lines mentioning the sysinfo crate that are not
/// inside a fn body: a hoisted `use`, `extern crate`, `const` or `impl` would
/// be attributed to the PRECEDING fn's text by top_level_fns, and P3 skips
/// main.rs, so P2 must catch them here.
fn sysinfo_outside_fns(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen_fn = false;
    for (n, line) in src.lines().enumerate() {
        if top_level_fn_name(line).is_some() {
            seen_fn = true;
            continue;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        if line.contains(SYSINFO) && (!seen_fn || !line.starts_with(char::is_whitespace)) {
            out.push(format!("line {}: {}", n + 1, line.trim()));
        }
    }
    out
}

/// systemd joins a line that ends in a backslash with the next one (the
/// backslash becomes a space). A physical line whose trimmed text starts with
/// `#` or `;` is a comment and is skipped (never joined). A trailing joined
/// line without its successor is still emitted.
fn logical_lines(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let joined = match pending.take() {
            Some(mut prev) => {
                prev.push(' ');
                prev.push_str(line);
                prev
            }
            None => line.to_string(),
        };
        if let Some(stripped) = joined.strip_suffix('\\') {
            pending = Some(stripped.to_string());
        } else {
            out.push(joined);
        }
    }
    if let Some(last) = pending {
        out.push(last);
    }
    out
}

/// Fail closed on an Exec line that invokes the rustynet CLI but does not
/// parse into (path, "ops", verb). Ok(None) for a non-Exec line or an Exec
/// line that does not invoke the rustynet CLI.
fn exec_line_verb(line: &str) -> Result<Option<String>, String> {
    let trimmed = line.trim();
    let (key, value) = match trimmed.split_once('=') {
        Some(kv) => kv,
        None => return Ok(None),
    };
    if !key.starts_with("Exec") {
        return Ok(None);
    }
    if let Some(verb) = exec_rustynet_ops_verb(line) {
        return Ok(Some(verb));
    }
    let neutralized = value.replace(['"', '\''], " ");
    for word in neutralized.split_whitespace() {
        if word == "ops" || word == "rustynet" || word.ends_with("/rustynet") {
            return Err(format!("unparsed rustynet CLI invocation: {trimmed}"));
        }
    }
    Ok(None)
}

/// The rustynet ops verbs of (name, body) unit texts, fail closed: an Exec
/// line that invokes the CLI but does not parse is an Err naming the unit.
fn verbs_of_units(units: &[(String, String)]) -> Result<BTreeSet<String>, String> {
    let mut verbs = BTreeSet::new();
    for (name, body) in units {
        for line in logical_lines(body) {
            match exec_line_verb(&line) {
                Ok(Some(verb)) => {
                    verbs.insert(verb);
                }
                Ok(None) => {}
                Err(e) => return Err(format!("{name}: {e}")),
            }
        }
    }
    Ok(verbs)
}

/// Every `rustynet ops` verb of every `*.service` file (and its drop-ins) of
/// the directory. Err if the directory is unreadable, holds no `.service`
/// file, or an Exec line invokes the CLI without parsing.
fn unit_verbs(units_dir: &Path) -> Result<BTreeSet<String>, String> {
    let units = unit_files(units_dir)?;
    verbs_of_units(&units)
}

/// The text of the exactly-one column-0 fn of this name; panics otherwise.
fn column0_fn_text(src: &str, name: &str) -> String {
    let fns = top_level_fns(src);
    let texts: Vec<&str> = fns
        .iter()
        .filter(|(n, _)| n.as_str() == name)
        .map(|(_, text)| text.as_str())
        .collect();
    match texts.as_slice() {
        [only] => (*only).to_string(),
        _ => panic!(
            "expected exactly one column-0 fn {name}, got {}",
            texts.len()
        ),
    }
}

#[test]
fn reach_follows_value_references_and_turbofish() {
    // Mutation caught: following only `ident(` (a value reference `let f =
    // leaf;` or a turbofish call `other::<u8>()` is not followed).
    let text = "fn h() {\n    let f = leaf;\n    other::<u8>();\n}\nfn leaf() {}\nfn other() {}\n";
    let fns = top_level_fns(text);
    let reached = match reach(&fns, &["h"]) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    assert!(
        reached.contains("leaf"),
        "a value reference must be followed"
    );
    assert!(
        reached.contains("other"),
        "a turbofish call must be followed"
    );
}

#[test]
fn reach_ignores_names_in_strings_comments_and_chars() {
    // Mutation caught: following names inside string literals, comments or
    // char literals (the main.rs:12855 "execute ..." trap).
    let text = "fn h() {\n    let _s = \"leaf\";\n    let _t = 1; // other\n    /* helper */\n    let _c = 'x';\n    let _r = r#\"leaf \" other\"#;\n}\nfn leaf() {}\nfn other() {}\nfn helper() {}\n";
    let fns = top_level_fns(text);
    let reached = match reach(&fns, &["h"]) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    let expected: BTreeSet<String> = ["h"].iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        reached, expected,
        "names in strings/comments/chars must not be followed"
    );
}

#[test]
fn mentioned_names_scanner_cases() {
    // Mutation caught: a char literal opening a string, a lifetime swallowed,
    // a nested block comment not hidden, a byte string not hidden, or an
    // unterminated literal/comment/raw-string not erroring.
    let names = |s: &str| match mentioned_names(s) {
        Ok(names) => names,
        Err(e) => panic!("scanner error on {s:?}: {e}"),
    };
    let n = names("fn f() { let _c = '\\''; zed(); }");
    assert!(n.contains("zed"), "the char literal must not open a string");
    let n = names("fn k<'a>(x: &'a str) { zed(x) }");
    assert!(
        n.contains("zed") && n.contains("x"),
        "a lifetime is harmless"
    );
    let n = names("fn f() { /* outer /* hidden */ still */ zed(); }");
    assert!(
        n.contains("zed") && !n.contains("hidden") && !n.contains("outer") && !n.contains("still"),
        "a nested block comment must hide its words"
    );
    let n = names("fn f() { let _s = b\"leaf\"; }");
    assert!(!n.contains("leaf"), "a byte string must hide leaf");
    assert!(mentioned_names("fn f() { let _s = \"leaf; }").is_err());
    assert!(mentioned_names("fn f() { /* leaf }").is_err());
    assert!(mentioned_names("fn f() { let _s = r#\"leaf; }").is_err());
}

#[test]
fn sysinfo_outside_fns_synthetic() {
    // Mutation caught: a hoisted use attributed to the preceding fn, or a
    // pre-first-fn mention, going unseen.
    let clean = "fn a() {}\nfn b() {}\n";
    assert!(sysinfo_outside_fns(clean).is_empty());
    let hoisted = [
        "fn a() {}\n",
        "use ",
        SYSINFO,
        "::system_info;\nfn b() { system_info(); }\n",
    ]
    .concat();
    assert!(!sysinfo_outside_fns(&hoisted).is_empty());
    let before = ["use ", SYSINFO, "::system_info;\nfn a() {}\n"].concat();
    assert!(!sysinfo_outside_fns(&before).is_empty());
    let indented = ["fn a() {\n    let _ = ", SYSINFO, "::system_info();\n}\n"].concat();
    assert!(sysinfo_outside_fns(&indented).is_empty());
    let commented = ["// use ", SYSINFO, "::system_info;\nfn a() {}\n"].concat();
    assert!(sysinfo_outside_fns(&commented).is_empty());
}

#[test]
fn main_rs_has_no_hoisted_sysinfo_item() {
    // Mutation caught: a hoisted `use` of the sysinfo crate at column 0 in
    // main.rs (attributed to the preceding fn, invisible to P2 and P3).
    let src = cli_main_text();
    let fns = top_level_fns(&src);
    assert!(
        fns.len() >= 400,
        "only {} column-0 fns found; a parser that finds nothing must not pass",
        fns.len()
    );
    let hoisted = sysinfo_outside_fns(&src);
    assert!(
        hoisted.is_empty(),
        "main.rs has hoisted sysinfo items: {hoisted:?}"
    );
}

#[test]
fn unit_verbs_fail_closed_on_unparsed_exec() {
    // Mutation caught: the old ignore-the-unparsed behaviour, no continuation
    // join, no ` @` handling, or a substring match on `rustynet` (flags
    // rustynetd).
    let verbs = |body: &str| verbs_of_units(&[("a.service".to_string(), body.to_string())]);
    let ok = match verbs(
        "[Service]\nExecStart=/usr/local/bin/rustynet ops refresh-trust\nExecStartPost=-/usr/local/bin/rustynet ops state-refresh-if-socket-present\n",
    ) {
        Ok(v) => v,
        Err(e) => panic!("plain forms must parse: {e}"),
    };
    let expected: BTreeSet<String> = ["refresh-trust", "state-refresh-if-socket-present"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(ok, expected);
    for body in [
        "ExecStart=/bin/sh -c '/usr/local/bin/rustynet ops evil'\n",
        "ExecStart=/usr/bin/env rustynet ops evil\n",
        "ExecStart=/usr/local/bin/rustynet --quiet ops evil\n",
        "ExecStart=\"/usr/local/bin/rustynet\" ops evil\n",
        "ExecStart=/usr/local/bin/rustynet info\n",
        "ExecStart=/bin/sh \\\n  -c 'rustynet ops evil'\n",
    ] {
        let err = match verbs(body) {
            Ok(v) => panic!("must fail closed on {body:?}, got {v:?}"),
            Err(e) => e,
        };
        assert!(err.contains("a.service"), "{err} lacks the unit name");
    }
    let cont = match verbs("ExecStart=/usr/local/bin/rustynet \\\n  ops refresh-trust\n") {
        Ok(v) => v,
        Err(e) => panic!("continuation must parse: {e}"),
    };
    let cont_expected: BTreeSet<String> =
        ["refresh-trust"].iter().map(|s| (*s).to_string()).collect();
    assert_eq!(cont, cont_expected);
    for body in [
        "ExecStart= @/usr/local/bin/rustynet rustynet ops evil\n",
        "ExecStart=- @/usr/local/bin/rustynet argv0 ops evil\n",
    ] {
        let v = match verbs(body) {
            Ok(v) => v,
            Err(e) => panic!("@ form must parse: {e}"),
        };
        let v_expected: BTreeSet<String> = ["evil"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(v, v_expected);
    }
    let none = match verbs(
        "ExecStart=/usr/local/bin/rustynetd daemon --x 1\nExecStartPre=/usr/bin/test -f /x\nExecStart=/usr/local/bin/rustynet-nas \\\n  --data-root /x\nExecStartPost=/bin/sh -c 'test \"$$(/usr/sbin/sysctl -n net.ipv4.ip_forward)\" = \"1\"'\nEnvironment=X=1\n# ExecStart=/bin/sh -c 'rustynet ops evil'\n",
    ) {
        Ok(v) => v,
        Err(e) => panic!("non-CLI lines must stay Ok(None): {e}"),
    };
    assert!(none.is_empty());
}

#[test]
fn exec_rustynet_ops_verb_handles_at_argv0() {
    // Mutation caught: no ` @` argv0 handling (the second word is argv[0] and
    // must be skipped).
    assert_eq!(
        exec_rustynet_ops_verb("ExecStart= @/usr/local/bin/rustynet rustynet ops evil"),
        Some("evil".to_string())
    );
    assert_eq!(
        exec_rustynet_ops_verb("ExecStart=- @/usr/local/bin/rustynet argv0 ops evil"),
        Some("evil".to_string())
    );
}

#[test]
fn run_command_capture_arms_are_in_the_reviewed_order() {
    // Mutation caught: the two arms swapped (`if candidates(program).is_some()
    // { Command::new(program) } else { crate::root_exec::command(program)? }`),
    // which H1 passes because both needles still exist.
    let body = function_compact(&cli_main_text(), "run_command_capture");
    let a = match body.find("crate::root_exec::candidates(program).is_some()") {
        Some(i) => i,
        None => panic!("run_command_capture no longer consults the root table"),
    };
    let b = match body.find("crate::root_exec::command(program)?") {
        Some(i) => i,
        None => panic!("run_command_capture no longer routes through the resolver"),
    };
    let c = match body.find("Command::new(program)") {
        Some(i) => i,
        None => panic!("run_command_capture lost its bare spawn"),
    };
    assert!(
        a < b && b < c,
        "the table arm must come before the bare else arm"
    );
    let between = &body[b..c];
    assert!(
        between.contains("else"),
        "the bare lookup must be the else arm"
    );
}

#[test]
fn host_facts_reaches_no_spawn_inside_the_sysinfo_library() {
    // Mutation caught: host_facts (used by the root installer) or a helper it
    // reaches gaining a spawning helper such as the `uname` one.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rustynet-sysinfo/src/lib.rs");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => panic!("cannot read {}: {e}", path.display()),
    };
    let cut = match text.find("\n#[cfg(test)]") {
        Some(i) => i,
        None => panic!("sysinfo lib.rs has no column-0 #[cfg(test)] cut"),
    };
    let production = &text[..cut];
    let fns = top_level_fns(production);
    let reached = match reach(&fns, &["host_facts"]) {
        Ok(reached) => reached,
        Err(e) => panic!("{e}"),
    };
    for name in [
        "host_facts",
        "read_os_release",
        "parse_os_release",
        "pkg_family_for",
    ] {
        assert!(reached.contains(name), "reach lost the guard fn {name}");
    }
    let spawns = production.matches("Command::new(").count();
    assert!(
        spawns >= 100,
        "only {spawns} Command::new( in the production part; a wrong cut must not pass vacuously"
    );
    for (name, text) in &fns {
        if reached.contains(name) {
            let code = code_text(text);
            assert!(
                !code.contains("Command::new") && !code.contains("std::process"),
                "reached fn {name} spawns or touches std::process"
            );
        }
    }
}

#[test]
fn only_rustynet_cli_depends_on_the_sysinfo_crate() {
    // Mutation caught: another crate (for example rustynetd, which runs as
    // root) adding the sysinfo crate as a dependency while P3 walks only
    // rustynet-cli/src.
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let dashed = concat!("rustynet", "-", "sysinfo");
    let read = match std::fs::read_dir(&crates_dir) {
        Ok(read) => read,
        Err(e) => panic!("cannot read {}: {e}", crates_dir.display()),
    };
    let mut dependents: BTreeSet<String> = BTreeSet::new();
    for entry in read {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => panic!("cannot read {}: {e}", crates_dir.display()),
        };
        let name = entry.file_name().to_string_lossy().to_string();
        if name == dashed {
            continue;
        }
        let manifest = entry.path().join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = match std::fs::read_to_string(&manifest) {
            Ok(text) => text,
            Err(e) => panic!("cannot read {}: {e}", manifest.display()),
        };
        if text.contains(dashed) || text.contains(SYSINFO) {
            dependents.insert(name);
        }
    }
    let expected: BTreeSet<String> = ["rustynet-cli"].iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        dependents, expected,
        "the crates depending on the sysinfo crate drifted"
    );
}

/// `text` without comments (`//` to the end of the line, nested `/* */`) and
/// without whitespace outside string and char literals; literals are kept
/// verbatim. Err on an unterminated string, char literal or block comment.
/// Limits: a raw string is read as an ordinary string, a lifetime keeps its
/// quote; whitespace removal could join two tokens, which only matters for a
/// pin of reviewed text.
fn code_compact(text: &str) -> Result<String, String> {
    let cs: Vec<char> = text.chars().collect();
    let n = cs.len();
    let mut out = String::new();
    let mut i = 0usize;
    while i < n {
        let c = cs[i];
        if i + 1 < n && c == '/' && cs[i + 1] == '/' {
            while i < n && cs[i] != '\n' {
                i += 1;
            }
        } else if i + 1 < n && c == '/' && cs[i + 1] == '*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && cs[i] == '/' && cs[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && cs[i] == '*' && cs[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err("unterminated block comment".to_string());
            }
        } else if c == '"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if cs[i] == '\\' {
                    i += 2;
                } else if cs[i] == '"' {
                    closed = true;
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err("unterminated string".to_string());
            }
            out.extend(&cs[start..i]);
        } else if c == '\'' {
            if i + 1 < n && cs[i + 1] == '\\' {
                let start = i;
                i += 3;
                let mut closed = false;
                while i < n {
                    if cs[i] == '\'' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err("unterminated char".to_string());
                }
                out.extend(&cs[start..i]);
            } else if i + 2 < n && cs[i + 2] == '\'' {
                out.extend(&cs[i..i + 3]);
                i += 3;
            } else {
                out.push('\'');
                i += 1;
            }
        } else if c.is_whitespace() {
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Ok(out)
}

/// The comment-free, whitespace-free code of the exactly-one column-0 fn
/// `name` of `src`, cut at its closing brace (the first line that is exactly
/// `}`). Panics on a missing fn, a missing brace or a scanner error.
fn function_compact(src: &str, name: &str) -> String {
    let text = column0_fn_text(src, name);
    let end = match text.find("\n}") {
        Some(i) => i + 2,
        None => panic!("fn {name} has no closing brace at column 0"),
    };
    match code_compact(&text[..end]) {
        Ok(code) => code,
        Err(e) => panic!("fn {name}: {e}"),
    }
}

/// The program literal of every probe tuple `(label, "program", vec![..])` in
/// the compact text of capture_managed_dns_failure_diagnostics: the text
/// between `),"` and `",vec![` when it holds no further quote.
fn dns_probe_programs(compact: &str) -> Vec<&str> {
    let mut programs = Vec::new();
    let mut rest = compact;
    while let Some(pos) = rest.find("),\"") {
        let after = &rest[pos + 3..];
        if let Some(end) = after.find("\",vec![") {
            let program = &after[..end];
            if !program.contains('"') {
                programs.push(program);
            }
        }
        rest = after;
    }
    programs
}

/// Reviewer T3: the exact comment-free, whitespace-free code of the helper
/// every root-unit `run_command_capture` caller goes through. The routing guard
/// (`candidates(program).is_some()`), both arms and their order, the single
/// bare spawn and the tail are all part of it; changing any of them needs a
/// human.
const RUN_COMMAND_CAPTURE_CODE: &str = concat!(
    "fnrun_command_capture(program:&str,args:&[&str])->Result<std::process::Output,String>{",
    "letmutcommand=ifcrate::root_exec::candidates(program).is_some(){",
    "crate::root_exec::command(program)?}else{Command::new(program)};",
    "command.args(args).output().map_err(|err|",
    "format!(\"invoke {} {} failed: {err}\",program,args.join(\" \")))}"
);

/// Reviewer M3: the three programs of the probe array of
/// capture_managed_dns_failure_diagnostics, in order. They reach
/// run_command_capture through the one `program` loop variable, which the
/// ratchet's caller pin records only as the shape `program`.
const DNS_FAILURE_PROBE_PROGRAMS: [&str; 3] = ["systemctl", "journalctl", "resolvectl"];

#[test]
fn code_compact_cases() {
    // Mutation caught: a comment (line or nested block) surviving, whitespace
    // inside a string literal dropped, `//` inside a string read as a comment,
    // a char literal or lifetime mangled, or an unterminated literal or
    // comment accepted.
    let compact = |s: &str| match code_compact(s) {
        Ok(code) => code,
        Err(e) => panic!("code_compact error on {s:?}: {e}"),
    };
    assert_eq!(
        compact("fn f() { /* a /* b */ c */ x(); // tail\n y(); }"),
        "fnf(){x();y();}"
    );
    assert_eq!(compact("let s = \"a // b\"; // c"), "lets=\"a // b\";");
    assert_eq!(
        compact("let c = '/'; let d: &'a str = x; let e = '\\''; // z"),
        "letc='/';letd:&'astr=x;lete='\\'';"
    );
    assert!(code_compact("let s = \"oops;").is_err());
    assert!(code_compact("fn f() { /* open").is_err());
    assert!(code_compact("let c = '\\x").is_err());
}

#[test]
fn run_command_capture_code_is_pinned_exactly() {
    // Mutation caught: `.is_some()` changed to `.is_some() && false` at the
    // routing guard (every program bare again; the needle tests still pass),
    // the arms swapped, a second spawn added, or the args/output tail changed;
    // a comment cannot satisfy this pin.
    let code = function_compact(&cli_main_text(), "run_command_capture");
    assert_eq!(
        code, RUN_COMMAND_CAPTURE_CODE,
        "run_command_capture changed; its compact code is now {code}"
    );
}

#[test]
fn dns_probe_programs_extractor_cases() {
    // Mutation caught: an extractor that misses a tuple, accepts a variable
    // where a literal belongs, or accepts text holding a stray quote.
    assert_eq!(
        dns_probe_programs("x(a),\"curl\",vec![b],(c),\"sh\",vec![d]").as_slice(),
        ["curl", "sh"].as_slice()
    );
    assert!(dns_probe_programs("x(a),prog,vec![b]").is_empty());
    assert!(dns_probe_programs("x(a),\"cu\"rl\",vec![b]").is_empty());
}

#[test]
fn dns_failure_probe_programs_are_pinned() {
    // Mutation caught: "journalctl" changed to "curl" (or any probe program
    // swapped, added, dropped or turned into a variable) in the probe array of
    // capture_managed_dns_failure_diagnostics, or the loop calling
    // run_command_capture with a literal instead of the loop variable.
    let code = function_compact(&cli_main_text(), "capture_managed_dns_failure_diagnostics");
    assert_eq!(
        code.matches("run_command_capture(").count(),
        1,
        "the probe loop must hold exactly one run_command_capture call"
    );
    assert!(
        code.contains("run_command_capture(program,&args)"),
        "the probe loop must pass the loop variable `program`"
    );
    let found = dns_probe_programs(&code);
    assert_eq!(
        found.as_slice(),
        DNS_FAILURE_PROBE_PROGRAMS.as_slice(),
        "the probe programs drifted; found {found:?}"
    );
}

#[test]
fn pinned_runtime_rustynet_bin_value_is_pinned() {
    // Mutation caught: the constant changed (for example to "rustynet", a
    // PATH-relative name, or another path): the bare-spawn count and the
    // shape set do not move. No other test pins the value (checked with rmap
    // and grep on the d4b-r2 tree).
    assert_eq!(
        super::PINNED_RUNTIME_RUSTYNET_BIN,
        "/usr/local/bin/rustynet"
    );
}
