//! Spawn-shape audit (test-only; registered at the end of `lib.rs`).
//!
//! Every `Command::new(..)` in PRODUCTION code of the audited source trees
//! (`crates/rustynetd/src`, `crates/rustynet-backend-wireguard/src`,
//! `crates/rustynet-cli/src/install`) and of the single installer files listed
//! in [`AUDITED_FILES`] is judged by the SHAPE of its first argument, never by
//! a list of forbidden spellings:
//!
//! * a string literal (`Command::new("/usr/sbin/nft")`) must be an absolute
//!   path, and
//! * every other first argument (a variable, a helper, `concat!`, `format!`,
//!   a method call on a literal, ...) is a variable-form site, and the
//!   multiset of production sites of a file must equal the file's row in
//!   [`SPAWN_SITES`].
//!
//! A new spawn site, a renamed variable, a literal swapped for a variable, or
//! a variable swapped for a literal therefore changes the table, and a human
//! has to review the site before extending it. Not audited: code inside
//! `#[test]` items, inside items whose `cfg` predicate is true only when
//! `test` is set, and files that are reachable only through such items.
//! `cfg(any(test, feature = "x"))` is production (it is compiled without
//! `test` when the feature is on).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

type Violations = Vec<String>;
type Table<'a> = &'a [(&'a str, &'a [&'a str])];
type Sources = Vec<(String, String)>;

const AUDITED_ROOTS: &[&str] = &[
    "crates/rustynetd/src",
    "crates/rustynet-backend-wireguard/src",
    "crates/rustynet-cli/src/install",
];
/// Single files of a crate whose other files are not audited: the audit reads
/// exactly these, in addition to the trees above. Sorted, and none may lie
/// under an `AUDITED_ROOTS` root (it would be read twice).
const AUDITED_FILES: &[&str] = &[
    "crates/rustynet-cli/src/ops_install_systemd.rs",
    "crates/rustynet-cli/src/ops_install_systemd_exit.rs",
    "crates/rustynet-cli/src/ops_install_systemd_relay.rs",
    "crates/rustynet-cli/src/ops_install_systemd_service.rs",
    "crates/rustynet-cli/src/root_exec.rs",
];
const CONSTRUCTOR: &str = "Command";
const MODIFIERS: &[&str] = &["pub", "async", "unsafe", "extern", "default"];
const ITEM_KEYWORDS: &[&str] = &[
    "fn",
    "mod",
    "use",
    "const",
    "static",
    "type",
    "impl",
    "struct",
    "enum",
    "union",
    "trait",
    "extern",
    "crate",
    "macro_rules",
    "macro",
];
/// A statement attribute on an expression only continues past its own block
/// for an `else` branch. Everything after that is another expression and is
/// audited as production code.
const CONTINUATION_WORDS: &[&str] = &["else"];
/// Words that never name a generic type, so `<Command>::new` behind one of
/// them is a constructor call and never a `Vec<Command>::new()`.
const KEYWORDS: &[&str] = &[
    "as", "async", "await", "box", "break", "const", "continue", "crate", "dyn", "else", "false",
    "fn", "for", "if", "impl", "in", "let", "loop", "match", "move", "mut", "ref", "return",
    "self", "static", "trait", "true", "unsafe", "use", "where", "while", "yield",
];
/// One-character spellings first, then the longer ones (longest match wins).
const PUNCTUATION: &[&str] = &[
    "#", "[", "]", "{", "}", "(", ")", ",", ";", "<", ">", "&", "!", "=", ":", "-", "+", "*", "/",
    "%", "^", "|", ".", "?", "@", "~", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "..", "<<",
    ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "::", "..=",
];

/// Reviewed production spawn sites: one row per file, the sorted multiset of
/// first-argument shapes. A literal is shown as its value in quotes.
const SPAWN_SITES: Table<'_> = &[
    (
        "crates/rustynet-backend-wireguard/src/in_memory.rs",
        &["& wg_binary"],
    ),
    (
        "crates/rustynet-backend-wireguard/src/linux_command.rs",
        &["& resolved"],
    ),
    (
        "crates/rustynet-cli/src/install/acquire.rs",
        &["& cargo_program"],
    ),
    (
        "crates/rustynet-cli/src/install/common.rs",
        &["program", "program"],
    ),
    (
        "crates/rustynet-cli/src/install/live_windows.rs",
        &[
            "& icacls",
            "system32 ( \"WindowsPowerShell\\v1.0\\powershell.exe\" )",
            "system32 ( \"hostname.exe\" )",
        ],
    ),
    ("crates/rustynet-cli/src/install/preflight.rs", &["program"]),
    (
        "crates/rustynet-cli/src/ops_install_systemd.rs",
        &["resolved . as_str ( )"],
    ),
    ("crates/rustynet-cli/src/root_exec.rs", &["& resolved"]),
    (
        "crates/rustynetd/src/daemon.rs",
        &["program", "program_path"],
    ),
    (
        "crates/rustynetd/src/key_material.rs",
        &[
            "& ifconfig_binary",
            "& ip_binary",
            "& wg_binary",
            "& wg_binary",
            "& wg_binary",
        ],
    ),
    ("crates/rustynetd/src/lab_substrate_transit.rs", &["ip"]),
    (
        "crates/rustynetd/src/linux_blind_exit_dataplane.rs",
        &["& ip", "& resolved"],
    ),
    (
        "crates/rustynetd/src/linux_exit_dns_failclosed.rs",
        &["& dig", "& getent", "& nft", "& timeout", "ip", "tcpdump"],
    ),
    ("crates/rustynetd/src/linux_exit_nat_lifecycle.rs", &["nft"]),
    (
        "crates/rustynetd/src/linux_ipv6_leak.rs",
        &["& ping", "& tcpdump", "& tcpdump", "nft"],
    ),
    (
        "crates/rustynetd/src/linux_killswitch_boot.rs",
        &["& nft", "& nft"],
    ),
    (
        "crates/rustynetd/src/linux_service_hardening.rs",
        &["& systemctl"],
    ),
    (
        "crates/rustynetd/src/macos_dns_failclosed.rs",
        &[
            "NETWORKSETUP_BINARY_PATH",
            "REVIEWED_PFCTL_PATH",
            "REVIEWED_SCUTIL_PATH",
        ],
    ),
    (
        "crates/rustynetd/src/macos_exit_dns_failclosed.rs",
        &[
            "\"/sbin/pfctl\"",
            "\"/sbin/route\"",
            "\"/usr/bin/dig\"",
            "\"/usr/bin/dscacheutil\"",
            "\"/usr/sbin/tcpdump\"",
        ],
    ),
    (
        "crates/rustynetd/src/macos_exit_killswitch_precedence.rs",
        &["\"/sbin/pfctl\""],
    ),
    (
        "crates/rustynetd/src/macos_exit_nat_lifecycle.rs",
        &["\"/sbin/pfctl\"", "\"/usr/sbin/sysctl\""],
    ),
    (
        "crates/rustynetd/src/macos_ipv6_leak.rs",
        &[
            "\"/sbin/pfctl\"",
            "\"/sbin/ping6\"",
            "\"/usr/sbin/tcpdump\"",
            "\"/usr/sbin/tcpdump\"",
        ],
    ),
    (
        "crates/rustynetd/src/phase10.rs",
        &[
            "& binary", "& binary", "& binary", "& binary", "& binary", "binary",
        ],
    ),
    ("crates/rustynetd/src/port_mapper.rs", &["\"/sbin/route\""]),
    (
        "crates/rustynetd/src/privileged_helper.rs",
        &["binary", "binary"],
    ),
    (
        "crates/rustynetd/src/shutdown_residue.rs",
        &["\"/usr/sbin/sysctl\""],
    ),
    (
        "crates/rustynetd/src/windows_backend_readiness.rs",
        &["REVIEWED_POWERSHELL_EXE_PATH", "path"],
    ),
    (
        "crates/rustynetd/src/windows_dns_failclosed.rs",
        &["crate::phase10::DEFAULT_WINDOWS_POWERSHELL_BINARY_PATH"],
    ),
    (
        "crates/rustynetd/src/windows_exit_nat_lifecycle.rs",
        &[
            "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\"",
            "crate::phase10::DEFAULT_WINDOWS_NETSH_BINARY_PATH",
        ],
    ),
    (
        "crates/rustynetd/src/windows_killswitch_smoke.rs",
        &["\"C:\\Windows\\System32\\netsh.exe\""],
    ),
    (
        "crates/rustynetd/src/wireguard_go_terminate.rs",
        &["binary"],
    ),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Id,
    Str,
    Chr,
    Num,
    Punct,
}

struct Tok {
    kind: Kind,
    text: String,
    line: usize,
    raw: bool,
}

impl Tok {
    fn is_id(&self, s: &str) -> bool {
        self.kind == Kind::Id && self.text == s
    }

    fn is_punct(&self, s: &str) -> bool {
        self.kind == Kind::Punct && self.text == s
    }
}

fn opt_punct(t: Option<&Tok>, s: &str) -> bool {
    t.is_some_and(|t| t.is_punct(s))
}

fn opt_id(t: Option<&Tok>, s: &str) -> bool {
    t.is_some_and(|t| t.is_id(s))
}

fn is_continuation(t: &Tok) -> bool {
    t.kind == Kind::Id && CONTINUATION_WORDS.contains(&t.text.as_str())
}

struct Form {
    prefix_len: usize,
    hashes: usize,
}

/// A string prefix at `i` (`b".."`, `r".."`, `r#".."#`, `br##".."##`, ...).
fn string_form(cs: &[char], i: usize) -> Option<Form> {
    if !cs[i].is_ascii_alphabetic() {
        return None;
    }
    let mut j = i;
    while j < cs.len() && cs[j].is_ascii_alphabetic() {
        j += 1;
    }
    let letters: String = cs[i..j].iter().collect();
    if !matches!(letters.as_str(), "r" | "b" | "c" | "bc" | "br" | "cr") {
        return None;
    }
    let mut h = j;
    while h < cs.len() && cs[h] == '#' {
        h += 1;
    }
    if cs.get(h) != Some(&'"') || (h != j && !letters.contains('r')) {
        return None;
    }
    Some(Form {
        prefix_len: h - i,
        hashes: h - j,
    })
}

fn block_comment(cs: &[char], i: usize) -> Result<(usize, usize), String> {
    let mut j = i + 2;
    let mut depth = 1;
    let mut newlines = 0;
    while j < cs.len() && depth > 0 {
        if cs[j] == '\n' {
            newlines += 1;
            j += 1;
        } else if cs[j] == '/' && cs.get(j + 1) == Some(&'*') {
            depth += 1;
            j += 2;
        } else if cs[j] == '*' && cs.get(j + 1) == Some(&'/') {
            depth -= 1;
            j += 2;
        } else {
            j += 1;
        }
    }
    if depth > 0 {
        return Err("unterminated block comment".to_string());
    }
    Ok((j, newlines))
}

fn raw_string(cs: &[char], i: usize, form: Form) -> Result<(String, usize, usize), String> {
    let start = i + form.prefix_len + 1;
    let mut j = start;
    let mut newlines = 0;
    while j < cs.len()
        && !(cs[j] == '"' && (0..form.hashes).all(|k| cs.get(j + 1 + k) == Some(&'#')))
    {
        if cs[j] == '\n' {
            newlines += 1;
        }
        j += 1;
    }
    if j >= cs.len() {
        return Err("unterminated raw string".to_string());
    }
    Ok((cs[start..j].iter().collect(), j + 1 + form.hashes, newlines))
}

fn escaped_string(cs: &[char], i: usize) -> Result<(String, usize, usize), String> {
    let mut j = i + 1;
    let mut newlines = 0;
    while j < cs.len() && cs[j] != '"' {
        if cs[j] == '\\' {
            if cs.get(j + 1) == Some(&'\n') {
                newlines += 1;
            }
            j += 2;
        } else {
            if cs[j] == '\n' {
                newlines += 1;
            }
            j += 1;
        }
    }
    if j >= cs.len() {
        return Err("unterminated string literal".to_string());
    }
    Ok((cs[i + 1..j].iter().collect(), j + 1, newlines))
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let cs: Vec<char> = src.chars().collect();
    let n = cs.len();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = 1;
    if n > 2 && cs[0] == '#' && cs[1] == '!' && cs[2] != '[' {
        while i < n && cs[i] != '\n' {
            i += 1;
        }
    }
    while i < n {
        let c = cs[i];
        let mut push = |kind, text: String, raw| {
            toks.push(Tok {
                kind,
                text,
                line,
                raw,
            })
        };
        if c == '\n' {
            line += 1;
            i += 1;
        } else if c.is_whitespace() {
            i += 1;
        } else if c == '/' && cs.get(i + 1) == Some(&'/') {
            while i < n && cs[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && cs.get(i + 1) == Some(&'*') {
            let (next, newlines) = block_comment(&cs, i)?;
            line += newlines;
            i = next;
        } else if let Some(form) = string_form(&cs, i) {
            let (text, next, newlines) = raw_string(&cs, i, form)?;
            push(Kind::Str, text, true);
            line += newlines;
            i = next;
        } else if c == '"' {
            let (text, next, newlines) = escaped_string(&cs, i)?;
            push(Kind::Str, text, false);
            line += newlines;
            i = next;
        } else if c.is_ascii_digit() {
            let start = i;
            loop {
                while i < n && (cs[i].is_ascii_alphanumeric() || cs[i] == '_') {
                    i += 1;
                }
                if !(cs.get(i) == Some(&'.') && cs.get(i + 1).is_some_and(|c| c.is_ascii_digit())) {
                    break;
                }
                i += 1;
            }
            push(Kind::Num, cs[start..i].iter().collect(), false);
        } else if c == '\'' && cs.get(i + 1) == Some(&'\\') {
            let mut j = i + 2;
            while j < n && cs[j] != '\'' && cs[j] != '\n' {
                j += 1;
            }
            if j >= n || cs[j] != '\'' {
                return Err(format!("unterminated character literal at line {line}"));
            }
            push(Kind::Chr, cs[i..=j].iter().collect(), false);
            i = j + 1;
        } else if c == '\'' && cs.get(i + 2) == Some(&'\'') {
            push(Kind::Chr, cs[i..i + 3].iter().collect(), false);
            i += 3;
        } else if c == 'r'
            && cs.get(i + 1) == Some(&'#')
            && cs
                .get(i + 2)
                .is_some_and(|c| c.is_alphabetic() || *c == '_')
        {
            let start = i;
            i += 2;
            while i < n && (cs[i].is_alphanumeric() || cs[i] == '_') {
                i += 1;
            }
            push(Kind::Id, cs[start..i].iter().collect(), false);
        } else if c.is_alphabetic() || c == '_' || c == '\'' {
            let start = i;
            i += 1;
            while i < n && (cs[i].is_alphanumeric() || cs[i] == '_') {
                i += 1;
            }
            push(Kind::Id, cs[start..i].iter().collect(), false);
        } else {
            let rest: String = cs[i..(i + 3).min(n)].iter().collect();
            match PUNCTUATION.iter().rev().find(|p| rest.starts_with(*p)) {
                Some(p) => {
                    push(Kind::Punct, (*p).to_string(), false);
                    i += p.chars().count();
                }
                None => {
                    push(Kind::Punct, c.to_string(), false);
                    i += 1;
                }
            }
        }
    }
    Ok(toks)
}

/// Depth of every token (number of brackets open before it) and, for every
/// bracket token, the index of its partner (`usize::MAX` for other tokens).
fn bracket_prepass(toks: &[Tok]) -> Result<(Vec<usize>, Vec<usize>), String> {
    let mut dep = Vec::with_capacity(toks.len());
    let mut partner = vec![usize::MAX; toks.len()];
    let mut open: Vec<(usize, &str)> = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        dep.push(open.len());
        if t.kind != Kind::Punct {
            continue;
        }
        match t.text.as_str() {
            "(" | "[" | "{" => open.push((i, t.text.as_str())),
            ")" | "]" | "}" => {
                let wants = match t.text.as_str() {
                    ")" => "(",
                    "]" => "[",
                    _ => "{",
                };
                match open.pop() {
                    Some((o, w)) if w == wants => {
                        partner[o] = i;
                        partner[i] = o;
                    }
                    _ => return Err(format!("unbalanced bracket at line {}", t.line)),
                }
            }
            _ => {}
        }
    }
    if let Some((i, _)) = open.pop() {
        return Err(format!("unclosed bracket opened at line {}", toks[i].line));
    }
    Ok((dep, partner))
}

fn in_region(regions: &[(usize, usize)], k: usize) -> bool {
    regions.iter().any(|&(a, b)| a <= k && k < b)
}

/// The comma-separated pieces of `toks[from..to]`, relative to the depth of
/// `toks[from]` (empty pieces are dropped).
fn ranges_between(toks: &[Tok], dep: &[usize], from: usize, to: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if from >= to {
        return out;
    }
    let d = dep[from];
    let mut start = from;
    for i in from..to {
        if dep[i] == d && toks[i].is_punct(",") {
            if start < i {
                out.push((start, i));
            }
            start = i + 1;
        }
    }
    if start < to {
        out.push((start, to));
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Truth {
    Test,
    NotTest,
    Unknown,
}

/// Three-valued meaning of a `cfg` predicate: `Test` only when the predicate
/// is true exactly in test builds. Anything not understood is `Unknown`.
fn truth(toks: &[Tok], dep: &[usize], partner: &[usize], from: usize, to: usize) -> Truth {
    let len = to - from;
    if len == 1 {
        return if toks[from].is_id("test") {
            Truth::Test
        } else {
            Truth::Unknown
        };
    }
    if len == 3 && toks[from + 1].is_punct("=") && toks[to - 1].kind == Kind::Str {
        return Truth::Unknown;
    }
    if len < 3 || !toks[from + 1].is_punct("(") || partner[from + 1] != to - 1 {
        return Truth::Unknown;
    }
    let args = ranges_between(toks, dep, from + 2, to - 1);
    let verdicts: Vec<Truth> = args
        .iter()
        .map(|&(a, b)| truth(toks, dep, partner, a, b))
        .collect();
    let some = |v: Truth| verdicts.contains(&v);
    let every = |v: Truth| !verdicts.is_empty() && verdicts.iter().all(|x| *x == v);
    match toks[from].text.as_str() {
        "all" if some(Truth::Test) => Truth::Test,
        "all" if some(Truth::NotTest) => Truth::NotTest,
        "any" if every(Truth::Test) => Truth::Test,
        "any" if every(Truth::NotTest) => Truth::NotTest,
        "not" if args.len() == 1 => match verdicts[0] {
            Truth::Test => Truth::NotTest,
            Truth::NotTest => Truth::Test,
            Truth::Unknown => Truth::Unknown,
        },
        _ => Truth::Unknown,
    }
}

enum Attr {
    Bare(String),
    Value(String, String),
    Args(String, usize, usize),
    Malformed,
}

fn single_attribute(toks: &[Tok]) -> Attr {
    let Some(first) = toks.first() else {
        return Attr::Malformed;
    };
    if first.kind != Kind::Id {
        return Attr::Malformed;
    }
    let mut name = first.text.clone();
    let mut i = 1;
    while opt_punct(toks.get(i), "::") && toks.get(i + 1).is_some_and(|t| t.kind == Kind::Id) {
        name = toks[i + 1].text.clone();
        i += 2;
    }
    if i == toks.len() {
        return Attr::Bare(name);
    }
    if toks[i].is_punct("=") && i + 2 == toks.len() && toks[i + 1].kind == Kind::Str {
        return match unescape(&toks[i + 1]) {
            Some(value) => Attr::Value(name, value),
            None => Attr::Malformed,
        };
    }
    if toks[i].is_punct("(") && toks.last().is_some_and(|t| t.is_punct(")")) {
        return Attr::Args(name, i + 1, toks.len() - 1);
    }
    Attr::Malformed
}

/// Verdict of ONE attribute group `#[..]` (`open` is its `[`): test-only, and
/// the value of a `#[path = ".."]` attribute.
fn attribute_verdict(
    toks: &[Tok],
    dep: &[usize],
    partner: &[usize],
    open: usize,
    close: usize,
) -> (bool, Option<String>) {
    let mut test_only = false;
    let mut path_attr = None;
    for (a, b) in ranges_between(toks, dep, open + 1, close) {
        match single_attribute(&toks[a..b]) {
            Attr::Bare(name) if name == "test" => test_only = true,
            Attr::Args(name, x, y)
                if name == "cfg" && truth(toks, dep, partner, a + x, a + y) == Truth::Test =>
            {
                test_only = true;
            }
            Attr::Value(name, value) if name == "path" => path_attr = Some(value),
            _ => {}
        }
    }
    (test_only, path_attr)
}

/// Walks the run of outer attribute groups that starts at `k` (`#` `[`).
fn attribute_groups(
    toks: &[Tok],
    dep: &[usize],
    partner: &[usize],
    k: usize,
) -> (usize, bool, Option<String>) {
    let mut i = k;
    let mut test_only = false;
    let mut path_attr = None;
    while opt_punct(toks.get(i), "#") && opt_punct(toks.get(i + 1), "[") {
        let close = partner[i + 1];
        let (t, p) = attribute_verdict(toks, dep, partner, i + 1, close);
        test_only |= t;
        if p.is_some() {
            path_attr = p;
        }
        i = close + 1;
    }
    (i, test_only, path_attr)
}

/// Skips item modifiers (`pub`, `pub(crate)`, `async`, `unsafe`, `extern`,
/// `extern "C"`, `default`).
fn skip_modifiers(toks: &[Tok], dep: &[usize], k: usize) -> usize {
    let mut i = k;
    while toks
        .get(i)
        .is_some_and(|t| t.kind == Kind::Id && MODIFIERS.contains(&t.text.as_str()))
    {
        let d = dep[i];
        i += 1;
        if opt_punct(toks.get(i), "(") {
            i += 1;
            while i < toks.len() && !(dep[i] == d + 1 && toks[i].is_punct(")")) {
                i += 1;
            }
            i += 1;
        } else if toks.get(i).is_some_and(|t| t.kind == Kind::Str) {
            i += 1;
        }
    }
    i
}

/// End (exclusive) of the item that follows a test-only attribute group at
/// `k`. Items end at their `;` or at the `}` of their own block. Anything
/// else (a `let`, an `if`, a field, a match arm, a struct-expression field)
/// ends at the next `,` `)` `]` `}` at its own depth or after its `;`.
fn region_end(toks: &[Tok], dep: &[usize], partner: &[usize], k: usize) -> usize {
    let n = toks.len();
    let d0 = if k < n { dep[k] } else { 0 };
    let m = skip_modifiers(toks, dep, k);
    let is_item = toks
        .get(m)
        .is_some_and(|t| t.kind == Kind::Id && ITEM_KEYWORDS.contains(&t.text.as_str()));
    let mut i = k;
    while i < n {
        if dep[i] != d0 {
            i += 1;
            continue;
        }
        if toks[i].is_punct(";") {
            return i + 1;
        }
        if toks[i].is_punct("{") {
            let end = if partner[i] == usize::MAX {
                n
            } else {
                partner[i] + 1
            };
            if is_item {
                return end;
            }
            i = end;
            if i >= n || !is_continuation(&toks[i]) {
                return i;
            }
            i += 1;
            continue;
        }
        if !is_item && matches!(toks[i].text.as_str(), "," | ")" | "]" | "}") {
            return i;
        }
        i += 1;
    }
    n
}

fn glued(toks: &[Tok], dep: &[usize], d: usize) -> String {
    let words: Vec<String> = toks
        .iter()
        .zip(dep)
        .filter(|(_, x)| **x == d)
        .map(|(t, _)| t.text.clone())
        .collect();
    words.join(" ").replace(" :: ", "::")
}

/// Depth of the item that token `k` belongs to: a closing bracket sits at
/// the depth of its opener.
fn own_depth(dep: &[usize], partner: &[usize], k: usize) -> usize {
    match partner.get(k) {
        Some(open) if *open < k => dep[k] - 1,
        _ => dep[k],
    }
}

/// The item whose block opens at `brace`: `fn NAME`, `mod NAME`,
/// `struct|enum|union|trait NAME`, `macro_rules! NAME`, or `impl <type>`
/// (the text after the last top-level `for`). The item header is everything
/// back to the previous statement or block at the same depth; angle brackets
/// are not bracket tokens, so a `,` or `>` inside `<..>` stays in the header.
/// Anything else (a `match`, a closure, a bare block) has no name.
fn block_label(toks: &[Tok], dep: &[usize], partner: &[usize], brace: usize) -> Option<String> {
    let d = dep[brace];
    let mut start = brace;
    while start > 0 {
        let k = start - 1;
        let own = own_depth(dep, partner, k);
        if own < d {
            break;
        }
        if own == d {
            let t = &toks[k];
            let attribute_end = t.is_punct("]")
                && matches!(partner.get(k), Some(open) if {
                    open.checked_sub(1).and_then(|o| toks.get(o)).is_some_and(|t| t.is_punct("#"))
                });
            if t.is_punct(";") || t.is_punct("{") || t.is_punct("}") || attribute_end {
                break;
            }
        }
        start = k;
    }
    let header = &toks[start..brace];
    let hdep = &dep[start..brace];
    let m = skip_modifiers(header, hdep, 0);
    let named = |k: usize| {
        header
            .get(k)
            .filter(|t| hdep[k] == d && t.kind == Kind::Id)
            .map(|t| t.text.clone())
    };
    let text = header.get(m)?.text.as_str();
    if matches!(text, "fn" | "mod" | "struct" | "enum" | "union" | "trait") {
        return named(m + 1).map(|name| format!("{text} {name}"));
    }
    if text == "macro_rules" {
        return named(m + 2).map(|name| format!("macro_rules! {name}"));
    }
    if text == "impl" {
        let mut after = m + 1;
        for k in m + 1..header.len() {
            if hdep[k] == d && header[k].is_id("for") {
                after = k + 1;
            }
        }
        let mut end = header.len();
        for k in after..header.len() {
            if hdep[k] == d && header[k].is_id("where") {
                end = k;
                break;
            }
        }
        return Some(format!(
            "impl {}",
            glued(&header[after..end], &hdep[after..end], d)
        ));
    }
    None
}

struct Site {
    line: usize,
    where_: String,
    /// Compared with the table: the literal's value in quotes, else the shape.
    shown: String,
    literal: Option<String>,
    is_literal: bool,
}

struct Decl {
    name: String,
    path_attr: Option<String>,
    test_only: bool,
    line: usize,
    /// Directory of the module in which the declaration stands.
    dir: String,
}

struct Frame {
    label: Option<String>,
    close: usize,
}

struct Scanned {
    problems: Violations,
    sites: Vec<Site>,
    decls: Vec<Decl>,
    file_test_only: bool,
    file_dir: String,
    module_dir: String,
    mod_rs: bool,
}

fn current_module_dir<'a>(mod_dirs: &'a [(String, usize)], module_dir: &'a str) -> &'a str {
    mod_dirs.last().map_or(module_dir, |(dir, _)| dir.as_str())
}

fn enclosing_path(frames: &[Frame]) -> String {
    let names: Vec<&str> = frames.iter().filter_map(|f| f.label.as_deref()).collect();
    names.join("::")
}

/// The `<` that closes at the `>` on index `close` (`<Command>::new`).
fn opening_angle(toks: &[Tok], close: usize) -> Option<usize> {
    let mut depth = 0;
    for i in (0..close).rev() {
        if toks[i].is_punct(">") {
            depth += 1;
        } else if toks[i].is_punct("<") {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
        }
    }
    None
}

/// `<Command>::new(..)`: the `>` on index `close` ends a path segment that
/// starts at `<Command>`. The same tokens behind a type name are a generic
/// list (`Vec<Command>::new()`, `Vec::<Command>::new()`) and not a spawn; in
/// every other position (after an operator, a bracket, a keyword) the `<`
/// starts a path segment, so the site is counted.
fn opens_qualified_path(toks: &[Tok], close: usize) -> bool {
    let Some(open) = opening_angle(toks, close) else {
        return false;
    };
    let Some(before) = open.checked_sub(1).and_then(|i| toks.get(i)) else {
        return true;
    };
    if before.is_punct("::") {
        return !toks
            .get(open - 2)
            .is_some_and(|t| t.kind == Kind::Id && !KEYWORDS.contains(&t.text.as_str()));
    }
    before.kind != Kind::Id || KEYWORDS.contains(&before.text.as_str())
}

fn shape(arg: &[Tok]) -> String {
    let words: Vec<String> = arg
        .iter()
        .map(|t| {
            if t.kind == Kind::Str {
                format!("\"{}\"", t.text)
            } else {
                t.text.clone()
            }
        })
        .collect();
    words.join(" ").replace(" :: ", "::")
}

fn site_at(
    toks: &[Tok],
    dep: &[usize],
    partner: &[usize],
    ctor: usize,
    open: usize,
    frames: &[Frame],
) -> Site {
    let close = partner[open];
    let d = dep[open];
    let mut end = close;
    for i in open + 1..close {
        if dep[i] == d + 1 && toks[i].is_punct(",") {
            end = i;
            break;
        }
    }
    let arg = &toks[open + 1..end];
    let string = match arg {
        [s] if s.kind == Kind::Str => Some(s),
        [amp, s] if amp.is_punct("&") && s.kind == Kind::Str => Some(s),
        _ => None,
    };
    let shown = match string {
        Some(s) => format!("\"{}\"", unescape(s).as_deref().unwrap_or("<undecodable>")),
        None => shape(arg),
    };
    Site {
        line: toks[ctor].line,
        where_: enclosing_path(frames),
        shown,
        literal: string.and_then(unescape),
        is_literal: string.is_some(),
    }
}

fn scan_source(path: &str, toks: &[Tok], ctor_names: &BTreeSet<String>) -> Scanned {
    let (file_dir, module_dir, mod_rs) = file_dirs(path);
    let mut out = Scanned {
        problems: Vec::new(),
        sites: Vec::new(),
        decls: Vec::new(),
        file_test_only: false,
        file_dir,
        module_dir,
        mod_rs,
    };
    let (dep, partner) = match bracket_prepass(toks) {
        Ok(x) => x,
        Err(e) => {
            out.problems.push(format!("{path}: {e}"));
            return out;
        }
    };
    let mut regions: Vec<(usize, usize)> = Vec::new();
    let mut frames: Vec<Frame> = Vec::new();
    let mut mod_dirs: Vec<(String, usize)> = Vec::new();
    let n = toks.len();
    let mut k = 0;
    let mut declared_at = usize::MAX;
    while k < n {
        let d = dep[k];
        let t = &toks[k];
        if t.is_punct("#") && opt_punct(toks.get(k + 1), "[") {
            let (j, test_only, path_attr) = attribute_groups(toks, &dep, &partner, k);
            if j < n {
                let end = region_end(toks, &dep, &partner, j);
                let is_module = opt_id(toks.get(j), "mod")
                    && toks.get(j + 1).is_some_and(|t| t.kind == Kind::Id)
                    && opt_punct(toks.get(j + 2), ";");
                if is_module {
                    out.decls.push(Decl {
                        name: toks[j + 1].text.clone(),
                        path_attr,
                        test_only: test_only || in_region(&regions, j),
                        line: toks[j].line,
                        dir: current_module_dir(&mod_dirs, &out.module_dir).to_string(),
                    });
                    declared_at = j;
                } else if path_attr.is_some() {
                    out.problems.push(format!(
                        "{path}:{}: #[path] on a non-module item",
                        toks[j].line
                    ));
                }
                if test_only {
                    regions.push((j, end));
                }
            }
            k = j;
            continue;
        }
        if t.is_punct("#") && opt_punct(toks.get(k + 1), "!") && opt_punct(toks.get(k + 2), "[") {
            let close = partner[k + 2];
            let (test_only, _) = attribute_verdict(toks, &dep, &partner, k + 2, close);
            if test_only {
                if d == 0 {
                    out.file_test_only = true;
                } else if let Some(frame) = frames.last() {
                    regions.push((close + 1, frame.close));
                }
            }
            k = close + 1;
            continue;
        }
        if t.is_punct("{") {
            let label = block_label(toks, &dep, &partner, k);
            if let Some(name) = label.as_deref().and_then(|l| l.strip_prefix("mod ")) {
                let dir = format!(
                    "{}/{}",
                    current_module_dir(&mod_dirs, &out.module_dir),
                    name
                );
                mod_dirs.push((dir, partner[k]));
            }
            frames.push(Frame {
                label,
                close: partner[k],
            });
        } else if t.is_punct("}") {
            frames.pop();
            if mod_dirs.last().is_some_and(|(_, close)| *close == k) {
                mod_dirs.pop();
            }
        }
        if t.is_id("mod")
            && k != declared_at
            && toks.get(k + 1).is_some_and(|t| t.kind == Kind::Id)
            && opt_punct(toks.get(k + 2), ";")
        {
            out.decls.push(Decl {
                name: toks[k + 1].text.clone(),
                path_attr: None,
                test_only: in_region(&regions, k),
                line: toks[k].line,
                dir: current_module_dir(&mod_dirs, &out.module_dir).to_string(),
            });
        }
        if t.kind == Kind::Id && ctor_names.contains(&t.text) {
            let mut p = k + 1;
            if opt_punct(toks.get(p), ">") && opens_qualified_path(toks, p) {
                p += 1;
            }
            if opt_punct(toks.get(p), "::") && opt_id(toks.get(p + 1), "new") {
                let open = p + 2;
                if !opt_punct(toks.get(open), "(") {
                    out.problems.push(format!(
                        "{path}:{}: `{}` constructor is used as a value",
                        t.line, t.text
                    ));
                } else if !in_region(&regions, k) {
                    out.sites
                        .push(site_at(toks, &dep, &partner, k, open, &frames));
                }
            }
        }
        if t.is_id("include")
            && opt_punct(toks.get(k + 1), "!")
            && opt_punct(toks.get(k + 2), "(")
            && !in_region(&regions, k)
        {
            out.problems.push(format!(
                "{path}:{}: include! in production code cannot be audited",
                t.line
            ));
        }
        k += 1;
    }
    out
}

fn collect_aliases(toks: &[Tok], names: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    for w in toks.windows(3) {
        if w[0].kind == Kind::Id
            && names.contains(&w[0].text)
            && w[1].is_id("as")
            && w[2].kind == Kind::Id
            && w[2].text != "_"
        {
            out.insert(w[2].text.clone());
        }
    }
    let mut i = 0;
    while let Some(t) = toks.get(i) {
        if t.is_id("type")
            && toks.get(i + 1).is_some_and(|t| t.kind == Kind::Id)
            && opt_punct(toks.get(i + 2), "=")
        {
            let mut j = i + 3;
            while j < toks.len() && !toks[j].is_punct(";") {
                j += 1;
            }
            if toks[j - 1].kind == Kind::Id && names.contains(&toks[j - 1].text) {
                out.insert(toks[i + 1].text.clone());
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

fn unescape(t: &Tok) -> Option<String> {
    if t.raw {
        return Some(t.text.clone());
    }
    let cs: Vec<char> = t.text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < cs.len() {
        if cs[i] != '\\' {
            out.push(cs[i]);
            i += 1;
            continue;
        }
        let escaped = *cs.get(i + 1)?;
        i += 2;
        match escaped {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            '\n' => {}
            '\\' | '"' | '\'' => out.push(escaped),
            'x' => {
                let digits: String = cs.get(i..i + 2)?.iter().collect();
                i += 2;
                out.push(char::from(u8::from_str_radix(&digits, 16).ok()?));
            }
            'u' => {
                if cs.get(i) != Some(&'{') {
                    return None;
                }
                i += 1;
                let start = i;
                while i < cs.len() && cs[i] != '}' {
                    i += 1;
                }
                let digits: String = cs.get(start..i)?.iter().collect();
                i += 1;
                out.push(char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// `/usr/bin/x`, `C:\Windows\x`, `C:/Windows/x`, `\\server\share`.
fn is_absolute(value: &str) -> bool {
    let cs: Vec<char> = value.chars().collect();
    value.starts_with('/')
        || value.starts_with("\\\\")
        || (cs.len() >= 3
            && cs[0].is_ascii_alphabetic()
            && cs[1] == ':'
            && matches!(cs[2], '/' | '\\'))
}

fn file_dirs(path: &str) -> (String, String, bool) {
    let p = Path::new(path);
    let file_dir = p
        .parent()
        .map_or(String::new(), |d| d.to_string_lossy().to_string());
    let stem = p
        .file_stem()
        .map_or(String::new(), |s| s.to_string_lossy().to_string());
    let mod_rs = matches!(stem.as_str(), "lib" | "main" | "mod");
    let module_dir = if mod_rs {
        file_dir.clone()
    } else if file_dir.is_empty() {
        stem
    } else {
        format!("{file_dir}/{stem}")
    };
    (file_dir, module_dir, mod_rs)
}

/// `a/./b/../c` -> `a/c` (lexical only).
fn normalise(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// The file a `mod NAME;` declaration stands for: `#[path = ".."]` (relative
/// to the inline-module directory for `mod.rs`-like owners, else to the file's
/// own directory), else `NAME.rs` or `NAME/mod.rs` next to the module.
fn module_target(files: &BTreeMap<String, Scanned>, sc: &Scanned, d: &Decl) -> String {
    if let Some(attr) = &d.path_attr {
        let base = if sc.mod_rs {
            d.dir.as_str()
        } else {
            sc.file_dir.as_str()
        };
        return normalise(&format!("{base}/{attr}"));
    }
    let beside = format!("{}/{}.rs", d.dir, d.name);
    let nested = format!("{}/{}/mod.rs", d.dir, d.name);
    if !files.contains_key(&beside) && files.contains_key(&nested) {
        nested
    } else {
        beside
    }
}

/// Marks the files that are reachable only through test-only declarations.
fn resolve_decls(
    files: &BTreeMap<String, Scanned>,
    problems: &mut Violations,
) -> BTreeMap<String, bool> {
    let mut incoming: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for (path, sc) in files {
        for d in &sc.decls {
            let target = module_target(files, sc, d);
            if files.contains_key(&target) {
                incoming
                    .entry(target)
                    .or_default()
                    .push((path.clone(), d.test_only));
            } else {
                problems.push(format!(
                    "{path}:{}: module `{}` resolves to {target}, which is not an audited file",
                    d.line, d.name
                ));
            }
        }
    }
    let mut test_only: BTreeMap<String, bool> = files
        .iter()
        .map(|(p, sc)| (p.clone(), sc.file_test_only))
        .collect();
    loop {
        let newly: Vec<String> = test_only
            .iter()
            .filter(|(path, flag)| {
                !**flag
                    && incoming.get(path.as_str()).is_some_and(|edges| {
                        edges
                            .iter()
                            .all(|(from, test)| *test || test_only.get(from) == Some(&true))
                    })
            })
            .map(|(path, _)| path.clone())
            .collect();
        if newly.is_empty() {
            break;
        }
        for path in newly {
            test_only.insert(path, true);
        }
    }
    test_only
}

fn describe_sites(violations: &mut Violations, path: &str, sc: &Scanned, sorted: &[&str]) {
    for site in &sc.sites {
        violations.push(format!(
            "  source: {}: {} | {}",
            site.line, site.where_, site.shown
        ));
    }
    violations.push(format!("  paste:     ({path:?}, &{sorted:?}),"));
}

fn judge(
    files: &BTreeMap<String, Scanned>,
    test_only: &BTreeMap<String, bool>,
    table: Table<'_>,
) -> Violations {
    let mut violations = Violations::new();
    let mut listed = BTreeSet::new();
    for (path, entries) in table {
        if !listed.insert(*path) {
            violations.push(format!("{path}: listed twice in SPAWN_SITES"));
        }
        if entries.is_empty() {
            violations.push(format!("{path}: SPAWN_SITES row without sites"));
        }
        if !files.contains_key(*path) {
            violations.push(format!(
                "{path}: SPAWN_SITES lists a file that is not audited"
            ));
        }
    }
    for (path, sc) in files {
        violations.extend(sc.problems.iter().cloned());
        let is_test_only = test_only.get(path) == Some(&true);
        let mut source: Vec<&str> = Vec::new();
        if !is_test_only {
            for site in &sc.sites {
                match (&site.literal, site.is_literal) {
                    (None, true) => violations.push(format!(
                        "{path}:{}: production spawn literal cannot be decoded: {} | {}",
                        site.line, site.where_, site.shown
                    )),
                    (Some(value), true) if !is_absolute(value) => violations.push(format!(
                        "{path}:{}: production spawn literal is not an absolute path: {} | {}",
                        site.line, site.where_, site.shown
                    )),
                    _ => {}
                }
                source.push(site.shown.as_str());
            }
        }
        source.sort_unstable();
        let tabled: Option<&[&str]> = table.iter().find(|(p, _)| *p == path).map(|(_, e)| *e);
        if is_test_only {
            if tabled.is_some() {
                violations.push(format!("{path}: test-only file listed in SPAWN_SITES"));
            }
            continue;
        }
        match tabled {
            None => {
                if !source.is_empty() {
                    violations.push(format!(
                        "{path}: {} production spawn site(s) missing from SPAWN_SITES",
                        source.len()
                    ));
                    describe_sites(&mut violations, path, sc, &source);
                }
            }
            Some(row) => {
                let mut sorted: Vec<&str> = row.to_vec();
                sorted.sort_unstable();
                if sorted != source {
                    violations.push(format!(
                        "{path}: production spawn sites differ from SPAWN_SITES (table {}, source {})",
                        sorted.len(),
                        source.len()
                    ));
                    for entry in &sorted {
                        violations.push(format!("  table: {entry}"));
                    }
                    describe_sites(&mut violations, path, sc, &source);
                }
            }
        }
    }
    violations
}

fn audit(sources: &Sources, table: Table<'_>) -> Violations {
    let mut violations = Violations::new();
    let mut token_lists: Vec<(&str, Vec<Tok>)> = Vec::new();
    for (path, src) in sources {
        match lex(src) {
            Ok(toks) => token_lists.push((path, toks)),
            Err(e) => violations.push(format!("{path}: cannot lex: {e}")),
        }
    }
    let mut names: BTreeSet<String> = BTreeSet::from([CONSTRUCTOR.to_string()]);
    let mut aliases: BTreeSet<String> = BTreeSet::new();
    loop {
        for (_, toks) in &token_lists {
            collect_aliases(toks, &names, &mut aliases);
        }
        if aliases.is_subset(&names) {
            break;
        }
        names.extend(aliases.iter().cloned());
    }
    let mut files: BTreeMap<String, Scanned> = BTreeMap::new();
    for (path, toks) in &token_lists {
        files.insert((*path).to_string(), scan_source(path, toks, &names));
    }
    let test_only = resolve_decls(&files, &mut violations);
    violations.extend(judge(&files, &test_only, table));
    violations
}

fn collect_rs_files(dir: &Path, shown: &str, out: &mut Sources) -> Result<(), String> {
    let read = |dir: &Path| -> Result<Vec<std::fs::DirEntry>, String> {
        std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))
    };
    let mut entries = read(dir)?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        let shown_child = format!("{shown}/{name}");
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            if !name.starts_with('.') && name != "target" {
                collect_rs_files(&entry.path(), &shown_child, out)?;
            }
        } else if name.ends_with(".rs") {
            let body =
                std::fs::read_to_string(entry.path()).map_err(|e| format!("{shown_child}: {e}"))?;
            out.push((shown_child, body));
        }
    }
    Ok(())
}

/// The audited trees and single files, as `(path from the workspace root,
/// source)`, sorted by path. Located through `CARGO_MANIFEST_DIR`, so the
/// result does not depend on the working directory.
fn audited_sources() -> Result<Sources, String> {
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").map_err(|e| format!("CARGO_MANIFEST_DIR: {e}"))?;
    let workspace = Path::new(&manifest_dir)
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| "workspace root not found above CARGO_MANIFEST_DIR".to_string())?;
    let mut sources = Vec::new();
    for root in AUDITED_ROOTS {
        collect_rs_files(&workspace.join(root), root, &mut sources)?;
    }
    for file in AUDITED_FILES {
        let body =
            std::fs::read_to_string(workspace.join(file)).map_err(|e| format!("{file}: {e}"))?;
        sources.push((file.to_string(), body));
    }
    sources.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(sources)
}

const A: &str = "crates/rustynetd/src/a.rs";
const B: &str = "crates/rustynetd/src/b.rs";
const LIB: &str = "crates/rustynetd/src/lib.rs";
const NFT: &str = "\"/usr/sbin/nft\"";

fn violations_of(sources: &[(&str, &str)], table: Table<'_>) -> Violations {
    let owned: Sources = sources
        .iter()
        .map(|(path, body)| ((*path).to_string(), (*body).to_string()))
        .collect();
    audit(&owned, table)
}

/// The one violation that must come out of `sources`; anything else fails.
fn single(sources: &[(&str, &str)], table: Table<'_>) -> String {
    let found = violations_of(sources, table);
    match found.as_slice() {
        [only] => only.clone(),
        _ => panic!(
            "expected exactly one violation, got {}:\n{}",
            found.len(),
            found.join("\n")
        ),
    }
}

/// The violation that contains `needle`; it must exist.
fn violation(found: &[String], needle: &str) -> String {
    match found.iter().find(|line| line.contains(needle)) {
        Some(line) => line.clone(),
        None => panic!(
            "no violation containing {needle:?}; got:\n{}",
            found.join("\n")
        ),
    }
}

#[test]
fn non_absolute_literal_in_production_fails() {
    let found = single(
        &[(A, r#"fn f() { let _ = Command::new("nft"); }"#)],
        &[(A, &["\"nft\""])],
    );
    assert_eq!(
        found,
        format!("{A}:1: production spawn literal is not an absolute path: fn f | \"nft\"")
    );
    let found = single(
        &[(A, "fn f() { let _ = Command::new(\"ip\"); }")],
        &[(A, &["\"ip\""])],
    );
    assert_eq!(
        found,
        format!("{A}:1: production spawn literal is not an absolute path: fn f | \"ip\"")
    );
}

#[test]
fn undecodable_literal_in_production_fails() {
    let found = single(
        &[(A, r#"fn f() { let _ = Command::new("\q"); }"#)],
        &[(A, &["\"<undecodable>\""])],
    );
    assert_eq!(
        found,
        format!("{A}:1: production spawn literal cannot be decoded: fn f | \"<undecodable>\"")
    );
}

#[test]
fn absolute_literal_spawn_passes_when_tabled() {
    let found = violations_of(
        &[(A, r#"fn f() { let _ = Command::new("/usr/sbin/nft"); }"#)],
        &[(A, &[NFT])],
    );
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn absolute_literal_is_still_tabled() {
    let found = violations_of(
        &[(A, r#"fn f() { let _ = Command::new("/usr/sbin/nft"); }"#)],
        &[],
    );
    assert_eq!(
        found,
        [
            format!("{A}: 1 production spawn site(s) missing from SPAWN_SITES"),
            format!("  source: 1: fn f | {NFT}"),
            format!("  paste:     ({A:?}, &[{NFT:?}]),"),
        ]
    );
}

#[test]
fn windows_drive_and_unc_literals_are_absolute() {
    let found = violations_of(
        &[(
            A,
            r##"fn f() {
    let _ = Command::new(r"C:\Windows\System32\netsh.exe");
    let _ = Command::new("\\\\server\\share\\x.exe");
    let _ = Command::new("D:/tools/probe.exe");
}"##,
        )],
        &[(
            A,
            &[
                "\"C:\\Windows\\System32\\netsh.exe\"",
                "\"\\\\server\\share\\x.exe\"",
                "\"D:/tools/probe.exe\"",
            ],
        )],
    );
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn concat_spelled_literal_is_a_variable_site() {
    let shape = "concat ! ( \"/usr\" , \"/sbin/x\" )";
    let found = violations_of(
        &[(
            A,
            r#"fn f() { let _ = Command::new(concat!("/usr", "/sbin/x")); }"#,
        )],
        &[(A, &[shape])],
    );
    assert!(found.is_empty(), "{}", found.join("\n"));
    let found = violations_of(
        &[(
            A,
            r#"fn f() { let _ = Command::new(concat!("/usr", "/sbin/x")); }"#,
        )],
        &[(A, &["\"/usr/sbin/x\""])],
    );
    assert_eq!(found.len(), 4, "{}", found.join("\n"));
    assert_eq!(
        found[0],
        format!("{A}: production spawn sites differ from SPAWN_SITES (table 1, source 1)")
    );
    assert_eq!(found[1], "  table: \"/usr/sbin/x\"");
    assert_eq!(found[2], format!("  source: 1: fn f | {shape}"));
}

#[test]
fn cfg_any_with_a_non_test_branch_is_production() {
    let found = violations_of(
        &[(
            A,
            r#"#[cfg(any(test, feature = "lab-substrate"))]
fn hidden_spawn() {
    let helper = std::env::temp_dir().join("x");
    let _ = std::process::Command::new(helper);
}"#,
        )],
        &[],
    );
    assert_eq!(
        found,
        [
            format!("{A}: 1 production spawn site(s) missing from SPAWN_SITES"),
            "  source: 4: fn hidden_spawn | helper".to_string(),
            format!("  paste:     ({A:?}, &[\"helper\"]),"),
        ]
    );
}

#[test]
fn test_only_attributes_are_not_audited() {
    let found = violations_of(
        &[(
            A,
            r#"#[cfg(test)]
mod t {
    fn a() { let _ = Command::new("nft"); }
}
#[test]
fn b() { let _ = Command::new("nft"); }
#[cfg(all(test, target_os = "linux"))]
fn c() { let _ = Command::new("nft"); }
#[cfg(any(test, test))]
fn d() { let _ = Command::new("nft"); }
#[cfg(test)]
#[allow(unused)]
pub(crate) async fn e() -> u8 {
    let _ = Command::new("nft");
    0
}
#[cfg_attr(test, allow(unused))]
#[cfg(test)]
fn g() { let _ = Command::new("nft"); }
"#,
        )],
        &[],
    );
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn cfg_not_test_and_empty_any_are_production() {
    let found = violations_of(
        &[(
            A,
            r#"#[cfg(not(test))]
fn f() { let _ = Command::new("nft"); }
#[cfg(any())]
fn g() { let _ = Command::new("nft"); }
#[cfg(all())]
fn h() { let _ = Command::new("nft"); }
#[cfg(feature = "test-harness")]
fn i() { let _ = Command::new("nft"); }
#[cfg(proc_macro)]
fn j() { let _ = Command::new("nft"); }
#[cfg(tokio::test)]
fn k() { let _ = Command::new("nft"); }
#[cfg(not(any(test, unix)))]
fn l() { let _ = Command::new("nft"); }
#[cfg(any(all(test, unix), feature = "lab-substrate"))]
fn m() { let _ = Command::new("nft"); }
"#,
        )],
        &[(
            A,
            &[
                "\"nft\"", "\"nft\"", "\"nft\"", "\"nft\"", "\"nft\"", "\"nft\"", "\"nft\"",
                "\"nft\"",
            ],
        )],
    );
    let names = ["f", "g", "h", "i", "j", "k", "l", "m"];
    let lines = [2, 4, 6, 8, 10, 12, 14, 16];
    let expected: Vec<String> = lines
        .iter()
        .zip(names)
        .map(|(line, name)| {
            format!(
                "{A}:{line}: production spawn literal is not an absolute path: fn {name} | \"nft\""
            )
        })
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn alias_of_command_is_a_site() {
    let src = r#"use std::process::Command as Cmd;
type C2 = std::process::Command;
fn f(p: &std::path::Path) {
    let _ = Cmd::new(p);
    let _ = C2::new(p);
    let _ = Cmd::new("nft");
}"#;
    let found = single(&[(A, src)], &[(A, &["p", "p", "\"nft\""])]);
    assert_eq!(
        found,
        format!("{A}:6: production spawn literal is not an absolute path: fn f | \"nft\"")
    );
    let found = violations_of(&[(A, src)], &[(A, &["\"nft\""])]);
    assert_eq!(
        violation(&found, "differ from SPAWN_SITES"),
        format!("{A}: production spawn sites differ from SPAWN_SITES (table 1, source 3)")
    );
    let found = single(
        &[(
            A,
            "use std::process::Command as Cmd;\nfn f() { let ctor = Cmd::new; }",
        )],
        &[],
    );
    assert_eq!(
        found,
        format!("{A}:2: `Cmd` constructor is used as a value")
    );
}

#[test]
fn qualified_generic_form_is_a_site_and_vec_generic_is_not() {
    let src = r#"fn f(list: &Vec<Command>) {
    let _ = <Command>::new("/bin/true");
    let _ = Vec::<Command>::new();
    let _ = <Vec<Command>>::new();
}
fn g() -> Command {
    return <Command>::new("/bin/true");
}
fn h() {
    let _ = match <Command>::new("/bin/true") { Ok(_) => (), Err(_) => () };
}"#;
    assert!(
        violations_of(
            &[(A, src)],
            &[(A, &["\"/bin/true\"", "\"/bin/true\"", "\"/bin/true\""])]
        )
        .is_empty()
    );
    assert_eq!(
        violations_of(&[(A, src)], &[]),
        [
            format!("{A}: 3 production spawn site(s) missing from SPAWN_SITES"),
            "  source: 2: fn f | \"/bin/true\"".to_string(),
            "  source: 7: fn g | \"/bin/true\"".to_string(),
            "  source: 10: fn h | \"/bin/true\"".to_string(),
            format!(
                "  paste:     ({A:?}, &[\"\\\"/bin/true\\\"\", \"\\\"/bin/true\\\"\", \"\\\"/bin/true\\\"\"]),"
            ),
        ]
    );
}

#[test]
fn generic_return_types_and_crate_visibility_keep_the_item_label() {
    let src = "pub(crate) fn f() -> Result<u8, String> { let _ = Command::new(\"nft\"); Ok(0) }";
    let found = violations_of(&[(A, src)], &[(A, &["\"nft\""])]);
    assert_eq!(
        found,
        [format!(
            "{A}:1: production spawn literal is not an absolute path: fn f | \"nft\""
        )]
    );
}

#[test]
fn bare_constructor_reference_fails_closed() {
    for src in [
        "fn f() { let ctor = Command::new; }",
        "fn f() { let ctor = std::process::Command::new; }",
        "fn f() { let ctor = <Command>::new; }",
        "fn f() { f(Command::new); }",
    ] {
        let found = single(&[(A, src)], &[]);
        assert_eq!(
            found,
            format!("{A}:1: `Command` constructor is used as a value"),
            "{src}"
        );
    }
}

#[test]
fn helper_and_macro_bodies_are_sites() {
    let src = r#"macro_rules! spawn {
    ($p:expr) => {
        let _ = Command::new($p);
    };
}
fn helper(p: &std::path::Path) {
    let _ = Command::new(p);
}
mod inner {
    pub trait Probe {
        fn probe(&self, bin: &std::path::Path);
    }
    impl Probe for u8 {
        fn probe(&self, bin: &std::path::Path) {
            let _ = Command::new(bin);
        }
    }
}"#;
    assert!(violations_of(&[(A, src)], &[(A, &["$ p", "p", "bin"])]).is_empty());
    assert_eq!(
        violations_of(&[(A, src)], &[]),
        [
            format!("{A}: 3 production spawn site(s) missing from SPAWN_SITES"),
            "  source: 3: macro_rules! spawn | $ p".to_string(),
            "  source: 7: fn helper | p".to_string(),
            "  source: 15: mod inner::impl u8::fn probe | bin".to_string(),
            format!("  paste:     ({A:?}, &[\"$ p\", \"bin\", \"p\"]),"),
        ]
    );
}

#[test]
fn test_only_module_file_is_exempt_and_production_module_is_audited() {
    let (t, p, deeper) = (
        "crates/rustynetd/src/t.rs",
        "crates/rustynetd/src/p.rs",
        "crates/rustynetd/src/t/deeper.rs",
    );
    let sources = [
        (LIB, "#[cfg(test)]\nmod t;\nmod p;\n"),
        (
            t,
            "mod deeper;\nfn f() { let _ = Command::new(\"nft\"); }\n",
        ),
        (deeper, "fn f() { let _ = Command::new(\"nft\"); }\n"),
        (p, "fn f() { let _ = Command::new(\"/usr/sbin/nft\"); }\n"),
    ];
    assert_eq!(
        violations_of(&sources, &[]),
        [
            format!("{p}: 1 production spawn site(s) missing from SPAWN_SITES"),
            format!("  source: 1: fn f | {NFT}"),
            format!("  paste:     ({p:?}, &[{NFT:?}]),")
        ]
    );
    assert!(violations_of(&sources, &[(p, &[NFT])]).is_empty());
    let listed: Table<'_> = &[(p, &[NFT]), (t, &["\"nft\""]), (deeper, &["\"nft\""])];
    assert_eq!(
        violations_of(&sources, listed),
        [
            format!("{t}: test-only file listed in SPAWN_SITES"),
            format!("{deeper}: test-only file listed in SPAWN_SITES"),
        ]
    );
}

#[test]
fn a_file_shared_with_a_production_module_is_production() {
    let (bw_lib, shared) = (
        "crates/rustynet-backend-wireguard/src/lib.rs",
        "crates/rustynetd/src/binary_validation.rs",
    );
    let include =
        "#[cfg(test)]\n#[path = \"../../rustynetd/src/binary_validation.rs\"]\nmod shared;\n";
    let body = "fn f() { let _ = Command::new(\"nft\"); }\n";
    let found = violations_of(
        &[
            (bw_lib, include),
            (LIB, "pub mod binary_validation;\n"),
            (shared, body),
        ],
        &[],
    );
    assert_eq!(
        found[0],
        format!("{shared}:1: production spawn literal is not an absolute path: fn f | \"nft\"")
    );
    let found = violations_of(
        &[
            (bw_lib, include),
            (LIB, "#[cfg(test)]\nmod binary_validation;\n"),
            (shared, body),
        ],
        &[],
    );
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn module_files_outside_the_audited_trees_fail_closed() {
    let src = "#[path = \"../../elsewhere/x.rs\"]\nmod x;\nmod missing;\n#[cfg(test)]\nmod also_missing;\n";
    assert_eq!(
        violations_of(&[(LIB, src)], &[]),
        [
            format!(
                "{LIB}:2: module `x` resolves to crates/elsewhere/x.rs, which is not an audited file"
            ),
            format!(
                "{LIB}:3: module `missing` resolves to crates/rustynetd/src/missing.rs, which is not an audited file"
            ),
            format!(
                "{LIB}:5: module `also_missing` resolves to crates/rustynetd/src/also_missing.rs, which is not an audited file"
            ),
        ]
    );
}

#[test]
fn path_attr_on_a_non_module_item_fails_closed() {
    assert_eq!(
        single(&[(A, "#[path = \"x.rs\"]\nfn f() {}\n")], &[]),
        format!("{A}:2: #[path] on a non-module item")
    );
}

#[test]
fn extra_table_rows_fail() {
    let z = "crates/rustynetd/src/zz.rs";
    let found = violations_of(&[(A, "fn f() {}")], &[(A, &["x"]), (z, &["y"])]);
    assert_eq!(
        found,
        [
            format!("{z}: SPAWN_SITES lists a file that is not audited"),
            format!("{A}: production spawn sites differ from SPAWN_SITES (table 1, source 0)"),
            "  table: x".to_string(),
            format!("  paste:     ({A:?}, &[]),"),
        ]
    );
    assert_eq!(
        single(&[(A, "fn f() {}")], &[(A, &[])]),
        format!("{A}: SPAWN_SITES row without sites")
    );
}

#[test]
fn renamed_variable_or_new_site_changes_the_table() {
    let src = "fn f(nft_binary: &std::path::Path) { let _ = Command::new(&nft_binary); }\n";
    let found = violations_of(&[(A, src)], &[(A, &["nft"])]);
    assert_eq!(found.len(), 4, "{}", found.join("\n"));
    assert_eq!(
        found[0],
        format!("{A}: production spawn sites differ from SPAWN_SITES (table 1, source 1)")
    );
    assert_eq!(found[1], "  table: nft");
    assert_eq!(found[2], "  source: 1: fn f | & nft_binary");
    assert_eq!(
        violation(&found, "paste:"),
        format!("  paste:     ({A:?}, &[\"& nft_binary\"]),")
    );
    let grown = violations_of(
        &[(
            A,
            "fn f() { let _ = Command::new(a); let _ = Command::new(a); }",
        )],
        &[(A, &["a"])],
    );
    assert_eq!(
        violation(&grown, "differ from SPAWN_SITES"),
        format!("{A}: production spawn sites differ from SPAWN_SITES (table 1, source 2)")
    );
}

#[test]
fn duplicate_table_rows_fail() {
    let found = single(
        &[(A, r#"fn f() { let _ = Command::new("/usr/sbin/nft"); }"#)],
        &[(A, &[NFT]), (A, &[NFT])],
    );
    assert_eq!(found, format!("{A}: listed twice in SPAWN_SITES"));
}

#[test]
fn unbalanced_and_unterminated_sources_fail_closed() {
    let found = violations_of(
        &[
            (A, "fn f() { let _ = Command::new(\"nft\"; }"),
            (B, "fn g() { let s = \"abc; }"),
        ],
        &[],
    );
    assert_eq!(
        found,
        [
            format!("{B}: cannot lex: unterminated string literal"),
            format!("{A}: unbalanced bracket at line 1")
        ]
    );
    assert_eq!(
        single(
            &[(A, "fn f() { if x { let _ = Command::new(\"nft\"); ")],
            &[]
        ),
        format!("{A}: unclosed bracket opened at line 1")
    );
}

#[test]
fn comment_and_string_text_is_not_code() {
    let src = r##"// Command::new("nft")
/* Command::new("nft") /* nested Command::new("nft") */
   still a comment: Command::new("nft") */
#![allow(dead_code)]
use std::process::Command;
const RAW: &str = r#"Command::new("nft")"#;
const PREFIXED: &[u8] = b"Command::new(\"nft\")";
fn f<'a>(lifetime: &'a char, r#fn: u8) -> Option<Command> {
    let quote = '\'';
    let _ = (lifetime, quote, r#fn, RAW, PREFIXED);
    let needle = "Command::new(\"nft\") /* not a comment */";
    if RAW.contains("/*") || needle.len() > 2 {
        return None;
    }
    let _ = include_str!("probe.rs");
    Some(Command::new("/usr/sbin/nft"))
}
"##;
    let found = violations_of(&[(A, src)], &[(A, &[NFT])]);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn include_macro_fails_closed() {
    assert_eq!(
        single(&[(A, "fn f() { include!(\"x.rs\"); }")], &[]),
        format!("{A}:1: include! in production code cannot be audited")
    );
    assert!(violations_of(&[(A, "#[cfg(test)]\nfn t() { include!(\"x.rs\"); }")], &[]).is_empty());
}

#[test]
fn test_region_ends_at_the_next_item() {
    let src = r#"fn f(flag: bool) {
    #[cfg(test)]
    let probe: u8 = 1;
    let _ = probe;
    #[cfg(test)]
    if flag {
        let _ = Command::new("/bin/true");
    }
    #[cfg(test)]
    let gated = || {
        let _ = Command::new("/bin/true");
    };
    let _ = gated;
    #[cfg(test)]
    let _ = (1, { Command::new("/bin/true"); });
    let _ = Command::new("nft");
    let _ = { 1 } + { let _ = Command::new("/bin/true"); 0 };
}"#;
    assert_eq!(
        single(&[(A, src)], &[(A, &["\"nft\"", "\"/bin/true\""])]),
        format!("{A}:16: production spawn literal is not an absolute path: fn f | \"nft\"")
    );
}

#[test]
fn inner_cfg_test_marks_the_rest_of_its_block_test_only() {
    let src = r#"mod m {
    #![cfg(test)]
    fn f() { let _ = Command::new("nft"); }
}
fn g() { let _ = Command::new("nft"); }
"#;
    assert_eq!(
        single(&[(A, src)], &[(A, &["\"nft\""])]),
        format!("{A}:5: production spawn literal is not an absolute path: fn g | \"nft\"")
    );
    assert!(
        violations_of(
            &[(
                A,
                "#![cfg(test)]\nfn f() { let _ = Command::new(\"nft\"); }\n"
            )],
            &[]
        )
        .is_empty()
    );
    let whole_file_is_production = "#![cfg(any(test, feature = \"x\"))]\nfn f() { let _ = Command::new(\"/usr/sbin/nft\"); }\n";
    assert_eq!(
        violation(
            &violations_of(&[(A, whole_file_is_production)], &[]),
            "missing from SPAWN_SITES"
        ),
        format!("{A}: 1 production spawn site(s) missing from SPAWN_SITES")
    );
}

#[test]
fn bare_systemctl_in_an_audited_installer_file_is_a_violation() {
    // Mutation caught: the installer files dropped from the audit (a bare
    // systemctl spawn would go unjudged).
    let found = violations_of(
        &[(
            "crates/rustynet-cli/src/ops_install_systemd_exit.rs",
            "fn f() { let _ = Command::new(\"systemctl\"); }",
        )],
        &[],
    );
    violation(&found, "not an absolute path");
}

#[test]
fn audited_files_are_well_formed_and_present() {
    // Mutation caught: an unsorted or duplicate AUDITED_FILES entry, a file
    // listed both as a single file and under a root (read twice), or a listed
    // file that no longer exists.
    let mut previous: Option<&str> = None;
    for file in AUDITED_FILES {
        assert!(file.ends_with(".rs"), "{file} must be a Rust source");
        assert!(
            !AUDITED_ROOTS.iter().any(|root| file.starts_with(root)),
            "{file} lies under an audited root and would be read twice"
        );
        assert!(
            previous.is_none_or(|seen| seen < *file),
            "AUDITED_FILES is not sorted and unique at {file}"
        );
        previous = Some(file);
    }
    let sources = real_sources();
    for file in AUDITED_FILES {
        assert!(
            sources.iter().any(|(path, _)| path == file),
            "{file} is not among the audited sources"
        );
    }
}

#[test]
fn installer_spawns_all_go_through_root_exec() {
    // Mutation caught: one site reverted to a bare literal (the audit AND
    // this pin fail), or a second spawn added to an installer file.
    let sources = real_sources();
    let production_of = |path: &str| -> String {
        let (_, body) = sources
            .iter()
            .find(|(name, _)| name == path)
            .unwrap_or_else(|| panic!("{path} is not audited"));
        body.split("\n#[cfg(test)]\n")
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    let main = production_of("crates/rustynet-cli/src/ops_install_systemd.rs");
    assert_eq!(
        main.matches("crate::root_exec::command(").count(),
        6,
        "ops_install_systemd.rs must route six spawns through root_exec"
    );
    assert_eq!(
        main.matches("Command::new(").count(),
        1,
        "ops_install_systemd.rs keeps only the self re-exec spawn"
    );
    assert!(main.contains("Command::new(resolved.as_str())"));
    for sibling in [
        "crates/rustynet-cli/src/ops_install_systemd_exit.rs",
        "crates/rustynet-cli/src/ops_install_systemd_relay.rs",
        "crates/rustynet-cli/src/ops_install_systemd_service.rs",
    ] {
        let body = production_of(sibling);
        assert_eq!(
            body.matches("crate::root_exec::command(\"systemctl\")?")
                .count(),
            1,
            "{sibling} must route its one systemctl spawn through root_exec"
        );
        assert_eq!(
            body.matches("Command::new(").count(),
            0,
            "{sibling} must hold no direct spawn"
        );
    }
}

/// Known root-run installer spawns that the audit does NOT cover yet, each with
/// the date it was recorded and why. Sorted by path. An entry must be deleted
/// once its file is audited or its spawn is gone (the honesty test below).
/// V1.1 backlog: the macOS launchctl sites and the write-daemon-env site.
const NOT_COVERED_INSTALLERS: &[(&str, &str, &str)] = &[
    (
        "crates/rustynet-cli/src/ops_install_macos_anchor.rs",
        "2026-11-25",
        "NOT COVERED: bare Command::new(\"launchctl\") at line 334; macOS sudo has no secure_path; V1.1 backlog",
    ),
    (
        "crates/rustynet-cli/src/ops_install_macos_exit.rs",
        "2026-11-25",
        "NOT COVERED: bare Command::new(\"launchctl\") at line 271; macOS sudo has no secure_path; V1.1 backlog",
    ),
    (
        "crates/rustynet-cli/src/ops_install_macos_relay.rs",
        "2026-11-25",
        "NOT COVERED: bare Command::new(\"launchctl\") at line 264; macOS sudo has no secure_path; V1.1 backlog",
    ),
    (
        "crates/rustynet-cli/src/ops_write_daemon_env.rs",
        "2026-11-25",
        "NOT COVERED: Command::new(rustynet_bin) at line 169 (write-daemon-env); not an ops_install_* file but a known root-run spawn; V1.1 backlog",
    ),
];

/// Pure scan: which bare file names are ops_install_*.rs installer modules that
/// neither AUDITED_FILES nor the NOT-COVERED list accounts for? Sorted result.
fn unlisted_installer_files(
    names: &[String],
    audited: &[&str],
    not_covered: &[&str],
) -> Vec<String> {
    let mut unlisted = Vec::new();
    for name in names {
        if !name.starts_with("ops_install_") || !name.ends_with(".rs") {
            continue;
        }
        let path = format!("crates/rustynet-cli/src/{name}");
        if !audited.contains(&path.as_str()) && !not_covered.contains(&path.as_str()) {
            unlisted.push(name.clone());
        }
    }
    unlisted.sort();
    unlisted
}

#[test]
fn unlisted_installer_scan_reports_only_unlisted_installers() {
    // Mutation caught: a scan that never reports (vacuous), or a prefix /
    // suffix mistake that misses a new ops_install_*.rs module.
    let names: Vec<String> = [
        "ops_install_systemd.rs",
        "ops_install_systemd_newunit.rs",
        "ops_install_macos_exit.rs",
        "ops_other.rs",
        "notes.txt",
    ]
    .iter()
    .map(|name| (*name).to_string())
    .collect();
    let unlisted = unlisted_installer_files(
        &names,
        &["crates/rustynet-cli/src/ops_install_systemd.rs"],
        &["crates/rustynet-cli/src/ops_install_macos_exit.rs"],
    );
    assert_eq!(unlisted, vec!["ops_install_systemd_newunit.rs".to_string()]);
}

#[test]
fn every_installer_module_is_audited_or_explicitly_not_covered() {
    // Mutation caught: a new ops_install_*.rs installer module that nobody
    // audits (its root-run spawns would go unjudged).
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("CARGO_MANIFEST_DIR: {e}"));
    let workspace = Path::new(&manifest_dir)
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("workspace root not found above CARGO_MANIFEST_DIR"));
    let cli_src = workspace.join("crates/rustynet-cli/src");
    let entries = std::fs::read_dir(&cli_src)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", cli_src.display()));
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("cannot read a dir entry: {e}"));
        names.push(entry.file_name().to_string_lossy().to_string());
    }
    let not_covered: Vec<&str> = NOT_COVERED_INSTALLERS
        .iter()
        .map(|(path, _, _)| *path)
        .collect();
    let unlisted = unlisted_installer_files(&names, AUDITED_FILES, &not_covered);
    assert!(
        unlisted.is_empty(),
        "unaudited installer modules: {unlisted:?}; add each to AUDITED_FILES or to NOT_COVERED_INSTALLERS with a date and a reason"
    );
}

#[test]
fn not_covered_installers_list_is_honest() {
    // Mutation caught: a dead or dishonest NOT-COVERED entry (stale path,
    // missing date/reason, a file already audited, or a spawn removed).
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("CARGO_MANIFEST_DIR: {e}"));
    let workspace = Path::new(&manifest_dir)
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("workspace root not found above CARGO_MANIFEST_DIR"));
    let mut previous: Option<&str> = None;
    for (path, date, reason) in NOT_COVERED_INSTALLERS {
        assert!(
            previous.is_none_or(|seen| seen < *path),
            "NOT_COVERED_INSTALLERS is not sorted and unique at {path}"
        );
        previous = Some(path);
        let bytes = date.as_bytes();
        assert_eq!(bytes.len(), 10, "date {date:?} must have shape YYYY-MM-DD");
        assert_eq!(
            bytes.get(4),
            Some(&b'-'),
            "date {date:?} must have shape YYYY-MM-DD"
        );
        assert_eq!(
            bytes.get(7),
            Some(&b'-'),
            "date {date:?} must have shape YYYY-MM-DD"
        );
        for (i, byte) in bytes.iter().enumerate() {
            if i == 4 || i == 7 {
                continue;
            }
            assert!(
                byte.is_ascii_digit(),
                "date {date:?} must have shape YYYY-MM-DD"
            );
        }
        assert!(
            reason.starts_with("NOT COVERED"),
            "reason for {path} must start with NOT COVERED"
        );
        assert!(reason.len() > 20, "reason for {path} must explain the gap");
        assert!(
            !AUDITED_FILES.contains(path),
            "{path} is already audited; delete its NOT-COVERED entry"
        );
        assert!(
            !AUDITED_ROOTS.iter().any(|root| path.starts_with(root)),
            "{path} lies under an audited root; delete its NOT-COVERED entry"
        );
        let body = std::fs::read_to_string(workspace.join(path))
            .unwrap_or_else(|e| panic!("{path} must exist in the workspace: {e}"));
        assert!(
            body.contains("Command::new("),
            "{path} no longer holds a Command::new( site; delete its NOT-COVERED entry"
        );
    }
}

fn real_sources() -> Sources {
    match audited_sources() {
        Ok(sources) => sources,
        Err(e) => panic!("cannot read the audited sources: {e}"),
    }
}

/// The audit reads every source of the audited trees and single files, by
/// absolute path, in a fixed order: the result cannot depend on the working
/// directory.
#[test]
fn audited_sources_cover_both_crates_in_a_fixed_order() {
    let sources = real_sources();
    assert!(sources.len() > 100, "only {} audited files", sources.len());
    assert!(
        sources.iter().all(|(path, _)| {
            AUDITED_ROOTS.iter().any(|root| path.starts_with(root))
                || AUDITED_FILES.contains(&path.as_str())
        }),
        "a path outside the audited roots and files"
    );
    for expected in [
        "crates/rustynetd/src/linux_exit_dns_failclosed.rs",
        "crates/rustynetd/src/daemon_observed_address.rs",
        "crates/rustynetd/src/enrollment_revocation/tests.rs",
        "crates/rustynet-backend-wireguard/src/lib.rs",
        "crates/rustynet-backend-wireguard/src/userspace_shared/engine.rs",
        "crates/rustynet-cli/src/ops_install_systemd.rs",
        "crates/rustynet-cli/src/root_exec.rs",
        "crates/rustynet-cli/src/install/common.rs",
    ] {
        assert!(
            sources.iter().any(|(path, _)| path == expected),
            "{expected} is not audited"
        );
    }
    for pair in sources.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "audited sources are not sorted: {} {}",
            pair[0].0,
            pair[1].0
        );
    }
}

/// The reviewed table itself: sorted rows over audited files, sorted unique
/// entries, and the measured size of the inventory it has to hold.
#[test]
fn spawn_sites_table_is_well_formed() {
    let sources = real_sources();
    let known: BTreeSet<&str> = sources.iter().map(|(path, _)| path.as_str()).collect();
    let mut previous: Option<&str> = None;
    let (mut literals, mut variable) = (0, 0);
    for (path, entries) in SPAWN_SITES {
        assert!(
            known.contains(path),
            "SPAWN_SITES lists {path}, which is not an audited file"
        );
        assert!(
            previous.is_none_or(|seen| seen < *path),
            "SPAWN_SITES is not sorted by path at {path}"
        );
        previous = Some(path);
        assert!(!entries.is_empty(), "SPAWN_SITES row without sites: {path}");
        // Two sites may share one shape (a multiset); the order may not decrease.
        for pair in entries.windows(2) {
            assert!(
                pair[0] <= pair[1],
                "SPAWN_SITES entries for {path} are not sorted: {pair:?}"
            );
        }
        for entry in *entries {
            if entry.starts_with('"') {
                literals += 1;
            } else {
                variable += 1;
            }
        }
    }
    assert!(
        SPAWN_SITES
            .iter()
            .any(|(path, _)| path.starts_with("crates/rustynetd/src/"))
    );
    assert!(
        SPAWN_SITES
            .iter()
            .any(|(path, _)| path.starts_with("crates/rustynet-backend-wireguard/src/"))
    );
    assert!(
        SPAWN_SITES
            .iter()
            .any(|(path, _)| path.starts_with("crates/rustynet-cli/src/"))
    );
    assert_eq!(literals, 16, "literal-form production spawn sites tabled");
    assert_eq!(variable, 51, "variable-form production spawn sites tabled");
}

/// THE gate: every production `Command::new(` of both crates is either an
/// absolute literal or a tabled variable-form site, and nothing is tabled
/// that is not there.
#[test]
fn production_source_matches_the_spawn_table() {
    let found = audit(&real_sources(), SPAWN_SITES);
    assert!(
        found.is_empty(),
        "production spawn sites drifted from SPAWN_SITES:\n{}",
        found.join("\n")
    );
}

mod ratchet;
