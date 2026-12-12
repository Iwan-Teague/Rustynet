//! Ratchet pins for owner decision D4 (RN-20), 2026-11-25.
//!
//! Test-only child of `spawn_shape_audit`. Reuses the audit's own lexer and
//! scanner to count PRODUCTION spawn sites whose first argument is not an
//! absolute string literal, and refuses any drift from the reviewed pins:
//! growth needs a human decision, shrinkage must lower the pin in the same
//! change. This module itself spawns nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{
    CONSTRUCTOR, Scanned, Sources, Tok, Violations, bracket_prepass, collect_aliases,
    collect_rs_files, is_absolute, lex, resolve_decls, scan_source, shape as render_shape, site_at,
};

/// The first half of `audit()` (lex EVERY source, because a `Command` alias
/// may be declared in any sibling file; collect constructor aliases over all
/// of them, scan only the counted files, resolve module declarations), then
/// the report of production sites: the
/// sorted bare (non-absolute) sites and the count of absolute-literal sites.
/// Fails closed: a lex error of a lexed source, a scanner problem, or (only
/// with `strict_modules`) an unresolved module declaration is an error, never
/// a silently smaller report.
fn site_report(
    sources: &Sources,
    counted: &dyn Fn(&str) -> bool,
    strict_modules: bool,
) -> Result<SiteReport, String> {
    let mut problems: Violations = Vec::new();
    let mut token_lists: Vec<(&str, Vec<Tok>)> = Vec::new();
    for (path, src) in sources {
        match lex(src) {
            Ok(toks) => token_lists.push((path, toks)),
            Err(e) => problems.push(format!("{path}: cannot lex: {e}")),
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
        if counted(path) {
            files.insert((*path).to_string(), scan_source(path, toks, &names));
        }
    }
    for sc in files.values() {
        problems.extend(sc.problems.iter().cloned());
    }
    let mut module_problems: Violations = Vec::new();
    let test_only = resolve_decls(&files, &mut module_problems);
    if strict_modules {
        problems.extend(module_problems);
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    let mut bare: Vec<BareSite> = Vec::new();
    let mut absolute = 0usize;
    let mut per_file: BTreeMap<String, FileSites> = BTreeMap::new();
    for (path, sc) in &files {
        if test_only.get(path) == Some(&true) {
            continue;
        }
        let mut file_bare: Vec<BareSite> = Vec::new();
        let mut file_absolute = 0usize;
        for site in &sc.sites {
            // An undecodable literal counts as bare: fail closed.
            if !site.is_literal || site.literal.as_deref().is_none_or(|v| !is_absolute(v)) {
                file_bare.push((site.where_.clone(), site.shown.clone()));
            } else {
                file_absolute += 1;
            }
        }
        file_bare.sort();
        bare.extend_from_slice(&file_bare);
        absolute += file_absolute;
        if !file_bare.is_empty() || file_absolute > 0 {
            per_file.insert(
                path.clone(),
                FileSites {
                    bare: file_bare,
                    absolute: file_absolute,
                },
            );
        }
    }
    bare.sort();
    Ok(SiteReport {
        bare,
        absolute,
        per_file,
    })
}

/// Exact in both directions: equal passes, growth and shrinkage both refuse,
/// and every refusal names the label, the found count and the pin.
fn check_pin(label: &str, found: usize, pin: usize) -> Result<(), String> {
    if found == pin {
        return Ok(());
    }
    if found > pin {
        return Err(format!(
            "{label}: bare production spawn count grew from {pin} to {found}; a new bare spawn needs a human decision (owner decision D4, RN-20)"
        ));
    }
    Err(format!(
        "{label}: bare production spawn count shrank from {pin} to {found}; lower the pin in the same change"
    ))
}

/// Owner decision D4(c), 2026-11-25 (RN-20): rustynet-sysinfo holds exactly
/// 127 production spawns of bare program names (126 bare literals in lib.rs
/// plus the one variable-form spawn in diagnostics.rs). They are NOT root-run
/// code: the cli reach audit (sysinfo_reach_audit.rs P2/P3) checks only that
/// none of the SEVEN root-unit handlers of main.rs reaches sysinfo code and
/// which files name the crate; the other execute_ops_* verbs are sudo-run and
/// are not P2 roots. The pin is exact in both directions; changing it needs a
/// human decision.
const SYSINFO_BARE_SPAWN_PIN: usize = 127;

/// Owner decision D4(e), 2026-11-25 (RN-20): after nine main.rs spawns were
/// routed through crate::root_exec::command (only two of them,
/// ensure_systemd_resolved_active and run_resolvectl_action, are reached from
/// a unit handler; the other seven are sudo-run ops verbs), exactly 13
/// production sites of crates/rustynet-cli/src/main.rs are not absolute
/// literals (8 bare literals + 5 variable forms). These are main.rs spawns not
/// routed to the resolver; includes helper spawns reached from root units
/// (run_command_capture's else arm and command_available, reached from
/// disconnect-cleanup and clear-managed-dns-routing). Changing the pin needs a
/// human.
const CLI_MAIN_BARE_SPAWN_PIN: usize = 13;

/// One real tree (a directory of `.rs` files, or a single file), as sources
/// with workspace-relative paths, located through `CARGO_MANIFEST_DIR` like
/// `audited_sources` so the result never depends on the working directory.
/// Test code: panics with a clear message on any error.
fn real_tree_sources(rel: &str) -> Sources {
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => dir,
        Err(e) => panic!("CARGO_MANIFEST_DIR: {e}"),
    };
    let workspace = match Path::new(&manifest_dir).parent().and_then(Path::parent) {
        Some(root) => root,
        None => panic!("workspace root not found above {manifest_dir}"),
    };
    let full = workspace.join(rel);
    let mut sources = Sources::new();
    if full.is_dir() {
        if let Err(e) = collect_rs_files(&full, rel, &mut sources) {
            panic!("cannot read {rel}: {e}");
        }
    } else {
        match std::fs::read_to_string(&full) {
            Ok(body) => sources.push((rel.to_string(), body)),
            Err(e) => panic!("cannot read {rel}: {e}"),
        }
    }
    sources.sort_by(|a, b| a.0.cmp(&b.0));
    sources
}

fn owned_sources(sources: &[(&str, &str)]) -> Sources {
    sources
        .iter()
        .map(|(path, body)| ((*path).to_string(), (*body).to_string()))
        .collect()
}

fn count_of(sources: &[(&str, &str)], strict_modules: bool) -> usize {
    match bare_sites(&owned_sources(sources), strict_modules) {
        Ok(n) => n,
        Err(e) => panic!("synthetic sources must scan cleanly: {e}"),
    }
}

/// D4(c1): the sysinfo bare-spawn inventory is pinned at exactly 127.
#[test]
fn sysinfo_bare_spawn_count_is_pinned_exactly() {
    // Mutation caught: a 128th bare spawn anywhere in rustynet-sysinfo src,
    // or a removal dropping the count to 126 without lowering the pin.
    let sources = real_tree_sources("crates/rustynet-sysinfo/src");
    let found = match bare_sites(&sources, true) {
        Ok(n) => n,
        Err(e) => panic!("rustynet-sysinfo sources must lex and scan cleanly: {e}"),
    };
    if let Err(e) = check_pin("rustynet-sysinfo", found, SYSINFO_BARE_SPAWN_PIN) {
        panic!("{e}");
    }
}

/// D4(e): main.rs's remaining bare spawns are pinned at exactly 13.
#[test]
fn cli_main_bare_spawn_count_is_pinned_exactly() {
    // Mutation caught: a new bare spawn (14), a removed one (12), or one of
    // the nine routed spawns put back as Command::new("systemctl") (14).
    // Aliases are collected from EVERY cli src file; only main.rs is counted.
    // strict_modules is false: sibling mod declarations are not resolved.
    let found = cli_site_report("main.rs").bare.len();
    if let Err(e) = check_pin("rustynet-cli main.rs", found, CLI_MAIN_BARE_SPAWN_PIN) {
        panic!("{e}");
    }
}

#[test]
fn pin_check_is_exact() {
    // Mutation caught: <= or >= instead of ==, a swapped grew/shrank message,
    // or a refusal that omits the label, the found count or the pin.
    assert!(check_pin("x", 127, 127).is_ok());
    for (found, needle) in [
        (128usize, "grew"),
        (126usize, "shrank"),
        (0usize, "shrank"),
        (usize::MAX, "grew"),
    ] {
        let err = match check_pin("x", found, 127) {
            Ok(()) => panic!("check_pin(\"x\", {found}, 127) must refuse"),
            Err(e) => e,
        };
        assert!(err.contains(needle), "{err:?} lacks {needle:?}");
        assert!(err.contains('x'), "{err:?} lacks the label");
        assert!(err.contains(&found.to_string()), "{err:?} lacks {found}");
        assert!(err.contains("127"), "{err:?} lacks the pin");
    }
    let shrank = match check_pin("x", 126, 127) {
        Ok(()) => panic!("126 < 127 must refuse"),
        Err(e) => e,
    };
    assert!(shrank.contains("lower the pin"), "{shrank:?}");
}

#[test]
fn counting_rules() {
    // Mutation caught: counting only literals or only variable forms,
    // counting test code or comments, or missing a `Command as C` alias.
    let f = "crates/x/src/lib.rs";
    assert_eq!(
        count_of(&[(f, "fn f() { Command::new(\"/usr/bin/id\"); }")], false),
        0
    );
    assert_eq!(
        count_of(&[(f, "fn f() { Command::new(\"df\"); }")], false),
        1
    );
    assert_eq!(
        count_of(
            &[(f, "fn f(program: &str) { Command::new(program); }")],
            false
        ),
        1
    );
    assert_eq!(
        count_of(
            &[(f, "fn f() { std::process::Command::new(\"x\"); }")],
            false
        ),
        1
    );
    assert_eq!(
        count_of(
            &[(
                f,
                "use std::process::Command as C;\nfn f() { C::new(\"ls\"); }"
            )],
            false
        ),
        1
    );
    assert_eq!(
        count_of(
            &[(
                f,
                "#[cfg(test)]\nmod t { fn f() { Command::new(\"id\"); } }"
            )],
            false
        ),
        0
    );
    assert_eq!(
        count_of(&[(f, "#[test]\nfn t() { Command::new(\"id\"); }")], false),
        0
    );
    assert_eq!(
        count_of(
            &[(
                f,
                "// Command::new(\"id\")\nfn f() { let _s = \"Command::new(\\\"id\\\")\"; }"
            )],
            false
        ),
        0
    );
    assert_eq!(
        count_of(
            &[(
                f,
                "fn f() { Command::new(\"df\"); Command::new(\"ip\"); Command::new(\"/usr/bin/id\"); }"
            )],
            false
        ),
        2
    );
    assert_eq!(
        count_of(
            &[
                (f, "#[cfg(test)]\nmod t;\nfn f() { Command::new(\"df\"); }"),
                ("crates/x/src/t.rs", "fn g() { Command::new(\"id\"); }"),
            ],
            false
        ),
        1
    );
}

#[test]
fn counting_fails_closed() {
    // Mutation caught: swallowing a lex error or a scanner problem, or
    // ignoring an unresolved module declaration in strict mode.
    let f = "crates/x/src/lib.rs";
    let unterminated = "fn f() { let _s = \"oops; }";
    assert!(bare_sites(&owned_sources(&[(f, unterminated)]), false).is_err());
    let unbalanced = "fn f() { Command::new(\"df\");";
    assert!(bare_sites(&owned_sources(&[(f, unbalanced)]), false).is_err());
    let missing = "mod missing;\nfn f() { Command::new(\"df\"); }";
    assert!(bare_sites(&owned_sources(&[(f, missing)]), true).is_err());
    assert!(bare_sites(&owned_sources(&[(f, missing)]), false).is_ok());
}

/// (enclosing item path = Site.where_, first-argument shape = Site.shown) of
/// one bare production spawn site.
type BareSite = (String, String);

/// One counted file's production sites: the sorted bare ones and the count of
/// those whose first argument is an absolute literal.
struct FileSites {
    bare: Vec<BareSite>,
    absolute: usize,
}

/// The sorted bare production sites plus the count of counted production
/// sites whose first argument is an absolute literal (all counted files
/// together), and the same two numbers for every counted file that has at
/// least one production site (reviewer L2).
struct SiteReport {
    bare: Vec<BareSite>,
    absolute: usize,
    per_file: BTreeMap<String, FileSites>,
}

/// The counted files of the per-file spawn pin (reviewer L2): the sources of
/// the `rustynet` binary tree. Left out on purpose: `src/bin/` (separate
/// executables that no systemd unit runs) and `src/lib.rs` (a library surface
/// whose `#[path]` on a `pub mod` the audit scanner cannot read; its own test
/// below checks that it holds no spawn vocabulary).
fn is_rustynet_binary_source(path: &str) -> bool {
    path.starts_with("crates/rustynet-cli/src/")
        && !path.starts_with("crates/rustynet-cli/src/bin/")
        && path != "crates/rustynet-cli/src/lib.rs"
}

/// Thin wrapper over site_report: every source counted, the bare-site count
/// only. Keeps the exact behaviour of the original for every existing caller.
fn bare_sites(sources: &Sources, strict_modules: bool) -> Result<usize, String> {
    site_report(sources, &|_| true, strict_modules).map(|r| r.bare.len())
}

/// The site report of one counted cli src file, with aliases collected from
/// the whole cli src tree. Test code: panics with the error text on Err.
fn cli_site_report(file: &str) -> SiteReport {
    let sources = real_tree_sources("crates/rustynet-cli/src");
    let counted_path = format!("crates/rustynet-cli/src/{file}");
    match site_report(&sources, &|path| path == counted_path.as_str(), false) {
        Ok(report) => report,
        Err(e) => panic!("cli src must lex and scan cleanly: {e}"),
    }
}

/// Sorted first-argument shapes of every CALL of `name` (an identifier equal
/// to the name followed by `(`, NOT preceded by the identifier `fn`), using
/// the audit's own site_at so a literal shows in quotes and a variable as its
/// tokens.
fn helper_call_shapes(toks: &[Tok], name: &str) -> Result<Vec<String>, String> {
    let (dep, partner) = bracket_prepass(toks)?;
    let mut shapes = Vec::new();
    for (k, tok) in toks.iter().enumerate() {
        let called = tok.is_id(name) && toks.get(k + 1).is_some_and(|t| t.is_punct("("));
        let defined = k
            .checked_sub(1)
            .and_then(|p| toks.get(p))
            .is_some_and(|t| t.is_id("fn"));
        if called && !defined {
            shapes.push(site_at(toks, &dep, &partner, k, k + 1, &[]).shown);
        }
    }
    shapes.sort();
    Ok(shapes)
}

/// OWNER-APPROVED accepted risk (owner answer 3, 2026-11-25): nft, sysctl and
/// journalctl stay bare PATH lookups. This pins the exact multiset of the 34
/// run_command_capture caller first-argument shapes; a NEW caller or a swapped
/// program is a human decision. Test calls would count too (none exist today;
/// conservative on purpose). A caller shape cannot say WHICH programs a loop
/// passes: the `program` entry is the probe loop of
/// capture_managed_dns_failure_diagnostics, and its three program literals
/// (systemctl, journalctl, resolvectl) are pinned by
/// sysinfo_reach_audit::dns_failure_probe_programs_are_pinned (reviewer M3).
const RUN_COMMAND_CAPTURE_CALLERS: [(&str, usize); 11] = [
    ("\"ip\"", 7),
    ("\"kill\"", 1),
    ("\"launchctl\"", 8),
    ("\"nft\"", 2),
    ("\"pfctl\"", 2),
    ("\"ps\"", 1),
    ("\"resolvectl\"", 1),
    ("\"route\"", 1),
    ("\"sysctl\"", 1),
    ("\"systemctl\"", 9),
    ("program", 1),
];

/// OWNER-APPROVED accepted risk: command_available EXECUTES `program --help`
/// (a spawn, not a lookup). Its one caller passes "nft"; a new caller or a
/// swapped program is a human decision.
const COMMAND_AVAILABLE_CALLERS: [(&str, usize); 1] = [("\"nft\"", 1)];

/// OWNER-APPROVED accepted risk: phase6_command_succeeds spawns after a PATH
/// scan. Its 7 callers are pinned; a new caller or a swapped program is a
/// human decision.
const PHASE6_COMMAND_SUCCEEDS_CALLERS: [(&str, usize); 5] = [
    ("\"ip\"", 1),
    ("\"iptables\"", 1),
    ("\"nft\"", 1),
    ("\"powershell.exe\"", 3),
    ("\"resolvectl\"", 1),
];

/// B6: the helper DEFINITION sites are pinned by B2, but the unit-reachable
/// bare spawns live at the CALLERS. Pin the exact caller multiset of each.
#[test]
fn main_rs_helper_callers_are_pinned() {
    // Mutation caught: a new run_command_capture("curl", ..) /
    // command_available("nc") / phase6_command_succeeds call, the nft call
    // changed to another program, or a helper's program swapped.
    let sources = real_tree_sources("crates/rustynet-cli/src/main.rs");
    let src = match sources.first() {
        Some((_, body)) => body,
        None => panic!("main.rs source missing"),
    };
    let toks = match lex(src) {
        Ok(toks) => toks,
        Err(e) => panic!("main.rs must lex cleanly: {e}"),
    };
    for (name, expected) in [
        (
            "run_command_capture",
            RUN_COMMAND_CAPTURE_CALLERS.as_slice(),
        ),
        ("command_available", COMMAND_AVAILABLE_CALLERS.as_slice()),
        (
            "phase6_command_succeeds",
            PHASE6_COMMAND_SUCCEEDS_CALLERS.as_slice(),
        ),
    ] {
        let shapes = match helper_call_shapes(&toks, name) {
            Ok(shapes) => shapes,
            Err(e) => panic!("{name} callers: {e}"),
        };
        let mut found: BTreeMap<String, usize> = BTreeMap::new();
        for shape in &shapes {
            *found.entry(shape.clone()).or_insert(0) += 1;
        }
        let want: BTreeMap<String, usize> = expected
            .iter()
            .map(|(shape, count)| ((*shape).to_string(), *count))
            .collect();
        assert_eq!(
            found, want,
            "{name} caller multiset drifted; found {found:?}"
        );
    }
}

/// An absolute literal is a spawn outside the resolver and outside the audit
/// table; changing it needs a human. main.rs has none today.
const CLI_MAIN_ABSOLUTE_SPAWN_PIN: usize = 0;

#[test]
fn cli_main_has_no_absolute_literal_spawn() {
    // Mutation caught: a routed site rewritten as
    // Command::new("/usr/bin/systemctl") (an absolute literal, untabled).
    let report = cli_site_report("main.rs");
    if let Err(e) = check_pin(
        "rustynet-cli main.rs absolute-literal spawns",
        report.absolute,
        CLI_MAIN_ABSOLUTE_SPAWN_PIN,
    ) {
        panic!("{e}");
    }
}

#[test]
fn aliases_declared_in_a_sibling_file_are_seen() {
    // Mutation caught: aliases collected from the counted file only, or a
    // sibling's own sites counted.
    let lib = "crates/x/src/lib.rs";
    let types = "crates/x/src/types.rs";
    let counted = |path: &str| path == lib;
    let sources = owned_sources(&[
        (lib, "use crate::types::Cmd;\nfn f() { Cmd::new(\"sh\"); }"),
        (
            types,
            "pub(crate) type Cmd = std::process::Command;\nfn g() { Command::new(\"id\"); }",
        ),
    ]);
    let report = match site_report(&sources, &counted, false) {
        Ok(report) => report,
        Err(e) => panic!("synthetic sources must scan cleanly: {e}"),
    };
    assert_eq!(
        report.bare,
        vec![("fn f".to_string(), "\"sh\"".to_string())]
    );
    assert_eq!(report.absolute, 0);
    assert_eq!(bare_sites(&sources, false), Ok(2));
    let alias_sources = owned_sources(&[
        (lib, "use crate::types::Cmd;\nfn f() { Cmd::new(\"sh\"); }"),
        (
            types,
            "use std::process::Command as Cmd;\nfn g() { Command::new(\"id\"); }",
        ),
    ]);
    let alias_report = match site_report(&alias_sources, &counted, false) {
        Ok(report) => report,
        Err(e) => panic!("synthetic sources must scan cleanly: {e}"),
    };
    assert_eq!(
        alias_report.bare,
        vec![("fn f".to_string(), "\"sh\"".to_string())]
    );
}

/// D4 part B: ops_e2e.rs holds 18 production bare spawns, all non-absolute
/// (notes section 2). A NEW bare spawn in ops_e2e.rs, or one removed, needs a
/// human. This pins what exists; it routes nothing.
const OPS_E2E_BARE_SPAWN_PIN: usize = 18;

/// ACCEPTED RISK pending an owner decision: a bare PATH-resolved spawn runs as
/// root inside the refresh-assignment unit. Reach chain:
/// rustynetd-assignment-refresh.service (User=root) ->
/// execute_ops_refresh_assignment -> refresh_local_traversal_bundle_from_specs
/// -> ops_e2e::execute_ops_e2e_issue_traversal_bundles_from_env ->
/// secure_remove_file -> shred. Routing it needs a root_exec table row (D4a
/// scope). Practical risk is small: it needs write access to a root-owned PATH
/// directory. Rows are (file under crates/rustynet-cli/src, enclosing item
/// path, first-argument shape).
const ACCEPTED_UNROUTED_ROOT_UNIT_SPAWNS: [(&str, &str, &str); 1] =
    [("ops_e2e.rs", "fn secure_remove_file", "\"shred\"")];

#[test]
fn ops_e2e_bare_spawn_count_is_pinned_exactly() {
    // Mutation caught: a 19th bare spawn in ops_e2e.rs, or a removal to 17
    // without lowering the pin.
    let found = cli_site_report("ops_e2e.rs").bare.len();
    if let Err(e) = check_pin("rustynet-cli ops_e2e.rs", found, OPS_E2E_BARE_SPAWN_PIN) {
        panic!("{e}");
    }
}

#[test]
fn accepted_unrouted_root_unit_spawn_rows_still_match_the_source() {
    // Mutation caught: the shred spawn renamed, moved or removed silently, or
    // a second one added.
    for (file, where_, shape) in ACCEPTED_UNROUTED_ROOT_UNIT_SPAWNS {
        let report = cli_site_report(file);
        let matches = report
            .bare
            .iter()
            .filter(|(w, s)| w.as_str() == where_ && s.as_str() == shape)
            .count();
        assert_eq!(
            matches, 1,
            "{file}: accepted-risk row ({where_}, {shape}) must occur exactly once; found {matches}"
        );
    }
}

#[test]
fn counting_rules_fail_closed_forms() {
    // Mutation caught: `.is_none_or(..)` weakened to `.is_some_and(..)` (an
    // undecodable literal stops counting), a `type` alias ignored, include!
    // allowed, or a constructor used as a value ignored.
    let f = "crates/x/src/lib.rs";
    assert_eq!(
        count_of(&[(f, "fn f() { Command::new(\"\\q\"); }")], false),
        1
    );
    assert_eq!(
        count_of(
            &[(
                f,
                "type C = std::process::Command;\nfn f() { C::new(\"ls\"); }"
            )],
            false
        ),
        1
    );
    let include_err = match bare_sites(
        &owned_sources(&[(f, "fn f() { include!(\"x.rs\"); }")]),
        false,
    ) {
        Ok(n) => panic!("include! must be an error, got count {n}"),
        Err(e) => e,
    };
    assert!(include_err.contains("include!"), "{include_err}");
    let value_err = match bare_sites(
        &owned_sources(&[(f, "fn f() { let g = Command::new; }")]),
        false,
    ) {
        Ok(n) => panic!("constructor-as-value must be an error, got count {n}"),
        Err(e) => e,
    };
    assert!(value_err.contains("used as a value"), "{value_err}");
}

/// The exact sorted (enclosing item path, first-argument shape) list of the
/// 13 main.rs bare production sites (notes section 1). A swap inside the same
/// function keeps the count but changes this list.
const CLI_MAIN_BARE_SITES: [(&str, &str); 13] = [
    ("fn check_linux_doctor", "\"systemctl\""),
    ("fn check_macos_doctor", "\"security\""),
    ("fn check_windows_doctor", "\"sc\""),
    ("fn command_available", "program"),
    (
        "fn ensure_signing_passphrase_material_macos",
        "\"security\"",
    ),
    (
        "fn execute_ops_init_membership",
        "rustynetd_bin . as_str ( )",
    ),
    ("fn macos_generic_password_exists", "\"security\""),
    ("fn materialize_signing_passphrase_macos", "\"security\""),
    ("fn phase6_command_succeeds", "command"),
    ("fn phase6_probe_host", "\"hostname\""),
    ("fn probe_icmp", "\"ping\""),
    ("fn run_command_capture", "program"),
    (
        "fn wait_for_runtime_ready_after_restart",
        "PINNED_RUNTIME_RUSTYNET_BIN",
    ),
];

/// The exact sorted list of the 18 ops_e2e.rs bare production sites (notes
/// section 2); rev_parse_short holds two sites.
const OPS_E2E_BARE_SITES: [(&str, &str); 18] = [
    ("fn capture_stdout", "resolved . as_str ( )"),
    ("fn close_open_masters", "\"ssh\""),
    ("fn copy_local_archive_to_host", "\"ssh\""),
    ("fn copy_local_file_to_remote", "\"ssh\""),
    ("fn create_git_archive", "\"git\""),
    ("fn ensure_known_hosts_has_entry", "\"ssh-keygen\""),
    ("fn ensure_running_as_root", "\"net\""),
    ("fn open_master", "\"ssh\""),
    ("fn resolve_repo_root", "\"git\""),
    ("fn rev_parse_short", "\"git\""),
    ("fn rev_parse_short", "\"git\""),
    ("fn run_allow_failure", "program"),
    ("fn run_remote_program", "\"ssh\""),
    ("fn run_remote_program_command", "\"ssh\""),
    ("fn run_status", "resolved . as_str ( )"),
    ("fn secure_remove_file", "\"shred\""),
    ("fn set_membership_state_permissions_for", "\"chown\""),
    ("fn utc_timestamp", "\"date\""),
];

#[test]
fn bare_spawn_sites_of_main_and_ops_e2e_are_pinned() {
    // Mutation caught: hostname swapped for curl, or a bare program swapped
    // inside the same function (the count stays but the list changes).
    for (file, expected) in [
        ("main.rs", CLI_MAIN_BARE_SITES.as_slice()),
        ("ops_e2e.rs", OPS_E2E_BARE_SITES.as_slice()),
    ] {
        let report = cli_site_report(file);
        let found: Vec<(&str, &str)> = report
            .bare
            .iter()
            .map(|(w, s)| (w.as_str(), s.as_str()))
            .collect();
        assert_eq!(
            found.as_slice(),
            expected,
            "{file} bare-site list drifted; found {found:?}"
        );
    }
}

/// The 51 distinct (first-argument shape, count) rows of the 127 sysinfo bare
/// spawns (notes section 3b); counts sum to 127. A program literal swapped at
/// one of the 126 literal sites keeps the count but changes this set. The rows
/// of diagnostics READ_ONLY_COMMANDS are the data behind the ONE variable
/// spawn (`program`, 1): they are NOT seen here, they are pinned by
/// `sysinfo_read_only_commands_table_is_pinned`.
const SYSINFO_BARE_SHAPES: [(&str, usize); 51] = [
    ("\"aa-status\"", 1),
    ("\"arp\"", 3),
    ("\"cmd\"", 1),
    ("\"df\"", 3),
    ("\"dig\"", 1),
    ("\"dscacheutil\"", 1),
    ("\"du\"", 2),
    ("\"dumpe2fs\"", 1),
    ("\"find\"", 2),
    ("\"fsck\"", 1),
    ("\"getenforce\"", 1),
    ("\"getent\"", 1),
    ("\"getfacl\"", 1),
    ("\"grep\"", 1),
    ("\"hostname\"", 1),
    ("\"ifconfig\"", 6),
    ("\"iostat\"", 1),
    ("\"ip\"", 5),
    ("\"ipconfig\"", 6),
    ("\"journalctl\"", 1),
    ("\"launchctl\"", 1),
    ("\"log\"", 2),
    ("\"lsof\"", 2),
    ("\"mokutil\"", 1),
    ("\"netsh\"", 1),
    ("\"netstat\"", 9),
    ("\"nslookup\"", 1),
    ("\"ntpq\"", 1),
    ("\"openssl\"", 4),
    ("\"pgrep\"", 8),
    ("\"ping\"", 9),
    ("\"powershell\"", 14),
    ("\"ps\"", 4),
    ("\"route\"", 3),
    ("\"sc\"", 2),
    ("\"scutil\"", 1),
    ("\"sha256sum\"", 1),
    ("\"ss\"", 2),
    ("\"stat\"", 1),
    ("\"sysctl\"", 4),
    ("\"systemctl\"", 3),
    ("\"tail\"", 1),
    ("\"tasklist\"", 1),
    ("\"timedatectl\"", 1),
    ("\"tpm2_pcrread\"", 1),
    ("\"uname\"", 1),
    ("\"uptime\"", 2),
    ("\"vm_stat\"", 1),
    ("\"vmstat\"", 1),
    ("\"wg\"", 3),
    ("program", 1),
];

#[test]
fn sysinfo_bare_spawn_shapes_are_pinned() {
    // Mutation caught: sysinfo df swapped for sh (the count stays 127). A row
    // added to diagnostics READ_ONLY_COMMANDS is NOT seen here (it is data
    // behind one `program` spawn): see sysinfo_read_only_commands_table_is_pinned.
    let sources = real_tree_sources("crates/rustynet-sysinfo/src");
    let report = match site_report(&sources, &|_| true, true) {
        Ok(report) => report,
        Err(e) => panic!("rustynet-sysinfo sources must lex and scan cleanly: {e}"),
    };
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for (_, shape) in &report.bare {
        *found.entry(shape.clone()).or_insert(0) += 1;
    }
    let want: BTreeMap<String, usize> = SYSINFO_BARE_SHAPES
        .iter()
        .map(|(shape, count)| ((*shape).to_string(), *count))
        .collect();
    assert_eq!(
        found, want,
        "sysinfo bare-shape multiset drifted; found {found:?}"
    );
}

/// Reviewer M1. READ_ONLY_COMMANDS is the data behind the ONE variable spawn of
/// rustynet-sysinfo (the single `program` spawn in spawn_bounded), so neither
/// the 127 count nor the shape multiset can see a row added or a program
/// swapped. These are its rows in source order, rendered by the audit's own
/// token shape (comments are not tokens): a program, then its argument list.
const READ_ONLY_COMMAND_ROWS: [&str; 17] = [
    r#"( "ip" , & [ "route" , "show" ] )"#,
    r#"( "ss" , & [ "-tlnp" ] )"#,
    r#"( "nft" , & [ "list" , "ruleset" ] )"#,
    r#"( "iptables" , & [ "-L" , "-n" ] )"#,
    r#"( "systemctl" , & [ "is-active" , LINUX_SERVICE_UNIT ] )"#,
    r#"( "ifconfig" , & [ ] )"#,
    r#"( "netstat" , & [ "-rn" ] )"#,
    r#"( "netstat" , & [ "-an" ] )"#,
    r#"( "scutil" , & [ "--dns" ] )"#,
    r#"( "pfctl" , & [ "-s" , "info" ] )"#,
    r#"( "launchctl" , & [ "list" , MACOS_DAEMON_LABEL ] )"#,
    r#"( "netsh" , & [ "interface" , "ipv4" , "show" , "interfaces" ] )"#,
    r#"( "route" , & [ "print" ] )"#,
    r#"( "netstat" , & [ "-ano" ] )"#,
    r#"( "netsh" , & [ "interface" , "ip" , "show" , "dns" ] )"#,
    r#"( "netsh" , & [ "advfirewall" , "show" , "allprofiles" , "state" ] )"#,
    r#"( "sc" , & [ "query" , WINDOWS_SERVICE_NAME ] )"#,
];

/// The tokens between the `=` and the closing `;` of the exactly-one
/// `const NAME` item of `src`, rendered with the audit's own token shape (a
/// string literal in quotes, tokens joined by single spaces; comments are not
/// tokens, so they cannot hide or fake a row).
fn const_initializer_shape(src: &str, name: &str) -> Result<String, String> {
    let toks = lex(src)?;
    let (dep, _partner) = bracket_prepass(&toks)?;
    let mut found: Option<String> = None;
    for (k, tok) in toks.iter().enumerate() {
        if !tok.is_id("const") || !toks.get(k + 1).is_some_and(|t| t.is_id(name)) {
            continue;
        }
        if found.is_some() {
            return Err(format!("const {name} is declared twice"));
        }
        let depth = dep.get(k).copied().unwrap_or(0);
        let eq = (k..toks.len()).find(|&j| toks.get(j).is_some_and(|t| t.is_punct("=")));
        let end = (k..toks.len())
            .find(|&j| dep.get(j) == Some(&depth) && toks.get(j).is_some_and(|t| t.is_punct(";")));
        let Some((a, b)) = eq.zip(end).filter(|(a, b)| a < b) else {
            return Err(format!("const {name} has no initializer"));
        };
        let body = toks.get(a + 1..b).unwrap_or_default();
        found = Some(render_shape(body));
    }
    found.ok_or_else(|| format!("const {name} not found"))
}

#[test]
fn sysinfo_read_only_commands_table_is_pinned() {
    // Mutation caught: a row added to diagnostics READ_ONLY_COMMANDS (for
    // example ("curl", &["x"])) or a program swapped in it ("nft" -> "sh"):
    // the site count stays 127 and the shape multiset keeps ("program", 1).
    let sources = real_tree_sources("crates/rustynet-sysinfo/src/diagnostics.rs");
    let src = match sources.first() {
        Some((_, body)) => body,
        None => panic!("diagnostics.rs source missing"),
    };
    let found = match const_initializer_shape(src, "READ_ONLY_COMMANDS") {
        Ok(found) => found,
        Err(e) => panic!("{e}"),
    };
    let want = format!("& [ {} , ]", READ_ONLY_COMMAND_ROWS.join(" , "));
    assert_eq!(found, want, "diagnostics READ_ONLY_COMMANDS drifted");
}

#[test]
fn const_initializer_shape_cases() {
    // Mutation caught: a comment counted as tokens, the const cut at an inner
    // token, the wrong const returned, or a missing or duplicate const accepted.
    let src = "const A: &[(&str, &[&str])] = &[(\"x\", &[\"y\"]), // note\n];\nconst B: u8 = 1;\n";
    assert_eq!(
        const_initializer_shape(src, "A"),
        Ok("& [ ( \"x\" , & [ \"y\" ] ) , ]".to_string())
    );
    assert_eq!(const_initializer_shape(src, "B"), Ok("1".to_string()));
    assert!(const_initializer_shape(src, "C").is_err());
    assert!(const_initializer_shape("const A: u8 = 1;\nconst A: u8 = 2;\n", "A").is_err());
}

/// Reviewer L3: an absolute-literal spawn is not a bare site, so the bare pins
/// above cannot see `Command::new("/usr/bin/env")` followed by `.arg("curl")`.
/// Zero today in rustynet-sysinfo and in ops_e2e.rs; changing a pin needs a
/// human.
const SYSINFO_ABSOLUTE_SPAWN_PIN: usize = 0;
const OPS_E2E_ABSOLUTE_SPAWN_PIN: usize = 0;

#[test]
fn sysinfo_has_no_absolute_literal_spawn() {
    // Mutation caught: a sysinfo spawn written as an absolute-literal program
    // (for example the env trampoline with the real program as an argument).
    let sources = real_tree_sources("crates/rustynet-sysinfo/src");
    let report = match site_report(&sources, &|_| true, true) {
        Ok(report) => report,
        Err(e) => panic!("rustynet-sysinfo sources must lex and scan cleanly: {e}"),
    };
    if let Err(e) = check_pin(
        "rustynet-sysinfo absolute-literal spawns",
        report.absolute,
        SYSINFO_ABSOLUTE_SPAWN_PIN,
    ) {
        panic!("{e}");
    }
}

#[test]
fn ops_e2e_has_no_absolute_literal_spawn() {
    // Mutation caught: an ops_e2e.rs spawn written as an absolute-literal
    // program (for example the env trampoline with the real program as an
    // argument).
    let report = cli_site_report("ops_e2e.rs");
    if let Err(e) = check_pin(
        "rustynet-cli ops_e2e.rs absolute-literal spawns",
        report.absolute,
        OPS_E2E_ABSOLUTE_SPAWN_PIN,
    ) {
        panic!("{e}");
    }
}

/// The bare sites of `crates/x/src/lib.rs` (the only counted file) when the
/// given sibling sources are present, for the alias tests.
fn sibling_bare_sites(siblings: &[(&str, &str)], call: &str) -> Vec<BareSite> {
    let lib = "crates/x/src/lib.rs";
    let mut all: Vec<(&str, &str)> = vec![(lib, call)];
    all.extend_from_slice(siblings);
    let sources = owned_sources(&all);
    match site_report(&sources, &|path| path == lib, false) {
        Ok(report) => report.bare,
        Err(e) => panic!("synthetic sources must scan cleanly: {e}"),
    }
}

#[test]
fn aliases_in_sibling_files_are_seen_whatever_their_spelling() {
    // Mutation caught: the old prefilter that lexed a sibling only when it
    // held `Command as` or a line ending in `Command;`: a trailing comment, a
    // space before the `;`, or a chained alias (`type Chained = Runner;`,
    // which never names `Command`) hid the alias and the spawn.
    let want = vec![("fn f".to_string(), "\"curl\"".to_string())];
    let call = "use crate::types::Runner;\nfn f() { Runner::new(\"curl\"); }";
    let commented = [(
        "crates/x/src/types.rs",
        "pub type Runner = std::process::Command; // x\n",
    )];
    assert_eq!(sibling_bare_sites(&commented, call), want);
    let spaced = [(
        "crates/x/src/types.rs",
        "pub type Runner = std::process::Command ;\n",
    )];
    assert_eq!(sibling_bare_sites(&spaced, call), want);
    let chained = [
        (
            "crates/x/src/types.rs",
            "pub type Runner = std::process::Command;\n",
        ),
        ("crates/x/src/chain.rs", "pub type Chained = Runner;\n"),
    ];
    let chained_call = "use crate::chain::Chained;\nfn f() { Chained::new(\"curl\"); }";
    assert_eq!(sibling_bare_sites(&chained, chained_call), want);
    // Control: without any alias the same call is not a spawn.
    let none = [("crates/x/src/types.rs", "pub type Other = u8;\n")];
    assert_eq!(sibling_bare_sites(&none, call), Vec::<BareSite>::new());
}

/// Reviewer L2: the PRODUCTION spawn sites of the `rustynet` binary tree, per
/// file (every file of crates/rustynet-cli/src except `bin/` and `lib.rs`, see
/// is_rustynet_binary_source): (path under crates/rustynet-cli/src, bare sites,
/// absolute-literal sites). A new spawn in ANY of these files, or in a new
/// file, is a human decision; so is a removal (lower the row in the same
/// change). main.rs (13) and ops_e2e.rs (18) repeat their own pins above.
const CLI_BINARY_SPAWN_FILES: [(&str, usize, usize); 55] = [
    ("install/acquire.rs", 1, 0),
    ("install/common.rs", 2, 0),
    ("install/live_windows.rs", 3, 0),
    ("install/preflight.rs", 1, 0),
    ("live_lab_run_matrix.rs", 1, 0),
    ("main.rs", 13, 0),
    ("ops_ci_release_perf.rs", 8, 0),
    ("ops_cross_network_reports.rs", 1, 0),
    ("ops_e2e.rs", 18, 0),
    ("ops_fresh_install_os_matrix.rs", 1, 0),
    ("ops_install_macos_anchor.rs", 1, 0),
    ("ops_install_macos_exit.rs", 1, 0),
    ("ops_install_macos_relay.rs", 1, 0),
    ("ops_install_systemd.rs", 1, 0),
    ("ops_live_lab_orchestrator.rs", 1, 0),
    ("ops_phase1.rs", 3, 0),
    ("ops_phase9.rs", 5, 0),
    ("ops_security_audit.rs", 1, 0),
    ("ops_security_audit_workflows.rs", 5, 0),
    ("ops_vm_lab_substrate_transit.rs", 1, 0),
    ("ops_write_daemon_env.rs", 1, 0),
    ("root_exec.rs", 1, 0),
    ("vm_lab/bootstrap/windows.rs", 2, 0),
    ("vm_lab/mod.rs", 35, 0),
    ("vm_lab/network_audit.rs", 4, 0),
    ("vm_lab/network_prepare.rs", 1, 5),
    ("vm_lab/orchestrator/adapter/linux_membership.rs", 1, 0),
    ("vm_lab/orchestrator/adapter/linux_traffic.rs", 1, 0),
    ("vm_lab/orchestrator/adapter/macos_install.rs", 1, 0),
    ("vm_lab/orchestrator/adapter/macos_membership.rs", 1, 0),
    ("vm_lab/orchestrator/adapter/macos_traffic.rs", 2, 0),
    ("vm_lab/orchestrator/adapter/ssh.rs", 3, 0),
    ("vm_lab/orchestrator/adapter/windows_membership.rs", 1, 0),
    ("vm_lab/orchestrator/adapter/windows_traffic.rs", 2, 0),
    ("vm_lab/orchestrator/diagnostics.rs", 2, 0),
    ("vm_lab/orchestrator/stage/chaos.rs", 2, 0),
    ("vm_lab/orchestrator/stage/cross_network.rs", 3, 0),
    (
        "vm_lab/orchestrator/stage/cross_network/scenario/host.rs",
        6,
        0,
    ),
    ("vm_lab/orchestrator/stage/cross_network/substrate.rs", 1, 0),
    ("vm_lab/orchestrator/stage/host_cross_build.rs", 2, 0),
    ("vm_lab/orchestrator/stage/live_anchor.rs", 1, 0),
    (
        "vm_lab/orchestrator/stage/live_enrollment_restart_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_extended_soak_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_key_custody_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_lan_toggle_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_managed_dns_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_mixed_topology_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_network_flap_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_reboot_recovery_validation.rs",
        1,
        0,
    ),
    (
        "vm_lab/orchestrator/stage/live_secrets_not_in_logs_validation.rs",
        1,
        0,
    ),
    ("vm_lab/orchestrator/stage/live_two_hop_validation.rs", 1, 0),
    ("vm_lab/orchestrator/stage/preflight.rs", 1, 0),
    ("vm_lab/orchestrator/stage/source_archive.rs", 7, 0),
    ("vm_lab/overnight/executor.rs", 11, 0),
    ("vm_lab/recover_guest_network.rs", 5, 0),
];

#[test]
fn cli_binary_spawn_files_are_pinned() {
    // Mutation caught: a Command::new added to a rustynet-cli file that has
    // none today (a new sibling module, or one of the ~60 mod files), a count
    // changed inside a listed file, or a spawn moved between files.
    let sources = real_tree_sources("crates/rustynet-cli/src");
    let report = match site_report(&sources, &is_rustynet_binary_source, false) {
        Ok(report) => report,
        Err(e) => panic!("cli src must lex and scan cleanly: {e}"),
    };
    let found: BTreeMap<String, (usize, usize)> = report
        .per_file
        .iter()
        .map(|(path, sites)| {
            let rel = path
                .strip_prefix("crates/rustynet-cli/src/")
                .unwrap_or(path.as_str());
            (rel.to_string(), (sites.bare.len(), sites.absolute))
        })
        .collect();
    let want: BTreeMap<String, (usize, usize)> = CLI_BINARY_SPAWN_FILES
        .iter()
        .map(|(file, bare, absolute)| ((*file).to_string(), (*bare, *absolute)))
        .collect();
    assert_eq!(
        found, want,
        "rustynet-cli per-file spawn sites drifted; found {found:?}"
    );
}

#[test]
fn cli_lib_rs_holds_no_spawn_vocabulary() {
    // Mutation caught: a spawn added to crates/rustynet-cli/src/lib.rs, which
    // the per-file pin leaves out because the scanner cannot read the
    // `#[path]` on its `pub mod role_cli;`.
    let sources = real_tree_sources("crates/rustynet-cli/src/lib.rs");
    let src = match sources.first() {
        Some((_, body)) => body,
        None => panic!("lib.rs source missing"),
    };
    let toks = match lex(src) {
        Ok(toks) => toks,
        Err(e) => panic!("lib.rs must lex cleanly: {e}"),
    };
    assert!(
        toks.len() > 100,
        "lib.rs lexed to only {} tokens",
        toks.len()
    );
    let hits: Vec<usize> = toks
        .iter()
        .filter(|t| t.is_id(CONSTRUCTOR) || t.is_id("process"))
        .map(|t| t.line)
        .collect();
    assert!(
        hits.is_empty(),
        "lib.rs now names Command or process (lines {hits:?}): pin it like the other files"
    );
}
