// AQ-08 step 3 finish: test-only code is exempt from the crate-wide
// panic-family deny table (crates/rustynetd/Cargo.toml [lints.clippy]),
// the steps 1-2 pattern.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![forbid(unsafe_code)]
//! N23 A4: this test pins the ABSENCE of compression crates (in the
//! transitive dependency closures) and of decompression APIs (in the
//! source trees) of `rustynetd` and `rustynet-control`. It does NOT by
//! itself close the report row `chaos_bundle_decompression_bomb`; wiring
//! that row to rely on this pin is a separate owed step. If a
//! decompression path is ever added this test fails and a real bomb test
//! is owed.
//!
//! Two pins, std only (Cargo.lock is parsed by lines, no TOML crate):
//! P1-P4 the transitive dependency closures of `rustynetd` and
//! `rustynet-control` contain no compression crate (and the detector is
//! proven non-vacuous and path-reporting); P5 their source trees contain
//! no decompression API usage.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// Compression / archive / transport-with-decompression crates that must
/// never enter the daemon's trust path (rustynet-cli's zip/tar/flate2 for
/// vm-lab tooling is out of scope).
const COMPRESSION_CRATES: &[&str] = &[
    "flate2",
    "miniz_oxide",
    "zlib-rs",
    "libz-sys",
    "libz-rs-sys",
    "zip",
    "tar",
    "ureq",
    "zstd",
    "zstd-sys",
    "zstd-safe",
    "ruzstd",
    "brotli",
    "brotli-decompressor",
    "lz4",
    "lz4_flex",
    "lz4-sys",
    "bzip2",
    "bzip2-sys",
    "xz2",
    "lzma-sys",
    "liblzma",
    "lzma-rs",
    "snap",
    "async-compression",
    "deflate",
    "inflate",
    "libdeflate",
    "libdeflater",
    "yazi",
    "xz",
    "libflate",
    "libflate-lz77",
    "zune-inflate",
    "miniz",
    "miniz-sys",
    "gzip-header",
    "zopfli",
    "brotli-sys",
    "brotli2",
    "lz4-compress",
    "lzzzz",
    "lzfse",
    "weezl",
    "fdeflate",
    "bzip2-rs",
    "libbz2-rs-sys",
    "liblzma-sys",
    "xz-embedded",
    "lz-fear",
    "unrar",
];

/// Substrings of the normalised crate name that mark a compression crate
/// even when the exact name is unlisted. NEVER `tar` or `zip` here: they
/// would false-positive on `windows-targets` (FACTS B3); those two are
/// exact names only.
const COMPRESSION_NAME_FRAGMENTS: &[&str] = &[
    "flate", "zlib", "gzip", "lzma", "lz4", "zstd", "brotli", "bzip", "compress", "zopfli",
    "miniz", "lzw", "snappy",
];

/// Decompression API tokens scanned for in the daemon source trees (P5).
const SOURCE_PATTERNS: &[&str] = &[
    "flate2",
    "GzDecoder",
    "ZlibDecoder",
    "DeflateDecoder",
    "zstd::",
    "brotli::",
    "lz4::",
    "lz4_flex",
    "bzip2::",
    "xz2::",
    "ZipArchive",
    "tar::Archive",
    "libflate",
    "zune_inflate",
    "miniz_oxide",
    "lzma_rs",
    "zopfli",
    "ruzstd",
    "snap::",
    "gunzip",
    "Decompress",
    "decompress",
];

fn unquote(value: &str) -> &str {
    value.trim().trim_matches('"')
}

/// P1: line-parse Cargo.lock into name -> dependency NAMES (any version
/// suffix stripped). Handles `"name",` and `"name 1.2.3",` entries and a
/// stanza with no `dependencies`.
fn parse_lock(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
        } else if let Some(name) = line.strip_prefix("name = ") {
            let name = unquote(name).to_owned();
            map.entry(name.clone()).or_default();
            current = Some(name);
            in_deps = false;
        } else if line == "dependencies = [" {
            in_deps = true;
        } else if in_deps {
            if line == "]" {
                in_deps = false;
            } else if let (Some(name), Some(dep)) = (current.as_ref(), line.strip_prefix('"')) {
                let dep = dep.trim_end_matches(',').trim_end_matches('"');
                let dep_name = dep.split(' ').next().unwrap_or(dep);
                map.get_mut(name)
                    .expect("stanza registered")
                    .push(dep_name.to_owned());
            }
        }
    }
    map
}

/// P1: transitive closure of `root` (root included), cycle-safe.
fn closure(map: &BTreeMap<String, Vec<String>>, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_owned()];
    while let Some(name) = stack.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(deps) = map.get(&name) {
            for dep in deps {
                if !seen.contains(dep) {
                    stack.push(dep.clone());
                }
            }
        }
    }
    seen
}

/// Normalised crate name: ASCII lowercase with `_` replaced by `-`, so
/// `zune_inflate` and `zune-inflate` compare equal.
fn crate_name_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// A compression crate iff its normalised name exactly matches a listed
/// name (also normalised) OR contains any name fragment.
fn is_compression_crate(name: &str) -> bool {
    let key = crate_name_key(name);
    COMPRESSION_CRATES
        .iter()
        .any(|listed| crate_name_key(listed) == key)
        || COMPRESSION_NAME_FRAGMENTS
            .iter()
            .any(|frag| key.contains(*frag))
}

/// P2: for every compression crate reachable from `root`, report the crate
/// AND the dependency path from the root (BFS, first path wins).
fn compression_paths(map: &BTreeMap<String, Vec<String>>, root: &str) -> Vec<String> {
    let mut paths: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    paths.insert(root.to_owned(), root.to_owned());
    queue.push_back(root.to_owned());
    while let Some(name) = queue.pop_front() {
        let path = paths[&name].clone();
        if let Some(deps) = map.get(&name) {
            for dep in deps {
                if !paths.contains_key(dep) {
                    paths.insert(dep.clone(), format!("{path} -> {dep}"));
                    queue.push_back(dep.clone());
                }
            }
        }
    }
    let mut hits = Vec::new();
    for (name, path) in &paths {
        if name.as_str() == root {
            continue;
        }
        if is_compression_crate(name) {
            hits.push(format!("{name}: {path}"));
        }
    }
    hits
}

fn workspace_lock() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    std::fs::read_to_string(path).unwrap_or_else(|err| panic!("read {path}: {err}"))
}

/// P5: recurse a source tree (bounded depth 8, unreadable dir = FAIL) and
/// record every `file:line: pattern` hit.
fn scan_source(root: &Path, hits: &mut Vec<String>, depth: usize) -> usize {
    assert!(
        depth <= 8,
        "source tree deeper than 8 levels: {}",
        root.display()
    );
    let entries =
        std::fs::read_dir(root).unwrap_or_else(|err| panic!("read dir {}: {err}", root.display()));
    let mut scanned = 0usize;
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("dir entry in {}: {err}", root.display()));
        let path = entry.path();
        let file_type = entry
            .file_type()
            .unwrap_or_else(|err| panic!("file type {}: {err}", path.display()));
        if file_type.is_dir() {
            scanned += scan_source(&path, hits, depth + 1);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            scanned += 1;
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            for (number, line) in text.lines().enumerate() {
                for pattern in SOURCE_PATTERNS {
                    if line.contains(pattern) {
                        hits.push(format!("{}:{}: {pattern}", path.display(), number + 1));
                    }
                }
            }
        }
    }
    scanned
}

/// P2: neither daemon closure reaches a compression crate.
#[test]
fn daemon_closures_contain_no_compression_crate() {
    let map = parse_lock(&workspace_lock());
    for root in ["rustynetd", "rustynet-control"] {
        assert!(map.contains_key(root), "root {root} missing from the lock");
        let reached = closure(&map, root);
        assert!(
            reached.contains("ed25519-dalek"),
            "{root} closure must reach ed25519-dalek"
        );
        let floor = if root == "rustynetd" { 100 } else { 60 };
        assert!(
            reached.len() > floor,
            "{root} closure suspiciously small: {} crates",
            reached.len()
        );
        let hits = compression_paths(&map, root);
        assert!(
            hits.is_empty(),
            "{root} reaches compression crates:\n{}",
            hits.join("\n")
        );
    }
}

/// P3: non-vacuity - a parser returning an empty set must FAIL here.
#[test]
fn closure_parser_is_not_vacuous() {
    let map = parse_lock(&workspace_lock());
    let daemon = closure(&map, "rustynetd");
    assert!(
        daemon.contains("rustynet-control"),
        "rustynetd must reach rustynet-control"
    );
    assert!(
        daemon.contains("ed25519-dalek"),
        "rustynetd must reach ed25519-dalek"
    );
    assert!(
        daemon.len() > 100,
        "closure suspiciously small: {} crates",
        daemon.len()
    );
    assert!(
        map.contains_key("flate2"),
        "the lock must hold flate2 for other packages"
    );
}

/// P4: the detector reports the dependency path, and only when the edge
/// exists (mutation killer for a detector that always returns nothing).
#[test]
fn detector_reports_the_dependency_path() {
    let synthetic = r#"[[package]]
name = "rustynetd"
version = "0.1.0"
dependencies = [
 "foo",
]

[[package]]
name = "foo"
version = "0.1.0"
dependencies = [
 "flate2 1.1.9",
]

[[package]]
name = "flate2"
version = "1.1.9"
"#;
    let map = parse_lock(synthetic);
    let hits = compression_paths(&map, "rustynetd");
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("rustynetd -> foo -> flate2"), "{hits:?}");
    let without_edge = synthetic.replace(" \"foo\",\n", "");
    let map = parse_lock(&without_edge);
    assert!(compression_paths(&map, "rustynetd").is_empty());
}

/// N4: the detector catches an unlisted name via a fragment and an
/// underscore spelling via the normalised key, and does NOT false-positive
/// on innocent crates (`windows-targets` must not match a `tar` fragment).
// Mutation caught: exact-spelling-only matching, a missing fragment list,
// or over-broad fragments (tar/zip) that hit windows-targets.
#[test]
fn detector_catches_unlisted_and_underscore_spellings() {
    let synthetic = r#"[[package]]
name = "rustynetd"
version = "0.1.0"
dependencies = [
 "foo",
]

[[package]]
name = "foo"
version = "0.1.0"
dependencies = [
 "acme-inflate-ng",
 "zune_inflate",
]

[[package]]
name = "acme-inflate-ng"
version = "0.1.0"

[[package]]
name = "zune_inflate"
version = "0.1.0"
"#;
    let map = parse_lock(synthetic);
    let hits = compression_paths(&map, "rustynetd");
    assert!(
        hits.iter().any(|h| h.ends_with("foo -> acme-inflate-ng")),
        "{hits:?}"
    );
    assert!(hits.iter().any(|h| h.contains("zune_inflate")), "{hits:?}");
    let clean = r#"[[package]]
name = "rustynetd"
version = "0.1.0"
dependencies = [
 "windows-targets",
 "rand",
 "serde",
 "rustynet-control",
]

[[package]]
name = "windows-targets"
version = "0.1.0"

[[package]]
name = "rand"
version = "0.1.0"

[[package]]
name = "serde"
version = "0.1.0"

[[package]]
name = "rustynet-control"
version = "0.1.0"
"#;
    let map = parse_lock(clean);
    assert!(
        compression_paths(&map, "rustynetd").is_empty(),
        "innocent crates must not match"
    );
}

/// N5: on the REAL lock the detector flags rustynet-cli's compression
/// closure (zip -> flate2); a detector returning nothing on real data fails.
// Mutation caught: a detector that returns nothing on real data.
#[test]
fn detector_flags_the_real_cli_closure() {
    let map = parse_lock(&workspace_lock());
    let hits = compression_paths(&map, "rustynet-cli");
    assert!(
        !hits.is_empty(),
        "rustynet-cli must reach compression crates"
    );
    assert!(hits.iter().any(|h| h.contains("flate2")), "{hits:?}");
}

/// N6: the lock really holds compression crates (>= 3 recognised) and none
/// of them is inside either daemon closure.
// Mutation caught: a detector list that does not recognise the compression
// crates the lock really holds.
#[test]
fn real_lock_compression_names_stay_outside_both_daemon_closures() {
    let map = parse_lock(&workspace_lock());
    let compression_names: BTreeSet<String> = map
        .keys()
        .filter(|name| is_compression_crate(name))
        .cloned()
        .collect();
    assert!(
        compression_names.len() >= 3,
        "the lock must hold compression crates: {compression_names:?}"
    );
    let daemon = closure(&map, "rustynetd");
    let control = closure(&map, "rustynet-control");
    for name in &compression_names {
        assert!(!daemon.contains(name), "rustynetd closure holds {name}");
        assert!(
            !control.contains(name),
            "rustynet-control closure holds {name}"
        );
    }
}

/// P5: no decompression API in the daemon source trees. A hit in a comment
/// or a non-compression identifier is narrowed in a follow-up round, never
/// silently deleted (see REPORT.md).
#[test]
fn daemon_sources_contain_no_decompression_api() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let mut hits = Vec::new();
    for crate_dir in ["rustynetd", "rustynet-control"] {
        let src = Path::new(manifest).join("..").join(crate_dir).join("src");
        let scanned = scan_source(&src, &mut hits, 0);
        let floor = if crate_dir == "rustynetd" { 50 } else { 10 };
        assert!(
            scanned > floor,
            "{crate_dir}/src scan found only {scanned} .rs files (floor {floor})"
        );
    }
    assert!(
        hits.is_empty(),
        "decompression API usage found (file:line: pattern):\n{}",
        hits.join("\n")
    );
}

/// N7: the scanner reports planted patterns with file:line, counts only
/// `.rs` files, and skips other extensions.
// Mutation caught: a scanner that never matches, or scans non-.rs files.
#[test]
fn source_scanner_reports_planted_patterns_and_skips_other_files() {
    let dir = std::env::temp_dir().join(format!("rn-decomp-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).expect("create scan dir");
    std::fs::write(dir.join("a.rs"), "use flate2::read::GzDecoder;\n").expect("write a.rs");
    std::fs::write(
        dir.join("sub").join("b.rs"),
        "// clean first line\nlet z = ZipArchive::new(x);\n",
    )
    .expect("write b.rs");
    std::fs::write(dir.join("c.txt"), "flate2\n").expect("write c.txt");
    let mut hits = Vec::new();
    let scanned = scan_source(&dir, &mut hits, 0);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(scanned, 2, "only the two .rs files are scanned");
    assert!(
        hits.iter().any(|h| h.contains("a.rs:1: flate2")),
        "{hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.contains("a.rs:1: GzDecoder")),
        "{hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.contains("b.rs:2: ZipArchive")),
        "{hits:?}"
    );
    assert!(hits.iter().all(|h| !h.contains("c.txt")), "{hits:?}");
}
