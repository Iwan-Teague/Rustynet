//! Helpers shared by `ops_security_audit` and
//! `ops_security_audit_workflows`: report-path collection (with
//! dedup and the fail-closed "no report files supplied"), JSON
//! loading, parent-directory creation and the CSV splitter.
//!
//! The two audits keep their own verdict logic, their own
//! `selected_validation_specs` (different error strings) and their
//! own `utc_timestamp` (different `date` format and fallback).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::ops_common::resolve_path;

/// Every report to validate: the explicit paths plus the `.json` files
/// under `report_dir`, resolved, deduplicated and in a stable order.
pub(crate) fn collect_report_paths(
    reports: &[PathBuf],
    report_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    for path in reports {
        paths.push(resolve_path(path.as_path())?);
    }
    if let Some(report_dir) = report_dir {
        collect_json_files(resolve_path(report_dir)?.as_path(), &mut paths)?;
    }
    let mut deduped = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        if seen.insert(path.clone()) {
            deduped.push(path);
        }
    }
    if deduped.is_empty() {
        return Err("no report files supplied".to_owned());
    }
    Ok(deduped)
}

/// Collect the `.json` files under `dir`: entries in path order,
/// descending into subdirectories as they come.
pub(crate) fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let metadata =
        fs::metadata(dir).map_err(|err| format!("read {} failed: {err}", dir.display()))?;
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let mut entries = fs::read_dir(dir)
        .map_err(|err| format!("read {} failed: {err}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("read {} failed: {err}", dir.display()))?;
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| format!("inspect {} failed: {err}", path.display()))?;
        if file_type.is_dir() {
            collect_json_files(path.as_path(), out)?;
        } else if file_type.is_file()
            && path.extension().and_then(|value| value.to_str()) == Some("json")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Read and parse one JSON document.
pub(crate) fn load_json_value(path: &Path) -> Result<Value, String> {
    let body =
        fs::read_to_string(path).map_err(|err| format!("read {} failed: {err}", path.display()))?;
    serde_json::from_str(&body).map_err(|err| format!("parse {} failed: {err}", path.display()))
}

pub(crate) fn load_json_object(path: &Path) -> Result<serde_json::Map<String, Value>, String> {
    let value = load_json_value(path)?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| format!("report must be a JSON object: {}", path.display()))
}

/// Create the parent directory of `path` when it has one.
pub(crate) fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    fs::create_dir_all(parent).map_err(|err| format!("create {} failed: {err}", parent.display()))
}

/// Split a comma-separated list into trimmed, non-empty strings.
pub(crate) fn split_csv_string(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}
