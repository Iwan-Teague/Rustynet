//! What a NAT cell leaves behind when it ends NOT PROVEN.
//!
//! The bracket's `NotProven` decision (the witness was refused or could not
//! be collected, or the scenario never ran) used to keep one reason line and
//! drop the rest of the run: the scenario's own checks and notes, the
//! collected witness and the judge's problems. This module writes them to ONE
//! file in the stage directory, for whoever asks why the cell is not proven,
//! together with what a relayed path's views were computed from (the relay
//! journal's sessions and the relay host's conntrack lines): the witness only
//! carries the views, and a refused view is understood from its inputs.
//!
//! The file is NOT evidence and is built so that nothing can take it for
//! evidence:
//!
//! - its name ends in `_not_proven_diagnostic.txt`: never `.json`, never
//!   `_report`. The matrix validator walks the artifact directory for every
//!   `*.json` and the report validator opens a fixed list of
//!   `*_report.json` names (`ops_cross_network_reports`:
//!   `collect_json_paths`, `collect_report_paths`), so neither opens it;
//! - its content is a JSON object with none of the keys a report or a matrix
//!   record is recognised by (`suite`, `status`, `schema`, `network_context`,
//!   `git_commit`): the witness sits one level down, under `witness`. A
//!   reader that did open it, under any name, would find no known suite and
//!   skip it, as it skips any JSON of an unknown suite;
//! - it says `"not_evidence": true` and carries a notice in words.
//!
//! Writing it is best effort and changes no verdict: [`not_proven_cell`]
//! returns the same `NotProven` whether the write worked or not, and logs the
//! failure.

use super::scenario::ScenarioOutcome;
use super::{ScenarioReportPaths, ScenarioRun, append_command_output, nat_bracket};
use super::{nat_cell_not_proven, substrate};
use crate::ops_cross_network_nat_witness::NatPathExpectation;
use crate::vm_lab::orchestrator::error::StageOutcome;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

/// The end of the diagnostic's file name.
pub const DIAGNOSTIC_SUFFIX: &str = "_not_proven_diagnostic.txt";

/// The notice the file carries in words.
pub const NOT_EVIDENCE_NOTICE: &str = "NOT EVIDENCE. This file was written because the stage ended \
NOT PROVEN for this NAT profile. It is a debugging aid only: it is not a stage report, not a \
matrix record and not a witness, no validator reads it, and nothing in it may be copied into a \
report or counted toward a pass. The witness inside it, when there is one, was refused by the \
judge or could not be completed.";

/// Everything the diagnostic records about one NOT PROVEN cell.
pub struct NotProvenFacts<'a> {
    /// The stage's suite name, for example `cross_network_relay_remote_exit`.
    pub stage: &'a str,
    pub nat_profile: &'a str,
    /// The path the stage had to end on under this profile.
    pub expected_path: NatPathExpectation,
    /// The NOT PROVEN detail the stage returned, verbatim.
    pub detail: &'a str,
    /// The collected witness, whether or not the judge accepted it.
    pub witness: Option<&'a Value>,
    /// Why the witness is not usable: the step that failed, or the judge's
    /// problems, in the order the judge listed them.
    pub witness_problems: &'a [String],
    /// What the relay's view of each site was computed from (the journal's
    /// sessions, the relay host's conntrack lines, the view chosen), under a
    /// relayed path. Kept here and never in the witness, which is what the
    /// judge reads.
    pub witness_inputs: Option<&'a Value>,
    /// Whether the scenario was reached at all.
    pub scenario_ran: bool,
    /// The scenario's own outcome, when it produced one.
    pub scenario: Option<&'a ScenarioOutcome>,
}

/// Where the diagnostic of `stage` under `nat_profile` goes: in the stage
/// directory, beside the stage's report and log, under a name of its own.
pub fn diagnostic_path(stage_dir: &Path, stage: &str, nat_profile: &str) -> PathBuf {
    stage_dir.join(format!("{stage}_{nat_profile}{DIAGNOSTIC_SUFFIX}"))
}

fn scenario_value(outcome: &ScenarioOutcome) -> Value {
    let checks: Vec<Value> = outcome
        .checks
        .iter()
        .map(|(name, verdict)| json!({"name": name, "value": verdict.as_str()}))
        .collect();
    json!({
        "status": outcome.status.as_str(),
        "failure_summary": outcome.failure_summary,
        "checks": checks,
        "evidence_notes": outcome.evidence_notes,
        "path_status_line": outcome.path_status_line,
        "entry_status_line": outcome.entry_status_line,
        "entry_status_uncaptured_reason": outcome.entry_status_uncaptured_reason,
    })
}

/// The diagnostic as a JSON object.
pub fn diagnostic_value(facts: &NotProvenFacts<'_>) -> Value {
    json!({
        "kind": "nat_not_proven_diagnostic",
        "diagnostic_version": 1,
        "not_evidence": true,
        "notice": NOT_EVIDENCE_NOTICE,
        "stage": facts.stage,
        "nat_profile": facts.nat_profile,
        "expected_path": format!("{:?}", facts.expected_path),
        "detail": facts.detail,
        "witness_problems": facts.witness_problems,
        "witness": facts.witness,
        "witness_inputs": facts.witness_inputs,
        "scenario_ran": facts.scenario_ran,
        "scenario": facts.scenario.map(scenario_value),
    })
}

/// Write the diagnostic into `stage_dir` and return its path. An error says
/// what could not be written; the caller logs it and goes on.
pub fn write_diagnostic(stage_dir: &Path, facts: &NotProvenFacts<'_>) -> Result<PathBuf, String> {
    let path = diagnostic_path(stage_dir, facts.stage, facts.nat_profile);
    fs::create_dir_all(stage_dir).map_err(|err| format!("{}: {err}", stage_dir.display()))?;
    let mut body = serde_json::to_string_pretty(&diagnostic_value(facts))
        .map_err(|err| format!("rendering the diagnostic failed: {err}"))?;
    body.push('\n');
    fs::write(&path, body).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(path)
}

/// The `NotProven` outcome of a NAT-bracketed cell the bracket did not prove.
///
/// The outcome is exactly what the stage returned before the diagnostic
/// existed: `NotProven` with the same detail, whatever happens to the file.
/// The diagnostic is written first and its fate goes to the stage log, a
/// failure to write it included.
pub(super) fn not_proven_cell(
    paths: &ScenarioReportPaths<'_>,
    suite: &str,
    nat_profile: &substrate::NatProfileId,
    expectation: NatPathExpectation,
    reason: &str,
    outcome: &nat_bracket::BracketOutcome<ScenarioRun>,
) -> StageOutcome {
    let detail = format!("{suite} is not proven for NAT profile `{nat_profile}`: {reason}");
    let facts = NotProvenFacts {
        stage: suite,
        nat_profile: nat_profile.as_str(),
        expected_path: expectation,
        detail: &detail,
        witness: outcome.witness.as_ref(),
        witness_problems: &outcome.witness_problems,
        witness_inputs: outcome.witness_inputs.as_ref(),
        scenario_ran: outcome.scenario.is_some(),
        scenario: match &outcome.scenario {
            Some(Ok((_, scenario_outcome))) => Some(scenario_outcome),
            Some(Err(_)) | None => None,
        },
    };
    let note = match paths.report.parent() {
        Some(stage_dir) => match write_diagnostic(stage_dir, &facts) {
            Ok(path) => format!("written to {} (NOT evidence)", path.display()),
            Err(err) => format!("not written: {err}"),
        },
        None => "not written: the stage report path has no directory".to_owned(),
    };
    append_command_output(paths.log, "NAT not-proven diagnostic", note.as_bytes(), &[]);
    nat_cell_not_proven(detail)
}

#[cfg(test)]
mod tests {
    use super::super::scenario::{Checks, Verdict};
    use super::*;
    use crate::ops_cross_network_nat_witness::judge_nat_enforcement;
    use crate::ops_cross_network_nat_witness::tests::good;
    use crate::ops_cross_network_reports::{
        ValidateCrossNetworkNatMatrixConfig, execute_ops_validate_cross_network_nat_matrix,
    };
    use crate::vm_lab::orchestrator::error::ReasonCode;
    use std::collections::BTreeSet;

    const STAGE: &str = "cross_network_relay_remote_exit";

    /// A passing scenario outcome with one check of each value and some notes.
    fn passing_outcome() -> ScenarioOutcome {
        let mut checks = Checks::new();
        checks.record("relay_path_verified", Verdict::Pass);
        checks.record("direct_control_verified", Verdict::Fail);
        let mut outcome = ScenarioOutcome::passed(checks);
        outcome.evidence_notes = vec!["note one".to_owned(), "note two".to_owned()];
        outcome.path_status_line = Some("path_mode=relay_active".to_owned());
        outcome
    }

    /// A witness the judge refuses for a relayed path, with the judge's own
    /// problem list: the daemons' direct views are not the relay's.
    fn refused_witness() -> (Value, Vec<String>) {
        let witness = good("symmetric");
        let problems = judge_nat_enforcement("symmetric", NatPathExpectation::Relay, &witness)
            .expect_err("the judge must refuse a direct-path witness for a relayed path");
        assert!(!problems.is_empty());
        (witness, problems)
    }

    fn files_below(dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(files_below(&path));
            } else {
                found.push(path);
            }
        }
        found.sort();
        found
    }

    fn diagnostics_below(dir: &Path) -> Vec<PathBuf> {
        files_below(dir)
            .into_iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(DIAGNOSTIC_SUFFIX))
            })
            .collect()
    }

    /// What `validate-cross-network-nat-matrix` says about an artifact
    /// directory when the relay cell is demanded under `symmetric`.
    fn matrix_error(artifact_dir: &Path) -> String {
        execute_ops_validate_cross_network_nat_matrix(ValidateCrossNetworkNatMatrixConfig {
            reports: Vec::new(),
            artifact_dir: Some(artifact_dir.to_path_buf()),
            required_nat_profiles: vec!["symmetric".to_owned()],
            max_evidence_age_seconds: 60,
            expected_git_commit: None,
            output: None,
        })
        .expect_err("no stage report is present, so the relay cell is missing")
    }

    fn passing_scenario_run() -> ScenarioRun {
        Ok((STAGE, passing_outcome()))
    }

    #[test]
    fn the_diagnostic_is_named_so_that_no_report_or_matrix_reader_opens_it() {
        let dir = Path::new("/run/artifacts/cross_network_relay_remote_exit");
        for profile in ["symmetric", "full_cone", "port_restricted_cone"] {
            let path = diagnostic_path(dir, STAGE, profile);
            assert_eq!(path.parent(), Some(dir));
            let name = path.file_name().and_then(|name| name.to_str()).unwrap();
            assert!(name.ends_with("_not_proven_diagnostic.txt"), "{name}");
            // The matrix walker opens `*.json`; the report readers open fixed
            // `*_report.json` names; the stage logs are `*.log`.
            assert_ne!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("json"),
                "{name}"
            );
            assert!(!name.contains("_report"), "{name}");
            for idx in 0..3 {
                assert_ne!(
                    path,
                    super::super::stage_report_path_for_idx(dir, STAGE, profile, idx)
                );
                assert_ne!(
                    path,
                    super::super::stage_log_path_for_idx(dir, STAGE, profile, idx)
                );
            }
        }
        // One file per stage and profile.
        assert_ne!(
            diagnostic_path(dir, STAGE, "symmetric"),
            diagnostic_path(dir, STAGE, "full_cone")
        );
    }

    #[test]
    fn the_diagnostic_holds_the_witness_the_problems_and_the_scenario_and_says_it_is_not_evidence()
    {
        let (witness, problems) = refused_witness();
        let outcome = passing_outcome();
        let inputs = json!({"sites": {"c": {"chosen_view": "198.18.10.3:29000"}}});
        let facts = NotProvenFacts {
            stage: STAGE,
            nat_profile: "symmetric",
            expected_path: NatPathExpectation::Relay,
            detail: "the detail the stage returned",
            witness: Some(&witness),
            witness_problems: &problems,
            witness_inputs: Some(&inputs),
            scenario_ran: true,
            scenario: Some(&outcome),
        };
        let value = diagnostic_value(&facts);
        // Exactly these keys: none of them is one a report or a matrix record
        // is recognised by.
        let keys: BTreeSet<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "kind",
                "diagnostic_version",
                "not_evidence",
                "notice",
                "stage",
                "nat_profile",
                "expected_path",
                "detail",
                "witness_problems",
                "witness",
                "witness_inputs",
                "scenario_ran",
                "scenario",
            ])
        );
        for report_key in ["suite", "status", "schema", "network_context", "git_commit"] {
            assert!(value.get(report_key).is_none(), "{report_key}");
        }
        assert_eq!(value["not_evidence"], json!(true));
        assert!(
            value["notice"]
                .as_str()
                .is_some_and(|notice| notice.starts_with("NOT EVIDENCE")),
            "{value}"
        );
        assert_eq!(value["stage"], json!(STAGE));
        assert_eq!(value["nat_profile"], json!("symmetric"));
        assert_eq!(value["expected_path"], json!("Relay"));
        assert_eq!(value["detail"], json!("the detail the stage returned"));
        // The witness and the full problem list, in the judge's order.
        assert_eq!(value["witness"], witness);
        assert_eq!(value["witness_problems"], json!(problems));
        assert_eq!(value["witness_inputs"], inputs);
        // The scenario's own outcome.
        assert_eq!(value["scenario_ran"], json!(true));
        assert_eq!(value["scenario"]["status"], json!("pass"));
        assert_eq!(value["scenario"]["failure_summary"], json!(""));
        assert_eq!(
            value["scenario"]["checks"],
            json!([
                {"name": "relay_path_verified", "value": "pass"},
                {"name": "direct_control_verified", "value": "fail"},
            ])
        );
        assert_eq!(
            value["scenario"]["evidence_notes"],
            json!(["note one", "note two"])
        );
        assert_eq!(
            value["scenario"]["path_status_line"],
            json!("path_mode=relay_active")
        );
        assert!(value["scenario"]["entry_status_line"].is_null());
        // No witness and no scenario: null and false, never a missing key.
        let facts = NotProvenFacts {
            witness: None,
            witness_problems: &[],
            witness_inputs: None,
            scenario_ran: false,
            scenario: None,
            ..facts
        };
        let value = diagnostic_value(&facts);
        assert!(value["witness"].is_null() && value["scenario"].is_null());
        assert!(value["witness_inputs"].is_null());
        assert_eq!(value["scenario_ran"], json!(false));
        assert_eq!(value["witness_problems"], json!([]));
        assert_eq!(value["not_evidence"], json!(true));
    }

    #[test]
    fn a_refused_witness_never_yields_a_file_the_matrix_validator_accepts() {
        let (witness, problems) = refused_witness();
        let outcome = passing_outcome();
        let facts = NotProvenFacts {
            stage: STAGE,
            nat_profile: "symmetric",
            expected_path: NatPathExpectation::Relay,
            detail: "refused",
            witness: Some(&witness),
            witness_problems: &problems,
            witness_inputs: None,
            scenario_ran: true,
            scenario: Some(&outcome),
        };
        let artifacts = tempfile::tempdir().expect("tempdir");
        // The relay cell is demanded under `symmetric` and nothing fills it.
        let baseline = matrix_error(artifacts.path());
        assert!(
            baseline.contains(&format!(
                "missing matrix evidence: suite={STAGE} nat_profile=symmetric"
            )),
            "{baseline}"
        );
        let stage_dir = artifacts.path().join(STAGE);
        let written = write_diagnostic(&stage_dir, &facts).expect("diagnostic written");
        // One file, in the stage directory; it parses back as the object.
        assert_eq!(files_below(artifacts.path()), vec![written.clone()]);
        assert_eq!(written, diagnostic_path(&stage_dir, STAGE, "symmetric"));
        let read: Value = serde_json::from_str(&fs::read_to_string(&written).unwrap()).unwrap();
        assert_eq!(read, diagnostic_value(&facts));

        // As written, the matrix command does not open it: the cell is still
        // missing and nothing else is said.
        assert_eq!(matrix_error(artifacts.path()), baseline);
        // Under the one extension the matrix walker opens, the file is read,
        // names no known suite and is skipped: the same error, no cell filled.
        let as_json = stage_dir.join("copy.json");
        fs::copy(&written, &as_json).unwrap();
        assert_eq!(matrix_error(artifacts.path()), baseline);
        // Even under the exact name of the relay stage's own report it fills
        // no cell.
        let as_report = artifacts.path().join(format!("{STAGE}_report.json"));
        fs::copy(&written, &as_report).unwrap();
        assert_eq!(matrix_error(artifacts.path()), baseline);
    }

    #[test]
    fn a_directory_that_cannot_be_made_is_an_error_and_leaves_nothing_behind() {
        let (witness, problems) = refused_witness();
        let facts = NotProvenFacts {
            stage: STAGE,
            nat_profile: "symmetric",
            expected_path: NatPathExpectation::Relay,
            detail: "refused",
            witness: Some(&witness),
            witness_problems: &problems,
            witness_inputs: None,
            scenario_ran: false,
            scenario: None,
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, b"a file where a directory was expected").unwrap();
        let err = write_diagnostic(&blocker.join(STAGE), &facts).unwrap_err();
        assert!(err.contains("blocker"), "{err}");
        assert_eq!(files_below(tmp.path()), vec![blocker]);
    }

    #[test]
    fn a_diagnostic_path_that_is_a_directory_is_a_write_error_naming_the_path() {
        let facts = NotProvenFacts {
            stage: STAGE,
            nat_profile: "symmetric",
            expected_path: NatPathExpectation::Relay,
            detail: "refused",
            witness: None,
            witness_problems: &[],
            witness_inputs: None,
            scenario_ran: false,
            scenario: None,
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = diagnostic_path(tmp.path(), STAGE, "symmetric");
        fs::create_dir(&path).unwrap();
        let err = write_diagnostic(tmp.path(), &facts).unwrap_err();
        assert!(
            err.contains("_symmetric_not_proven_diagnostic.txt"),
            "{err}"
        );
        assert!(path.is_dir());
    }

    /// The bracket's own decision for `outcome`, which must be `NotProven`.
    fn not_proven_reason(outcome: &nat_bracket::BracketOutcome<ScenarioRun>) -> String {
        match outcome.decide(|ran| matches!(ran, Ok((_, scenario)) if scenario.is_pass())) {
            nat_bracket::BracketDecision::NotProven(reason) => reason,
            other => panic!("the bracket must not prove this run: {other:?}"),
        }
    }

    fn expected_stage_outcome(reason: &str) -> StageOutcome {
        StageOutcome::NotProven {
            reason: ReasonCode::RequiredCapabilityAbsent,
            detail: format!("{STAGE} is not proven for NAT profile `symmetric`: {reason}"),
        }
    }

    #[test]
    fn a_judge_refusal_of_a_passing_scenario_keeps_its_checks_and_notes_and_stays_not_proven() {
        let (witness, problems) = refused_witness();
        let outcome = nat_bracket::BracketOutcome {
            scenario: Some(passing_scenario_run()),
            witness: Some(witness.clone()),
            witness_problems: problems.clone(),
            cleanup_failure: None,
            control_failure: None,
            witness_inputs: None,
        };
        let reason = not_proven_reason(&outcome);
        let tmp = tempfile::tempdir().expect("tempdir");
        let stage_dir = tmp.path().join(STAGE);
        let report = stage_dir.join(format!("{STAGE}_report.json"));
        let log = stage_dir.join(format!("{STAGE}.log"));
        let paths = ScenarioReportPaths {
            report: &report,
            log: &log,
        };
        let profile = substrate::NatProfileId::parse("symmetric").expect("known profile");
        let got = not_proven_cell(
            &paths,
            STAGE,
            &profile,
            NatPathExpectation::Relay,
            &reason,
            &outcome,
        );
        // The outcome is the one the stage always returned, judge problems
        // and all.
        assert_eq!(got, expected_stage_outcome(&reason));
        assert!(reason.contains(&problems[0]), "{reason}");
        // One diagnostic beside the stage log, and no stage report.
        let diagnostic = diagnostic_path(&stage_dir, STAGE, "symmetric");
        let mut expected = vec![diagnostic.clone(), log.clone()];
        expected.sort();
        assert_eq!(files_below(tmp.path()), expected);
        assert!(!report.exists());
        let read: Value = serde_json::from_str(&fs::read_to_string(&diagnostic).unwrap()).unwrap();
        assert_eq!(read["not_evidence"], json!(true));
        assert_eq!(read["detail"], json!(expected_detail(&reason)));
        assert_eq!(read["witness"], witness);
        assert_eq!(read["witness_problems"], json!(problems));
        assert_eq!(read["scenario_ran"], json!(true));
        assert_eq!(read["scenario"]["status"], json!("pass"));
        assert_eq!(
            read["scenario"]["checks"],
            json!([
                {"name": "relay_path_verified", "value": "pass"},
                {"name": "direct_control_verified", "value": "fail"},
            ])
        );
        assert_eq!(
            read["scenario"]["evidence_notes"],
            json!(["note one", "note two"])
        );
        // The stage log says where it went.
        let log_text = fs::read_to_string(&log).unwrap();
        assert!(
            log_text.contains("== NAT not-proven diagnostic =="),
            "{log_text}"
        );
        assert!(
            log_text.contains(&diagnostic.display().to_string()),
            "{log_text}"
        );
        assert!(log_text.contains("NOT evidence"), "{log_text}");
        // And the matrix command still sees no relay cell.
        assert!(matrix_error(tmp.path()).contains(&format!(
            "missing matrix evidence: suite={STAGE} nat_profile=symmetric"
        )));
    }

    fn expected_detail(reason: &str) -> String {
        format!("{STAGE} is not proven for NAT profile `symmetric`: {reason}")
    }

    #[test]
    fn the_inputs_of_the_relay_views_are_in_the_diagnostic_and_never_in_the_witness() {
        let (witness, problems) = refused_witness();
        let inputs = json!({
            "window_start_epoch": 1_770_000_000u64,
            "sites": {"c": {
                "journal_sessions": [{"allocated_port": 40002, "hello_source": "198.18.10.3:48349"}],
                "conntrack_lines_into_relay": [
                    "udp 17 119 src=198.18.10.3 dst=198.18.10.4 sport=29000 dport=40002 src=198.18.10.4 dst=198.18.10.3 sport=40002 dport=29000 [ASSURED]"
                ],
                "chosen_view": "198.18.10.3:29000",
                "error": null,
            }},
        });
        // Whether or not the witness could be assembled, the inputs are kept.
        for kept_witness in [Some(witness.clone()), None] {
            let outcome = nat_bracket::BracketOutcome {
                scenario: Some(passing_scenario_run()),
                witness: kept_witness.clone(),
                witness_problems: problems.clone(),
                cleanup_failure: None,
                control_failure: None,
                witness_inputs: Some(inputs.clone()),
            };
            let reason = not_proven_reason(&outcome);
            let tmp = tempfile::tempdir().expect("tempdir");
            let report = tmp.path().join(STAGE).join(format!("{STAGE}_report.json"));
            let log = tmp.path().join(STAGE).join(format!("{STAGE}.log"));
            let paths = ScenarioReportPaths {
                report: &report,
                log: &log,
            };
            let profile = substrate::NatProfileId::parse("symmetric").expect("known profile");
            let got = not_proven_cell(
                &paths,
                STAGE,
                &profile,
                NatPathExpectation::Relay,
                &reason,
                &outcome,
            );
            assert_eq!(got, expected_stage_outcome(&reason));
            let diagnostic = diagnostic_path(&tmp.path().join(STAGE), STAGE, "symmetric");
            let read: Value =
                serde_json::from_str(&fs::read_to_string(&diagnostic).unwrap()).unwrap();
            assert_eq!(read["witness_inputs"], inputs);
            assert_eq!(read["witness"], kept_witness.unwrap_or(Value::Null));
            // The witness the judge reads never holds them.
            let witness_text = read["witness"].to_string();
            for key in [
                "chosen_view",
                "journal_sessions",
                "conntrack_lines_into_relay",
            ] {
                assert!(!witness_text.contains(key), "{key} is in the witness");
            }
        }
    }

    #[test]
    fn a_run_that_never_reached_the_scenario_is_recorded_without_one() {
        let outcome = nat_bracket::BracketOutcome::<ScenarioRun> {
            scenario: None,
            witness: None,
            witness_problems: vec!["the relay journal could not be read".to_owned()],
            cleanup_failure: None,
            control_failure: None,
            witness_inputs: None,
        };
        let reason = not_proven_reason(&outcome);
        let tmp = tempfile::tempdir().expect("tempdir");
        let report = tmp.path().join(STAGE).join(format!("{STAGE}_report.json"));
        let log = tmp.path().join(STAGE).join(format!("{STAGE}.log"));
        let paths = ScenarioReportPaths {
            report: &report,
            log: &log,
        };
        let profile = substrate::NatProfileId::parse("symmetric").expect("known profile");
        let got = not_proven_cell(
            &paths,
            STAGE,
            &profile,
            NatPathExpectation::Relay,
            &reason,
            &outcome,
        );
        assert_eq!(got, expected_stage_outcome(&reason));
        let diagnostic = diagnostic_path(&tmp.path().join(STAGE), STAGE, "symmetric");
        let read: Value = serde_json::from_str(&fs::read_to_string(&diagnostic).unwrap()).unwrap();
        assert_eq!(read["scenario_ran"], json!(false));
        assert!(read["scenario"].is_null() && read["witness"].is_null());
        assert_eq!(
            read["witness_problems"],
            json!(["the relay journal could not be read"])
        );
        assert_eq!(read["not_evidence"], json!(true));
    }

    #[test]
    fn a_diagnostic_that_cannot_be_written_changes_no_verdict_and_is_logged() {
        let (witness, problems) = refused_witness();
        let outcome = nat_bracket::BracketOutcome {
            scenario: Some(passing_scenario_run()),
            witness: Some(witness),
            witness_problems: problems,
            cleanup_failure: None,
            control_failure: None,
            witness_inputs: None,
        };
        let reason = not_proven_reason(&outcome);
        let tmp = tempfile::tempdir().expect("tempdir");
        // The stage directory is a file, so nothing can be written in it.
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, b"a file where the stage directory should be").unwrap();
        let report = blocker.join(format!("{STAGE}_report.json"));
        let log = tmp.path().join("logs").join(format!("{STAGE}.log"));
        let paths = ScenarioReportPaths {
            report: &report,
            log: &log,
        };
        let profile = substrate::NatProfileId::parse("symmetric").expect("known profile");
        let got = not_proven_cell(
            &paths,
            STAGE,
            &profile,
            NatPathExpectation::Relay,
            &reason,
            &outcome,
        );
        assert_eq!(got, expected_stage_outcome(&reason));
        assert_eq!(diagnostics_below(tmp.path()), Vec::<PathBuf>::new());
        let log_text = fs::read_to_string(&log).unwrap();
        assert!(
            log_text.contains("== NAT not-proven diagnostic =="),
            "{log_text}"
        );
        assert!(log_text.contains("not written: "), "{log_text}");
        assert!(log_text.contains("blocker"), "{log_text}");

        // A report path with no directory above it cannot hold one either.
        let report = Path::new("");
        let log = tmp.path().join("second.log");
        let paths = ScenarioReportPaths { report, log: &log };
        let got = not_proven_cell(
            &paths,
            STAGE,
            &profile,
            NatPathExpectation::Relay,
            &reason,
            &outcome,
        );
        assert_eq!(got, expected_stage_outcome(&reason));
        let log_text = fs::read_to_string(&log).unwrap();
        assert!(
            log_text.contains("not written: the stage report path has no directory"),
            "{log_text}"
        );
    }

    #[test]
    fn the_diagnostic_is_written_by_the_not_proven_arm_and_by_no_other() {
        let source = include_str!("../cross_network.rs");
        let production = source
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("production source");
        let body = production
            .split("\nfn run_nat_bracketed_scenario(")
            .nth(1)
            .and_then(|rest| rest.split("\nfn ").next())
            .expect("run_nat_bracketed_scenario body");
        let compact: String = body.split_whitespace().collect();
        assert_eq!(
            compact.matches("nat_diagnostic::").count(),
            1,
            "one writer in the bracketed run"
        );
        let arm = compact
            .find(
                "nat_bracket::BracketDecision::NotProven(reason)=>nat_diagnostic::not_proven_cell(",
            )
            .expect("the NotProven arm writes the diagnostic");
        let next_arm = compact
            .find("nat_bracket::BracketDecision::ScenarioFailed")
            .expect("the arm after NotProven");
        let control = compact
            .find("nat_bracket::BracketDecision::ControlFailed(")
            .expect("the ControlFailed arm");
        assert!(
            control < arm && arm < next_arm,
            "the call sits inside the NotProven arm, after ControlFailed and before the arm that reports the scenario"
        );
        // The ScenarioFailed / Proven arm writes the stage report and nothing
        // else about the NAT: a diagnostic never accompanies a stage report.
        assert!(!compact[next_arm..].contains("nat_diagnostic"));
    }

    // Kills mutant B10R (fs::write -> append): a second diagnostic of the
    // same path must REPLACE the first, so the file always holds exactly one
    // JSON document.
    #[test]
    fn a_second_diagnostic_of_the_same_cell_replaces_the_first_and_never_appends() {
        let (witness, problems) = refused_witness();
        let outcome = passing_outcome();
        let mut facts = NotProvenFacts {
            stage: STAGE,
            nat_profile: "symmetric",
            expected_path: NatPathExpectation::Relay,
            detail: "first cell",
            witness: Some(&witness),
            witness_problems: &problems,
            witness_inputs: None,
            scenario_ran: true,
            scenario: Some(&outcome),
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = write_diagnostic(tmp.path(), &facts).expect("first write");
        facts.detail = "second cell";
        let second = write_diagnostic(tmp.path(), &facts).expect("second write");
        assert_eq!(first, second);
        let body = fs::read_to_string(&second).unwrap();
        let read: Value = serde_json::from_str(&body).expect("exactly one JSON document, not two");
        assert_eq!(read["detail"], json!("second cell"));
    }

    // Kills mutant B15 (the stage dropped from the file name): profiles of
    // DIFFERENT stages must not collide on one diagnostic file.
    #[test]
    fn the_diagnostic_name_carries_the_stage_before_the_profile() {
        let dir = Path::new("/run/artifacts");
        for stage in [STAGE, "cross_network_direct_remote_exit"] {
            let name = diagnostic_path(dir, stage, "symmetric")
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap()
                .to_owned();
            assert!(
                name.starts_with(&format!("{stage}_")),
                "{name} must begin with the stage name"
            );
            assert!(
                name.contains("_symmetric_not_proven_diagnostic.txt"),
                "{name}"
            );
        }
    }
}
