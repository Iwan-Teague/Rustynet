#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=lib/required_test.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/required_test.sh"

echo "Running anchor secret redaction CI gates..."

rg -q 'MAX_ANCHOR_BUNDLE_PULL_TOKEN_BYTES' crates/rustynetd/src/daemon.rs
rg -q 'constant_time_ascii_eq' crates/rustynetd/src/daemon.rs
# AQ-44/E8: the anchor keeps NO per-flow logs (retention documented in the
# README). The old probes required `served peer=`/`request failed peer=`
# lines carrying a token thumbprint; those emission sites were removed by
# 6b08be403 and the probe must now assert the removal persisted — a per-flow
# line regressing back in fails the gate instead of a missing line doing so.
# Fail-closed on rg error (exit 2, e.g. daemon.rs unreadable): a probe that
# cannot assert anything is a failure, not a pass.
anchor_inverted_status=0
rg -q 'anchor_bundle_pull: (served|request failed) peer=' crates/rustynetd/src/daemon.rs || anchor_inverted_status=$?
if [ "$anchor_inverted_status" -eq 0 ]; then
  echo "per-flow anchor bundle-pull log lines must stay removed (AQ-44/E8: no per-flow logs, no token thumbprints in journals)" >&2
  exit 1
elif [ "$anchor_inverted_status" -ne 1 ]; then
  echo "anchor gate: AQ-44/E8 inverted probe could not assert removal (rg exit $anchor_inverted_status)" >&2
  exit 1
fi

# OI-20 gate hygiene: pattern 1 KEEPS ` token=` — the daemon's anchor
# emissions are often multi-line log:: macro calls whose format string
# sits on the line after `log::info!(`, which the single-line log-macro
# pattern below cannot see. The ONLY tolerated matches are the
# negative-witness fixtures listed in anchor_exempt_fixtures below (test
# literals — a #[test] journal line `... token=...` fed to a redaction or
# journal validator to prove it FAILS CLOSED on leaky lines): each is
# exempted by EXACT CONTENT in its EXACT FILE (never by line number), and
# every exemption prints a note.
# Negative-witness fixtures: test literals that feed a LEAKY line to a
# redaction/journal validator to prove the validator FAILS on it. Each is
# exempted by EXACT CONTENT in its EXACT FILE (never by line number), and
# every exemption prints a note; any other pattern-1 match still fails the
# gate. `path|trimmed line` entries (a trimmed line contains no `|`).
anchor_exempt_fixtures=(
  'crates/rustynet-cli/src/bin/live_linux_anchor_test.rs|"Jul 01 anchor_bundle_pull: peer=relay-1 token=ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";'
  'crates/rustynet-cli/src/bin/live_linux_anchor_test.rs|let leaky = format!("Jul 01 anchor_bundle_pull: served token={SAMPLE_PULL_TOKEN}");'
  'crates/rustynet-cli/src/vm_lab/orchestrator/role_validation/anchor.rs|&format!("anchor_bundle_pull: request rejected token={INVALID_TOKEN_PROBE}"),'
  'crates/rustynet-cli/src/vm_lab/orchestrator/role_validation/anchor.rs|evaluate_bundle_pull_journal(&format!("anchor_bundle_pull: x {served}"), &secrets),'
  'crates/rustynet-cli/src/vm_lab/orchestrator/role_validation/anchor.rs|evaluate_bundle_pull_journal("anchor_bundle_pull: listening addr=x", &secrets),'
)
anchor_pattern1_status=0
anchor_matches=$(rg -n 'anchor_bundle_pull:.*(raw_token|token_material| token=|secret|presented|expected)' crates/rustynetd/src crates/rustynet-cli/src) || anchor_pattern1_status=$?
if [ "$anchor_pattern1_status" -ne 0 ] && [ "$anchor_pattern1_status" -ne 1 ]; then
  echo "anchor gate: pattern 1 rg could not scan (exit $anchor_pattern1_status)" >&2
  exit 1
fi
if [ "$anchor_pattern1_status" -eq 0 ]; then
  anchor_unexempted=""
  while IFS= read -r anchor_match; do
    [ -z "$anchor_match" ] && continue
    anchor_file="${anchor_match%%:*}"
    anchor_text="${anchor_match#*:*:}"
    anchor_trimmed="$(printf '%s' "$anchor_text" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    anchor_exempted=0
    for anchor_fixture in "${anchor_exempt_fixtures[@]}"; do
      anchor_fixture_file="${anchor_fixture%%|*}"
      anchor_fixture_line="${anchor_fixture#*|}"
      if [ "$anchor_file" = "$anchor_fixture_file" ] && [ "$anchor_trimmed" = "$anchor_fixture_line" ]; then
        echo "note: pattern 1 exempted the negative-witness fixture literal by exact content in $anchor_fixture_file (test input proving fail-closed redaction, not an emission)"
        anchor_exempted=1
        break
      fi
    done
    if [ "$anchor_exempted" -eq 1 ]; then continue; fi
    anchor_unexempted+="$anchor_match"$'\n'
  done <<<"$anchor_matches"
  if [ -n "$anchor_unexempted" ]; then
    printf '%s' "$anchor_unexempted"
    echo "anchor bundle-pull log line appears to expose token/secret context" >&2
    exit 1
  fi
fi

anchor_pattern2_status=0
anchor_pattern2_matches=$(rg -n 'log::(info|warn|error|debug|trace)!\([^;]*(presented_token|presented|expected_token|bundle_pull_token|pull_key| token=|enrollment token written|--token)' crates/rustynetd/src crates/rustynet-cli/src) || anchor_pattern2_status=$?
if [ "$anchor_pattern2_status" -eq 0 ]; then
  printf '%s\n' "$anchor_pattern2_matches"
  echo "log macro appears to include sensitive token material" >&2
  exit 1
elif [ "$anchor_pattern2_status" -ne 1 ]; then
  echo "anchor gate: log-macro pattern could not scan (exit $anchor_pattern2_status)" >&2
  exit 1
fi

# Every filtered cargo test below must prove it RAN at least one test:
# a filter matching 0 tests (e.g. the thumbprint tests AQ-44 removed)
# used to pass vacuously, which is a fail-open gate.
run_anchor_test_filter() {
  local anchor_filter_label="$1"
  shift
  # run_required_test (scripts/ci/lib/required_test.sh) fails on a cargo
  # failure OR on zero passed tests.
  run_required_test "$@" || {
    echo "anchor gate: cargo test $anchor_filter_label failed or ran 0 tests (vacuous filter -- rename it to a real current test)" >&2
    exit 1
  }
}

# Fail closed BEFORE running a filtered test if the named test does not
# even exist in the tree: a renamed or deleted gate test must fail the
# gate with a clear reason (run_required_test would also catch the
# 0-passed case, but the existence probe names the actual drift).
require_daemon_test_exists() {
  local anchor_test_name="$1"
  if ! rg -q "fn ${anchor_test_name}\\(" crates/rustynetd/src/daemon.rs; then
    echo "anchor gate: test ${anchor_test_name} does not exist in crates/rustynetd/src/daemon.rs (renamed or deleted — update the gate to the real current test name)" >&2
    exit 1
  fi
}

# The two bundle-pull listener tests below are the REAL redaction witness:
# the first proves an accepted token exchange never logs the token or the
# key, the second proves a refused/forged token logs only the refusal
# variant and no secret (see daemon.rs).
require_daemon_test_exists anchor_bundle_pull_accepts_a_token_once_and_never_the_key_itself
require_daemon_test_exists anchor_bundle_pull_forged_tokens_record_nothing_and_do_not_block_a_real_one
run_anchor_test_filter "-p rustynetd 'daemon::tests::anchor_bundle_pull_accepts_a_token_once_and_never_the_key_itself'" -p rustynetd 'daemon::tests::anchor_bundle_pull_accepts_a_token_once_and_never_the_key_itself' -- --nocapture
run_anchor_test_filter "-p rustynetd 'daemon::tests::anchor_bundle_pull_forged_tokens_record_nothing_and_do_not_block_a_real_one'" -p rustynetd 'daemon::tests::anchor_bundle_pull_forged_tokens_record_nothing_and_do_not_block_a_real_one' -- --nocapture
# `anchor_bundle_pull_token_thumbprint_is_trimmed_digest_prefix` was DELETED
# here: AQ-44/6b08be403 removed the thumbprint tests, so the filter ran 0
# tests and passed vacuously. The inverted AQ-44/E8 probe above now asserts
# the removal persisted instead.
# The relay health-renderers test lives in the `rustynet-relay` BIN target,
# which is gated behind required-features = ["daemon"] (Cargo.toml:49-52) —
# without the feature cargo test silently runs 0 targets and every filter
# on this crate was vacuous, including the old
# `daemon::tests::health_renderers_expose_counts_without_secrets` one (the
# test is at crates/rustynet-relay/src/main.rs:4761, `mod tests`, not
# `daemon::tests`, and the bin was never built). Build with the feature and
# filter by the real test name.
run_anchor_test_filter "-p rustynet-relay --features daemon 'health_renderers_expose_counts_without_secrets'" -p rustynet-relay --features daemon 'health_renderers_expose_counts_without_secrets' -- --nocapture

echo "Anchor secret redaction CI gates: PASS"
