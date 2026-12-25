#!/usr/bin/env bash
# Shows that scripts/check-controls.py accepts a control whose script a gate runs
# and rejects one that no gate runs. Each case is a small fake repo (--root).
set -u
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

# mk <case> <checks as a TOML list>
# Fake repo: `verify` needs `lint`, which runs scripts/a.sh. `make suite` (a workflow
# job) runs scripts/b.sh. ci.yml names scripts/c.sh. `test-manual` runs tests/m.sh and
# is neither in verify nor in a workflow. scripts/z.sh is in no Makefile target.
mk() {
  local d=$tmp/$1
  mkdir -p "$d/scripts" "$d/tests" "$d/.github/workflows" "$d/compliance"
  for f in scripts/a.sh scripts/b.sh scripts/c.sh scripts/z.sh tests/m.sh; do : > "$d/$f"; done
  printf '%s\n' \
    '.PHONY: verify lint suite test-manual' \
    '# scripts/z.sh is only named in this comment' \
    'verify: lint' \
    '	@echo done' \
    'lint:' \
    '	scripts/a.sh' \
    'suite:' \
    '	scripts/b.sh' \
    'test-manual:' \
    '	tests/m.sh' > "$d/Makefile"
  printf '%s\n' \
    'on:' \
    '  push:' \
    '  pull_request:' \
    'env:' \
    '  FLAG: 1' \
    'jobs:' \
    '  static:' \
    '    steps:' \
    '      - run: make suite' \
    '      - run: scripts/c.sh' \
    '  other:' \
    '    steps:' \
    '      - run: true' \
    'after:' \
    '  late:' \
    '    steps: []' > "$d/.github/workflows/ci.yml"
  printf '%s\n' 'jobs:' '  verify:' '    steps:' '      - run: true' > "$d/.github/workflows/rel.yml"
  mkdir -p "$d/crates/x/src"
  cat > "$d/crates/x/src/lib.rs" <<'RS'
#[test]
fn real_test() {}

#[tokio::test(flavor = "current_thread")]
async fn real_async() {}

#[test]
#[should_panic]
/// A doc line between the attribute and the fn.
pub(crate) fn real_panics() { panic!() }

// fn zz_comment_only() {}
// #[test] fn zz_line_comment_test() {}
/* fn zz_block_comment() {} */
/* #[test] fn zz_block_comment_test() {} */
/* /* */ #[test] fn zz_nested() {} */
#[test]
fn zz_after_nested() {}
#[test]
fn zz_name_extra() {}
#[test]
fn extra_zz_name() {}
#[test] macro_fn zz_macro_name() {}
#[test] pubfn zz_pubfn() {}
#[test] fnzz_nospace() {}
const S: &str = "fn zz_in_string() {}";
const S2: &str = "#[test] fn zz_in_string_test() {}";
const R: &str = r#"fn zz_in_raw() {}"#;
const R2: &str = r##"#[test] fn zz_in_raw_test() {}"##;
const R3: &str = r#"one " quote, then #[test] fn zz_in_raw_quoted_test() {}"#;

fn zz_plain() {}

#[cfg(test)]
fn zz_cfg_only() {}

#[test]
#[ignore]
fn zz_ignored() {}

#[test]
#[ignore = "slow"]
fn zz_ignored_with_reason() {}

#[test]
fn zz_followed() {}
fn zz_after_a_test() {}
RS
  printf '%s\n' \
    'current_phase = 1' \
    '[[control]]' \
    'id = "X-01"' \
    'statement = "s"' \
    'plan = "1"' \
    'phase = 1' \
    'status = "enforced"' \
    "checks = $2" > "$d/compliance/controls.toml"
}
check() { python3 -I scripts/check-controls.py --root "$tmp/$1" 2>&1; }

python3 -I scripts/check-controls.py >/dev/null 2>&1 || { echo "FAIL: the repo's own matrix is rejected"; fail=1; }

ok() { # <case> <checks>
  mk "$1" "$2"
  check "$1" >/dev/null || { echo "FAIL: rejected: $1"; fail=1; }
}
rej() { # <case> <checks> <expected text>
  local out
  mk "$1" "$2"
  if out=$(check "$1"); then
    echo "FAIL: accepted: $1"; fail=1
  elif ! printf '%s' "$out" | grep -qF -- "$3"; then
    echo "FAIL: $1 rejected for another reason: $out"; fail=1
  fi
}

ok  in-verify         '["script:scripts/a.sh"]'
ok  workflow-target   '["script:scripts/b.sh"]'
ok  workflow-path     '["script:scripts/c.sh"]'
ok  manual-plus-gate  '["script:scripts/a.sh", "manual:tests/m.sh"]'

ok  workflow-job      '["script:scripts/a.sh", "workflow:rel.yml:verify"]'
rej workflow-no-job   '["script:scripts/a.sh", "workflow:rel.yml:nope"]'  "workflow job not found"
rej workflow-no-file  '["script:scripts/a.sh", "workflow:none.yml:verify"]' "workflow file not found"
rej workflow-traverse '["script:scripts/a.sh", "workflow:../Makefile:verify"]' "workflow file not found"
rej script-in-comment '["script:scripts/z.sh"]'                      "not run by verify"
rej script-manual-tgt '["script:tests/m.sh"]'                        "not run by verify"
rej script-missing    '["script:scripts/none.sh"]'                   "not found"
rej manual-only       '["manual:tests/m.sh"]'                        "only manual checks"
rej manual-no-target  '["script:scripts/a.sh", "manual:scripts/z.sh"]' "not run by any Makefile target"
rej manual-missing    '["script:scripts/a.sh", "manual:tests/none.sh"]' "not found"
rej unknown-form      '["run:scripts/a.sh"]'                         "unknown check form"
rej no-checks         '[]'                                           "no checks"

# test:<fn> must be a real, live test
ok  test-plain        '["test:real_test"]'
ok  test-async        '["test:real_async"]'
ok  test-attr-doc     '["test:real_panics"]'
rej test-missing      '["test:zz_nowhere"]'                          "test fn not found: zz_nowhere"
rej test-comment      '["test:zz_comment_only"]'                     "test fn not found"
rej test-block-cmt    '["test:zz_block_comment"]'                    "test fn not found"
rej test-in-string    '["test:zz_in_string"]'                        "test fn not found"
rej test-in-raw       '["test:zz_in_raw"]'                           "test fn not found"
rej test-line-cmt-tst '["test:zz_line_comment_test"]'                "test fn not found"
rej test-block-cmt-ts '["test:zz_block_comment_test"]'               "test fn not found"
rej test-str-tst      '["test:zz_in_string_test"]'                   "test fn not found"
rej test-raw-tst      '["test:zz_in_raw_test"]'                      "test fn not found"
rej test-nested-cmt   '["test:zz_nested"]'                           "test fn not found"
ok  test-after-nested '["test:zz_after_nested"]'
rej test-prefix       '["test:zz_name"]'                             "test fn not found: zz_name"
rej test-glued-pub    '["test:zz_pubfn"]'                            "test fn not found: zz_pubfn"
rej test-glued-name   '["test:zz_nospace"]'                          "test fn not found: zz_nospace"
rej test-suffix-of    '["test:zz_macro_name"]'                       "test fn not found: zz_macro_name"
ok  test-longer-name  '["test:zz_name_extra"]'
rej test-raw-quoted   '["test:zz_in_raw_quoted_test"]'               "test fn not found"
rej test-no-attr      '["test:zz_plain"]'                            "no test attribute"
rej test-cfg-only     '["test:zz_cfg_only"]'                         "no test attribute"
rej test-after-test   '["test:zz_after_a_test"]'                     "no test attribute"
rej test-ignored      '["test:zz_ignored"]'                          "is ignored"
rej test-ignored-why  '["test:zz_ignored_with_reason"]'              "is ignored"
ok  test-followed     '["test:zz_followed"]'

# ci:<job> and script:<path> names that are not there
ok  ci-job            '["script:scripts/a.sh", "ci:static"]'
rej ci-missing        '["script:scripts/a.sh", "ci:nope"]'           "CI job not found: nope"
rej ci-trigger-push   '["script:scripts/a.sh", "ci:push"]'           "CI job not found: push"
rej ci-trigger-pr     '["script:scripts/a.sh", "ci:pull_request"]'   "CI job not found: pull_request"
rej ci-after-jobs     '["script:scripts/a.sh", "ci:late"]'           "CI job not found: late"
rej ci-env-key        '["script:scripts/a.sh", "ci:env"]'            "CI job not found: env"
rej workflow-trigger  '["script:scripts/a.sh", "workflow:ci.yml:push"]' "workflow job not found"
ok  workflow-job-ci   '["script:scripts/a.sh", "workflow:ci.yml:other"]'
rej ci-in-run-line    '["script:scripts/a.sh", "ci:run"]'            "CI job not found: run"
rej script-dir        '["script:scripts"]'                           "not found"

[ "$fail" = 0 ] && echo "controls-check: ok"
exit "$fail"
