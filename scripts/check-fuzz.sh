#!/usr/bin/env bash
# Policy gate for the fuzz crate (plan 24, task P7-3, invariants 11 and 13). Read-only. No build,
# no network, no nightly toolchain: it reads text files.
#
#   scripts/check-fuzz.sh [repo-root]
#
# It fails when:
#   - fuzz/Cargo.toml or fuzz/Cargo.lock is missing, or the crate has no `[workspace]` of its own
#   - the crate is a member of the main workspace, or fuzz-only crates (libfuzzer-sys, cargo-fuzz)
#     appear in the main Cargo.lock
#   - the fuzz lockfile or manifest names a crate of a banned family (arti-*, tor-*, hickory-*,
#     trust-dns-*) or a banned crate (reqwest, native-tls, openssl and the others of deny.toml)
#   - the fuzz manifest has a git or registry dependency, a path dependency outside the four
#     crates of this repo, or a `[patch]` or `[replace]` table, or the fuzz lockfile has a package
#     that does not come from crates.io (a path package without a source is the crate itself)
#   - fuzz/deny.toml differs from deny.toml by anything but comments and the NCSA license
#   - fuzz/rust-toolchain.toml does not pin a dated nightly (`nightly-YYYY-MM-DD`)
#   - a workflow uses an action that is not pinned to a full commit hash, has no top level
#     `permissions:` block, grants write at the top level (or `write-all`), or runs on
#     `pull_request_target`
#   - `.github/workflows/fuzz.yml` is missing, has no `schedule` with a `cron`, has no
#     `workflow_dispatch`, runs on a pull request or a push (block or flow form of `on:`), grants
#     write anywhere (a job included), or has a checkout without `persist-credentials: false`
#   - `.github/workflows/ci.yml` has no job `fuzz-build` that runs `make fuzz-build` as a step
#     command (a comment or an echo does not count), or the job is switched off with `if: false`
#     or `continue-on-error: true`
#   - a source file of the fuzz crate lacks `#![forbid(unsafe_code)]`
# `scripts/check-fuzz-test.sh` shows that each rule rejects a file that breaks it.
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
fuzz="$root/fuzz"
status=0
fail() {
  echo "check-fuzz: $*" >&2
  status=1
}

banned_family='^(arti|tor|hickory|trust-dns)-'
banned_exact='^(reqwest|ureq|isahc|curl|native-tls|openssl|openssl-sys|dns-lookup|trust-dns-resolver|hickory-resolver)$'
allowed_paths='^\.\./crates/(core|net|server|testkit)$'

for f in "$fuzz/Cargo.toml" "$fuzz/Cargo.lock" "$fuzz/rust-toolchain.toml" "$fuzz/deny.toml" \
  "$root/Cargo.lock" "$root/Cargo.toml" "$root/deny.toml"; do
  [ -f "$f" ] || fail "missing file: ${f#"$root"/}"
done
[ "$status" -eq 0 ] || exit "$status"

# Own workspace: the checks of the fuzz targets panic on purpose, which the workspace lints
# (invariant 7) would reject. `fuzz/README.md` says what is done instead.
grep -q '^\[workspace\]' "$fuzz/Cargo.toml" || fail "fuzz/Cargo.toml has no [workspace] of its own"
if sed -n '/^members *=/,/\]/p' "$root/Cargo.toml" | grep -q 'fuzz'; then
  fail "the fuzz crate is a member of the main workspace"
fi

# The fuzz engine lives only in the fuzz lockfile.
for crate in libfuzzer-sys cargo-fuzz; do
  if grep -qx "name = \"$crate\"" "$root/Cargo.lock"; then
    fail "$crate is in the main Cargo.lock"
  fi
done

# Banned crates in the fuzz lockfile (the whole resolved tree) and in the manifest (direct).
lock_names=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$fuzz/Cargo.lock" | sort -u)
manifest_names=$(awk '
  /^\[/ { dep = ($0 ~ /dependencies\]$/) ; next }
  dep && /^[A-Za-z0-9_-]+[ \t]*=/ { sub(/[ \t]*=.*/, ""); print }
' "$fuzz/Cargo.toml" | sort -u)
for n in $lock_names $manifest_names; do
  if printf '%s\n' "$n" | grep -Eq "$banned_family|$banned_exact"; then
    fail "banned crate in the fuzz crate: $n"
  fi
done

# Where the code comes from. Only crates.io, and the four crates of this repo by path.
if grep -Eq '^\[(patch|replace)' "$fuzz/Cargo.toml"; then
  fail "fuzz/Cargo.toml has a [patch] or [replace] table"
fi
dep_lines=$(awk '/^\[/ { dep = ($0 ~ /dependencies/) ; next } dep && NF && $0 !~ /^[ \t]*#/ { print }' "$fuzz/Cargo.toml")
if printf '%s\n' "$dep_lines" | grep -Eq '(^|[ ,{.])(git|registry|registry-index)[ \t]*='; then
  fail "fuzz/Cargo.toml has a git or registry dependency"
fi
for p in $(printf '%s\n' "$dep_lines" | sed -n 's/.*[ ,{.]path[ \t]*=[ \t]*"\([^"]*\)".*/\1/p'); do
  printf '%s\n' "$p" | grep -Eq "$allowed_paths" || fail "fuzz/Cargo.toml has a path dependency outside this repo's crates: $p"
done
# A package with a source other than crates.io (git, another registry) is refused.
if grep '^source = ' "$fuzz/Cargo.lock" | grep -qv '^source = "registry+https://github.com/rust-lang/crates.io-index"$'; then
  fail "fuzz/Cargo.lock has a package that does not come from crates.io"
fi

# The license and ban list of the fuzz crate is the root list plus NCSA, nothing weaker.
plain() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
if ! diff <(plain "$root/deny.toml") <(plain "$fuzz/deny.toml" | grep -Fvx '    "NCSA",') >/dev/null; then
  fail "fuzz/deny.toml differs from deny.toml by more than comments and the NCSA license"
fi
grep -Fqx '    "NCSA",' "$fuzz/deny.toml" || fail "fuzz/deny.toml does not allow NCSA (libfuzzer-sys needs it)"

# A dated nightly: a floating `nightly` would change under the CI run.
if ! grep -Eq '^channel = "nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}"' "$fuzz/rust-toolchain.toml"; then
  fail "fuzz/rust-toolchain.toml must pin a dated nightly (nightly-YYYY-MM-DD)"
fi

# Workflows: pinned actions, least privilege, no pull_request_target.
if [ -d "$root/.github/workflows" ]; then
  for wf in "$root"/.github/workflows/*.yml; do
    [ -f "$wf" ] || continue
    rel=${wf#"$root"/}
    unpinned=$(grep -E '^[[:space:]-]*uses:' "$wf" | grep -Ev '@[0-9a-f]{40}([[:space:]]|$)' || true)
    if [ -n "$unpinned" ]; then
      fail "$rel: action not pinned to a commit hash: $(printf '%s' "$unpinned" | head -1 | tr -s ' ')"
    fi
    grep -q '^permissions:' "$wf" || fail "$rel: no top level permissions block"
    if grep -Eq '^[[:space:]]*permissions:[[:space:]]*write-all' "$wf"; then
      fail "$rel: permissions: write-all"
    fi
    # The top level block is the lines after `permissions:` that are indented.
    top=$(awk '/^permissions:/ { on = 1; print; next } on && /^[^[:space:]#]/ { on = 0 } on { print }' "$wf")
    if printf '%s\n' "$top" | grep -Eq ':[[:space:]]*write'; then
      fail "$rel: the top level permissions block grants write"
    fi
    if grep -Eq '^[[:space:]]*pull_request_target[[:space:]]*:?' "$wf" || grep -Eq '^on:.*pull_request_target' "$wf"; then
      fail "$rel: runs on pull_request_target"
    fi
  done
fi

# The weekly run and the build check that the control FUZ-01 names must exist.
fz="$root/.github/workflows/fuzz.yml"
if [ ! -f "$fz" ]; then
  fail ".github/workflows/fuzz.yml is missing (the weekly fuzz run)"
else
  grep -Eq '^[[:space:]]+schedule:' "$fz" && grep -Eq '^[[:space:]]+-[[:space:]]*cron:' "$fz" \
    || fail "fuzz.yml has no schedule with a cron"
  grep -Eq '^[[:space:]]+workflow_dispatch:' "$fz" || fail "fuzz.yml has no workflow_dispatch"
  if grep -Eq '^[[:space:]]+(pull_request|push):' "$fz" || grep -Eq '^on:.*(pull_request|push)' "$fz"; then
    fail "fuzz.yml runs on a pull request or a push: it must never block one"
  fi
  if grep -Eq ':[[:space:]]*write' "$fz"; then
    fail "fuzz.yml grants write (no job of the weekly run writes to the repository)"
  fi
  # Every checkout step carries `persist-credentials: false` in its own `with:` block.
  missing=$(awk '
    function flush() { if (co && !ok) bad = 1 }
    /^[[:space:]]*-[[:space:]]/ { flush(); co = 0; ok = 0 }
    /uses:[[:space:]]*actions\/checkout@/ { co = 1 }
    /^[[:space:]]*persist-credentials:[[:space:]]*false([[:space:]]|$)/ { ok = 1 }
    END { flush(); print bad + 0 }
  ' "$fz")
  [ "$missing" = 0 ] || fail "fuzz.yml: a checkout step has no persist-credentials: false"
fi
ci="$root/.github/workflows/ci.yml"
if [ -f "$ci" ]; then
  if ! grep -Eq '^  fuzz-build:' "$ci"; then
    fail "ci.yml has no job fuzz-build"
  else
    # The lines of the job: from its key to the next key at the same indent.
    job=$(awk '/^  fuzz-build:/ { on = 1; next } on && /^  [A-Za-z_-]+:/ { on = 0 } on { print }' "$ci")
    # A step command: `run: make fuzz-build`, or a line of a `run: |` block that is that command.
    # A comment, an echo or a quoted string is not one.
    if ! printf '%s\n' "$job" | grep -Eq '^[[:space:]]*(-[[:space:]]+)?(run:[[:space:]]*)?make fuzz-build[[:space:]]*$'; then
      fail "ci.yml: job fuzz-build does not run make fuzz-build as a step command"
    fi
    if printf '%s\n' "$job" | grep -Eq '^[[:space:]]*(if:[[:space:]]*(false|"false")|continue-on-error:[[:space:]]*true)[[:space:]]*$'; then
      fail "ci.yml: job fuzz-build is switched off (if: false) or may fail without failing the run"
    fi
  fi
else
  fail "missing file: .github/workflows/ci.yml"
fi

# Invariant 6 does not reach this crate (own workspace), so each source file forbids unsafe itself.
for f in "$fuzz"/src/lib.rs "$fuzz"/fuzz_targets/*.rs "$fuzz"/examples/*.rs; do
  [ -f "$f" ] || continue
  grep -q '^#!\[forbid(unsafe_code)\]' "$f" || fail "${f#"$root"/} has no #![forbid(unsafe_code)]"
done

[ "$status" -eq 0 ] && echo "check-fuzz: ok ($(printf '%s\n' "$lock_names" | wc -l | tr -d ' ') crates in the fuzz lockfile)"
exit "$status"
