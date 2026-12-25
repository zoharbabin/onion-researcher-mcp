#!/usr/bin/env bash
# Shows that scripts/check-fuzz.sh (and so scripts/check-banned-deps.sh) accepts the real files
# and rejects each broken copy. Each case is a copy of the files the gate reads, with one edit.
# No build, no network.
set -u
cd "$(dirname "$0")/.."
src=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

# mkroot <case>: a copy of the real files in $tmp/<case>.
mkroot() {
  local r="$tmp/$1"
  mkdir -p "$r/fuzz" "$r/.github"
  cp "$src/Cargo.toml" "$src/Cargo.lock" "$src/deny.toml" "$r/"
  cp "$src/fuzz/Cargo.toml" "$src/fuzz/Cargo.lock" "$src/fuzz/rust-toolchain.toml" "$src/fuzz/deny.toml" "$r/fuzz/"
  cp -R "$src/.github/workflows" "$r/.github/workflows"
  mkdir -p "$r/fuzz/src" "$r/fuzz/fuzz_targets" "$r/fuzz/examples"
  cp "$src/fuzz/src/lib.rs" "$r/fuzz/src/"
  cp "$src/fuzz/fuzz_targets/sanitize.rs" "$r/fuzz/fuzz_targets/"
  cp "$src/fuzz/examples/gen_seeds.rs" "$r/fuzz/examples/"
  echo "$r"
}

accept() {
  if scripts/check-fuzz.sh "$1" >"$tmp/out" 2>&1; then
    echo "ok   accepted: $2"
  else
    echo "FAIL should be accepted: $2" >&2
    cat "$tmp/out" >&2
    fail=1
  fi
}

reject() {
  if scripts/check-fuzz.sh "$1" >"$tmp/out" 2>&1; then
    echo "FAIL not rejected: $2" >&2
    fail=1
  elif grep -q "$3" "$tmp/out"; then
    echo "ok   rejected: $2"
  else
    echo "FAIL rejected for another reason: $2 (wanted '$3')" >&2
    cat "$tmp/out" >&2
    fail=1
  fi
}

# add_lock <root> <file> <crate>: a package entry in a lockfile.
add_lock() {
  printf '\n[[package]]\nname = "%s"\nversion = "0.0.1"\n' "$3" >>"$1/$2"
}

# The real files.
r=$(mkroot good)
accept "$r" "the real fuzz crate"

# Banned families and crates in the fuzz lockfile.
for c in arti-client tor-rtcompat hickory-proto trust-dns-proto reqwest native-tls openssl openssl-sys ureq dns-lookup; do
  r=$(mkroot "lock-$c")
  add_lock "$r" fuzz/Cargo.lock "$c"
  reject "$r" "$c in fuzz/Cargo.lock" "banned crate in the fuzz crate: $c"
done

# A banned crate named in the manifest, in either dependency table.
r=$(mkroot manifest-dep)
printf '\n[dependencies.extra]\n' >/dev/null
sed -i.bak 's/^\[dependencies\]$/[dependencies]\nreqwest = "0.12"/' "$r/fuzz/Cargo.toml"
reject "$r" "reqwest in [dependencies] of fuzz/Cargo.toml" "banned crate in the fuzz crate: reqwest"
r=$(mkroot manifest-dev)
printf '\n[dev-dependencies]\nhickory-resolver = "0.25"\n' >>"$r/fuzz/Cargo.toml"
reject "$r" "hickory-resolver in [dev-dependencies]" "banned crate in the fuzz crate: hickory-resolver"

# The fuzz engine must not reach the main lockfile.
r=$(mkroot main-lock)
add_lock "$r" Cargo.lock libfuzzer-sys
reject "$r" "libfuzzer-sys in the main Cargo.lock" "libfuzzer-sys is in the main Cargo.lock"

# The crate must stay outside the main workspace.
r=$(mkroot member)
sed -i.bak 's|^members = \[|members = ["fuzz", |' "$r/Cargo.toml"
reject "$r" "fuzz as a member of the main workspace" "member of the main workspace"
r=$(mkroot no-workspace)
grep -v '^\[workspace\]' "$r/fuzz/Cargo.toml" >"$r/fuzz/Cargo.toml.new" && mv "$r/fuzz/Cargo.toml.new" "$r/fuzz/Cargo.toml"
reject "$r" "fuzz/Cargo.toml without its own [workspace]" "no \[workspace\] of its own"

# Missing files fail closed.
r=$(mkroot no-lock)
rm "$r/fuzz/Cargo.lock"
reject "$r" "no fuzz/Cargo.lock" "missing file: fuzz/Cargo.lock"

# A pinned nightly.
r=$(mkroot floating)
printf '[toolchain]\nchannel = "nightly"\n' >"$r/fuzz/rust-toolchain.toml"
reject "$r" "a floating nightly" "must pin a dated nightly"
r=$(mkroot stable)
printf '[toolchain]\nchannel = "1.100.1"\n' >"$r/fuzz/rust-toolchain.toml"
reject "$r" "a stable channel" "must pin a dated nightly"

# Workflows: pinned actions and a permissions block.
r=$(mkroot unpinned)
printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n' >"$r/.github/workflows/extra.yml"
reject "$r" "an action pinned to a tag" "not pinned to a commit hash"
r=$(mkroot short-sha)
printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@3d3c42e # v7\n' >"$r/.github/workflows/extra.yml"
reject "$r" "an action pinned to a short hash" "not pinned to a commit hash"
r=$(mkroot no-permissions)
printf 'name: x\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n' >"$r/.github/workflows/extra.yml"
reject "$r" "a workflow with no permissions block" "no top level permissions block"

# Where the code comes from: only crates.io, and the four crates of this repo by path.
r=$(mkroot git-dep)
sed -i.bak 's|^\[dependencies\]$|[dependencies]\nextra = { git = "https://example.invalid/extra" }|' "$r/fuzz/Cargo.toml"
reject "$r" "a git dependency in fuzz/Cargo.toml" "git or registry dependency"
r=$(mkroot registry-dep)
sed -i.bak 's|^\[dependencies\]$|[dependencies]\nextra = { version = "1", registry = "other" }|' "$r/fuzz/Cargo.toml"
reject "$r" "another registry in fuzz/Cargo.toml" "git or registry dependency"
r=$(mkroot path-dep)
sed -i.bak 's|^\[dependencies\]$|[dependencies]\nextra = { path = "../elsewhere" }|' "$r/fuzz/Cargo.toml"
reject "$r" "a path dependency outside this repo's crates" "path dependency outside"
r=$(mkroot patch)
printf '\n[patch.crates-io]\nserde_json = { path = "../elsewhere" }\n' >>"$r/fuzz/Cargo.toml"
reject "$r" "a [patch] table in fuzz/Cargo.toml" "\[patch\] or \[replace\]"
r=$(mkroot git-lock)
printf '\n[[package]]\nname = "extra"\nversion = "0.0.1"\nsource = "git+https://example.invalid/extra#abc"\n' >>"$r/fuzz/Cargo.lock"
reject "$r" "a git package in fuzz/Cargo.lock" "does not come from crates.io"
r=$(mkroot registry-lock)
printf '\n[[package]]\nname = "extra"\nversion = "0.0.1"\nsource = "registry+https://example.invalid/index"\n' >>"$r/fuzz/Cargo.lock"
reject "$r" "another registry in fuzz/Cargo.lock" "does not come from crates.io"

# The fuzz deny config is the root one plus NCSA and comments, nothing weaker.
r=$(mkroot deny-ban)
grep -v 'crate = "reqwest"' "$r/fuzz/deny.toml" >"$r/fuzz/deny.new" && mv "$r/fuzz/deny.new" "$r/fuzz/deny.toml"
reject "$r" "a ban removed from fuzz/deny.toml" "differs from deny.toml"
r=$(mkroot deny-license)
sed -i.bak 's|^    "ISC",|    "ISC",\n    "GPL-3.0-only",|' "$r/fuzz/deny.toml"
reject "$r" "a license added to fuzz/deny.toml" "differs from deny.toml"
r=$(mkroot deny-yanked)
sed -i.bak 's|^yanked = "deny"|yanked = "warn"|' "$r/fuzz/deny.toml"
reject "$r" "yanked = warn in fuzz/deny.toml" "differs from deny.toml"
r=$(mkroot deny-sources)
sed -i.bak 's|^unknown-git = "deny"|unknown-git = "allow"|' "$r/fuzz/deny.toml"
reject "$r" "unknown-git = allow in fuzz/deny.toml" "differs from deny.toml"
r=$(mkroot deny-no-ncsa)
grep -Fvx '    "NCSA",' "$r/fuzz/deny.toml" >"$r/fuzz/deny.new" && mv "$r/fuzz/deny.new" "$r/fuzz/deny.toml"
reject "$r" "fuzz/deny.toml without NCSA" "does not allow NCSA"
r=$(mkroot deny-root-changed)
sed -i.bak 's|^yanked = "deny"|yanked = "warn"|' "$r/deny.toml"
reject "$r" "the root deny.toml changed and fuzz/deny.toml not" "differs from deny.toml"

# Workflows: no write at the top level, no pull_request_target.
r=$(mkroot write-all)
printf 'name: x\non: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n' >"$r/.github/workflows/extra.yml"
reject "$r" "permissions: write-all" "write-all"
r=$(mkroot top-write)
printf 'name: x\non: push\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n' >"$r/.github/workflows/extra.yml"
reject "$r" "contents: write at the top level" "grants write"
r=$(mkroot job-write)
printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n    steps:\n      - run: true\n' >"$r/.github/workflows/extra.yml"
accept "$r" "write for one job (the release workflow does it)"
r=$(mkroot target)
printf 'name: x\non:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n' >"$r/.github/workflows/extra.yml"
reject "$r" "a workflow on pull_request_target" "pull_request_target"

# The weekly run and the build job that control FUZ-01 names.
r=$(mkroot no-fuzz-yml)
rm "$r/.github/workflows/fuzz.yml"
reject "$r" "no fuzz.yml" "fuzz.yml is missing"
r=$(mkroot no-cron)
grep -v 'cron:' "$r/.github/workflows/fuzz.yml" >"$r/.github/workflows/fuzz.new" && mv "$r/.github/workflows/fuzz.new" "$r/.github/workflows/fuzz.yml"
reject "$r" "fuzz.yml without a cron" "no schedule with a cron"
r=$(mkroot no-dispatch)
grep -v 'workflow_dispatch:' "$r/.github/workflows/fuzz.yml" >"$r/.github/workflows/fuzz.new" && mv "$r/.github/workflows/fuzz.new" "$r/.github/workflows/fuzz.yml"
reject "$r" "fuzz.yml without workflow_dispatch" "no workflow_dispatch"
r=$(mkroot on-pr)
sed -i.bak 's|^on:$|on:\n  pull_request:|' "$r/.github/workflows/fuzz.yml"
reject "$r" "fuzz.yml that runs on a pull request" "runs on a pull request or a push"
r=$(mkroot no-fuzz-build)
sed -i.bak 's|^  fuzz-build:|  fuzz-compile:|' "$r/.github/workflows/ci.yml"
reject "$r" "ci.yml without the job fuzz-build" "no job fuzz-build"

# More ways to break the weekly run and the build job.
r=$(mkroot no-persist)
grep -v 'persist-credentials' "$r/.github/workflows/fuzz.yml" >"$r/.github/workflows/fuzz.new" && mv "$r/.github/workflows/fuzz.new" "$r/.github/workflows/fuzz.yml"
reject "$r" "a checkout in fuzz.yml without persist-credentials: false" "persist-credentials"
r=$(mkroot persist-true)
sed -i.bak 's|persist-credentials: false|persist-credentials: true|' "$r/.github/workflows/fuzz.yml"
reject "$r" "persist-credentials: true in fuzz.yml" "persist-credentials"
r=$(mkroot job-write-fuzz)
sed -i.bak 's|^    timeout-minutes: 330$|    timeout-minutes: 330\n    permissions:\n      contents: write|' "$r/.github/workflows/fuzz.yml"
reject "$r" "contents: write on the job of fuzz.yml" "grants write"
r=$(mkroot flow-on)
sed -i.bak 's|^on:$|on: [pull_request]\non:|' "$r/.github/workflows/fuzz.yml"
reject "$r" "flow form on: [pull_request] in fuzz.yml" "pull request or a push"
r=$(mkroot flow-on-push)
sed -i.bak 's|^on:$|on: push\non:|' "$r/.github/workflows/fuzz.yml"
reject "$r" "on: push in fuzz.yml" "pull request or a push"
r=$(mkroot dotted-git)
sed -i.bak 's|^\[dependencies\]$|[dependencies]\nextra.git = "https://example.invalid/extra"|' "$r/fuzz/Cargo.toml"
reject "$r" "a dotted-key git dependency" "git or registry dependency"
r=$(mkroot dotted-path)
sed -i.bak 's|^\[dependencies\]$|[dependencies]\nextra.path = "../elsewhere"|' "$r/fuzz/Cargo.toml"
reject "$r" "a dotted-key path dependency outside the repo" "path dependency outside"
r=$(mkroot dep-table-git)
printf '\n[dependencies.extra]\ngit = "https://example.invalid/extra"\n' >>"$r/fuzz/Cargo.toml"
reject "$r" "a [dependencies.extra] table with git" "git or registry dependency"
r=$(mkroot fuzz-build-echo)
sed -i.bak 's|^      - run: make fuzz-build$|      - run: echo make fuzz-build|' "$r/.github/workflows/ci.yml"
reject "$r" "make fuzz-build only inside an echo" "does not run make fuzz-build"
r=$(mkroot fuzz-build-comment)
sed -i.bak 's|^      - run: make fuzz-build$|      # - run: make fuzz-build|' "$r/.github/workflows/ci.yml"
reject "$r" "make fuzz-build only in a comment" "does not run make fuzz-build"
r=$(mkroot fuzz-build-off)
sed -i.bak 's|^  fuzz-build:$|  fuzz-build:\n    if: false|' "$r/.github/workflows/ci.yml"
reject "$r" "the fuzz-build job switched off with if: false" "switched off"
r=$(mkroot fuzz-build-soft)
sed -i.bak 's|^  fuzz-build:$|  fuzz-build:\n    continue-on-error: true|' "$r/.github/workflows/ci.yml"
reject "$r" "the fuzz-build job with continue-on-error" "switched off"
r=$(mkroot fuzz-build-block)
sed -i.bak 's|^      - run: make fuzz-build$|      - run: \|\n          make fuzz-build|' "$r/.github/workflows/ci.yml"
accept "$r" "make fuzz-build as a line of a run block"

# Invariant 6 does not reach the fuzz crate, so each crate root forbids unsafe code itself.
r=$(mkroot no-forbid-target)
grep -v 'forbid(unsafe_code)' "$r/fuzz/fuzz_targets/sanitize.rs" >"$r/fuzz/fuzz_targets/new.rs" && mv "$r/fuzz/fuzz_targets/new.rs" "$r/fuzz/fuzz_targets/sanitize.rs"
reject "$r" "a fuzz target without forbid(unsafe_code)" "forbid(unsafe_code)"
r=$(mkroot no-forbid-lib)
grep -v 'forbid(unsafe_code)' "$r/fuzz/src/lib.rs" >"$r/fuzz/src/new.rs" && mv "$r/fuzz/src/new.rs" "$r/fuzz/src/lib.rs"
reject "$r" "the fuzz library without forbid(unsafe_code)" "forbid(unsafe_code)"

if [ "$fail" -ne 0 ]; then
  echo "check-fuzz-test: FAILED" >&2
  exit 1
fi
echo "check-fuzz-test: all cases behaved"
