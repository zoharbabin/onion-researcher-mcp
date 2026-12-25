#!/usr/bin/env bash
# Shows that release-compose.py writes a valid file and rejects bad input.
set -u
cd "$(dirname "$0")/.."
D1=sha256:$(printf 'a%.0s' $(seq 64))
D2=sha256:$(printf 'b%.0s' $(seq 64))
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
gen() { python3 -I scripts/release-compose.py --registry ghcr.io/example --mcp "${1-$D1}" --arti "${2-$D2}" --epoch "${3-1700000000}" "${@:4}"; }

fail=0
gen > "$out/ok.yaml" || { echo "FAIL: good input rejected"; fail=1; }
grep -q "onion-researcher-mcp@$D1" "$out/ok.yaml" || { echo "FAIL: mcp digest missing"; fail=1; }
grep -q "onion-researcher-arti@$D2" "$out/ok.yaml" || { echo "FAIL: arti digest missing"; fail=1; }
grep -q "ONION_IMAGE_DIGEST_MCP" "$out/ok.yaml" || { echo "FAIL: digest env missing"; fail=1; }
grep -q 'seccomp=./seccomp-mcp.json' "$out/ok.yaml" || { echo "FAIL: mcp seccomp path missing"; fail=1; }
grep -q 'seccomp=./seccomp-arti.json' "$out/ok.yaml" || { echo "FAIL: arti seccomp path missing"; fail=1; }
grep -q 'seccomp=./seccomp-watch.json' "$out/ok.yaml" || { echo "FAIL: watch seccomp path missing"; fail=1; }
grep -q 'seccomp=./seccomp-net.json' "$out/ok.yaml" || { echo "FAIL: net seccomp path missing"; fail=1; }
grep -qF 'driver: "${ONION_MCP_LOG_DRIVER:-none}"' "$out/ok.yaml" || { echo "FAIL: the release mcp keeps a container log by default"; fail=1; }
# net and watch are the mcp image: three services, one digest. mcp and watch get the same two digest values.
[ "$(grep -c "image: ghcr.io/example/onion-researcher-mcp@$D1\$" "$out/ok.yaml")" = 3 ] || { echo "FAIL: net and watch do not use the mcp image digest"; fail=1; }
[ "$(grep -c 'ONION_IMAGE_DIGEST_MCP: "'"$D1"'"' "$out/ok.yaml")" = 2 ] || { echo "FAIL: mcp and watch do not both get the mcp digest value"; fail=1; }
[ "$(grep -c 'ONION_IMAGE_DIGEST_ARTI: "'"$D2"'"' "$out/ok.yaml")" = 2 ] || { echo "FAIL: mcp and watch do not both get the arti digest value"; fail=1; }
if grep -q 'seccomp=./docker/seccomp' "$out/ok.yaml"; then echo "FAIL: repo seccomp path left"; fail=1; fi
if grep -qE '^\s+build:|:dev' "$out/ok.yaml"; then echo "FAIL: build or dev tag left"; fail=1; fi

# The generated file keeps every compose invariant.
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  cp docker/seccomp/mcp.json "$out/seccomp-mcp.json"; cp docker/seccomp/arti.json "$out/seccomp-arti.json"; cp docker/seccomp/watch.json "$out/seccomp-watch.json"; cp docker/seccomp/net.json "$out/seccomp-net.json"
  COMPOSE_FILE="$out/ok.yaml" python3 -I scripts/check-compose.py >/dev/null || { echo "FAIL: release compose breaks an invariant"; fail=1; }
fi

# Every seccomp profile the release compose file names must be shipped: copied, signed, listed in the
# notes and attached by release.yml, and checked by verify-release.yml. A profile that the compose file
# names and the workflow does not ship makes a release that cannot start.
profiles_shipped() { # release.yml verify-release.yml
  local rel=$1 ver=$2 x
  for x in $(grep -o 'seccomp=./seccomp-[a-z]*\.json' "$out/ok.yaml" | sed 's|seccomp=./seccomp-||; s|\.json||' | sort -u); do
    grep -q "cp docker/seccomp/$x.json seccomp-$x.json" "$rel" || { echo "no cp of $x"; return 1; }
    grep -Eq "^ +for f in .*seccomp-$x.json( |;)" "$rel" || { echo "$x not signed"; return 1; }
    grep -q "| seccomp-$x.json sha256 |" "$rel" || { echo "$x hash not in notes"; return 1; }
    grep -q 'bash\\nfor f in .*seccomp-'"$x"'.json' "$rel" || { echo "$x not in the verify snippet"; return 1; }
    grep -q "gh release create.* seccomp-$x.json .*seccomp-$x.json.sigstore.json" "$rel" || { echo "$x not attached"; return 1; }
    [ "$(grep -c "seccomp-$x.json" "$ver")" -ge 2 ] || { echo "$x not checked by verify-release"; return 1; }
  done
}
# The tag job must run the notes check and must not be able to skip it. The real file passes, and each
# copy below, which weakens the step in one way, must fail.
python3 -I scripts/check-release-workflow.py .github/workflows/release.yml >/dev/null || { echo "FAIL: release.yml does not run the notes check as the last line of its step"; fail=1; }
wfmut() { # name: builds .github/workflows/release.yml with one weakening, the check must reject it
  python3 -I - "$1" .github/workflows/release.yml "$out/wf-$1.yml" <<'PY' || { echo "FAIL: the mutant $1 was not built"; fail=1; return; }
import sys
name, src, dst = sys.argv[1:4]
s = open(src).read()
chk = '          scripts/check-release-notes.sh "docs/releases/${GITHUB_REF_NAME}.md"'
head = "        if: env.DRY_RUN != 'true'\n        run: |\n          test -s"
muts = {
    "removed": lambda: s.replace(chk + "\n", ""),
    "commented": lambda: s.replace(chk, "          # " + chk.strip()),
    "or-true": lambda: s.replace(chk, chk + " || true"),
    "pipe": lambda: s.replace(chk, chk + " | cat"),
    "semicolon": lambda: s.replace(chk, chk + "; true"),
    "exit-zero": lambda: s.replace(chk, "          exit 0\n" + chk),
    "true-or-continuation": lambda: s.replace(chk, "          true || \\\n" + chk),
    "echo-continuation": lambda: s.replace(chk, "          echo \\\n" + chk),
    "exit-00": lambda: s.replace(chk, "          exit 00\n" + chk),
    "bare-exit": lambda: s.replace(chk, "          exit\n" + chk),
    "exec-true": lambda: s.replace(chk, "          exec true\n" + chk),
    "unterminated-heredoc": lambda: s.replace(chk, "          : <<'X'\n" + chk),
    "backslash-only": lambda: s.replace(chk, "          \\\n" + chk),
    "moved-to-publish": lambda: s.replace(chk + "\n", "").rstrip("\n") + "\n" + chk + "\n",
    "if-false": lambda: s.replace(head, head.replace("env.DRY_RUN != 'true'", "false")),
    "step-continue-on-error": lambda: s.replace(head, head.replace("        run: |", "        continue-on-error: true\n        run: |")),
    "job-continue-on-error": lambda: s.replace("\n  prepare:\n", "\n  prepare:\n    continue-on-error: true\n"),
    "main-check-removed": lambda: s.replace("      - name: Tag commit must be on main\n", "      - name: Other\n"),
    "main-check-or-true": lambda: s.replace('exit 1; }\n      - name: Build epoch', 'exit 1; } || true\n      - name: Build epoch'),
    "shallow-checkout": lambda: s.replace("          fetch-depth: 0\n", ""),
}
t = muts[name]()
assert t != s, "mutant changed nothing"
open(dst, "w").write(t)
PY
  if python3 -I scripts/check-release-workflow.py "$out/wf-$1.yml" >/dev/null 2>&1; then echo "FAIL: accepted a release.yml with: $1"; fail=1; fi
}
for m in removed commented or-true pipe semicolon exit-zero true-or-continuation echo-continuation exit-00 bare-exit exec-true unterminated-heredoc backslash-only moved-to-publish if-false step-continue-on-error job-continue-on-error main-check-removed main-check-or-true shallow-checkout; do wfmut "$m"; done
profiles_shipped .github/workflows/release.yml .github/workflows/verify-release.yml || { echo "FAIL: a profile of the release compose file is not shipped or not verified"; fail=1; }
# Known-false: each step dropped for the net profile must be found.
mut() { # file sed-expression name
  sed "$2" "$1" > "$out/$3"
  case "$1" in *verify-release*) profiles_shipped .github/workflows/release.yml "$out/$3" >/dev/null ;; *) profiles_shipped "$out/$3" .github/workflows/verify-release.yml >/dev/null ;; esac && { echo "FAIL: accepted a workflow without: $3"; fail=1; }
}
mut .github/workflows/release.yml '/cp docker\/seccomp\/net.json/d' no-cp.yml
mut .github/workflows/release.yml 's/seccomp-watch.json seccomp-net.json; do/seccomp-watch.json; do/' no-sign.yml
mut .github/workflows/release.yml "/| seccomp-net.json sha256 |/d" no-hash.yml
mut .github/workflows/release.yml 's/seccomp-watch.json seccomp-net.json setup.sh/seccomp-watch.json setup.sh/' no-verify-snippet.yml
mut .github/workflows/release.yml 's/seccomp-watch.json seccomp-net.json seccomp-mcp/seccomp-watch.json seccomp-mcp/; s/ seccomp-net.json.sigstore.json//' no-attach.yml
mut .github/workflows/verify-release.yml '/seccomp-net.json/d' no-verify-release.yml
mut .github/workflows/verify-release.yml '/run "$MCP" seccomp-net.json/d' no-verify-start.yml

# The setup files of the denylist: the images hold none, so a release without them cannot be set up.
setup_files="setup.sh fetch-denylist.sh policy.example.toml"
setup_shipped() { # release.yml verify-release.yml compose.release.yaml
  local rel=$1 ver=$2 x
  grep -q 'bash setup.sh' "$3" || { echo "the compose file does not name setup.sh"; return 1; }
  grep -q 'cp scripts/setup.sh scripts/fetch-denylist.sh examples/policy.example.toml \.' "$rel" || { echo "not copied"; return 1; }
  grep -Eq "^ +for f in $setup_files; do" "$rel" || { echo "not signed"; return 1; }
  grep -q "bash\\\\nbash setup.sh" "$rel" || { echo "the command is not in the notes"; return 1; }
  grep -q "seccomp-net.json $setup_files; do" "$rel" || { echo "not in the verify snippet"; return 1; }
  for x in $setup_files; do
    grep -q "| $x sha256 |" "$rel" || { echo "$x hash not in notes"; return 1; }
    grep -q "gh release create.* $x .*$x.sigstore.json" "$rel" || { echo "$x not attached"; return 1; }
  done
  grep -q "files=\"seccomp-.* $setup_files\"" "$ver" || { echo "not checked by verify-release"; return 1; }
}
setup_shipped .github/workflows/release.yml .github/workflows/verify-release.yml "$out/ok.yaml" \
  || { echo "FAIL: the setup files are not shipped or not verified"; fail=1; }
smut() { # file sed-expression name
  sed "$2" "$1" > "$out/$3"
  cmp -s "$1" "$out/$3" && { echo "FAIL: the mutant $3 changed nothing"; fail=1; return; }
  case "$1" in
    *verify-release*) setup_shipped .github/workflows/release.yml "$out/$3" "$out/ok.yaml" >/dev/null ;;
    *release.yml) setup_shipped "$out/$3" .github/workflows/verify-release.yml "$out/ok.yaml" >/dev/null ;;
    *) setup_shipped .github/workflows/release.yml .github/workflows/verify-release.yml "$out/$3" >/dev/null ;;
  esac && { echo "FAIL: accepted a release without: $3"; fail=1; }
}
smut .github/workflows/release.yml '/cp scripts\/setup.sh/d' s-no-cp.yml
smut .github/workflows/release.yml 's/for f in setup.sh fetch-denylist.sh policy.example.toml; do$/for f in setup.sh; do/' s-no-sign.yml
smut .github/workflows/release.yml '/| fetch-denylist.sh sha256 |/d' s-no-hash.yml
smut .github/workflows/release.yml 's/ policy.example.toml setup.sh.sigstore.json/ setup.sh.sigstore.json/' s-no-attach.yml
smut .github/workflows/release.yml '/## Set up the abuse denylist/d' s-no-command.yml
smut .github/workflows/verify-release.yml 's/ setup.sh fetch-denylist.sh policy.example.toml"$/"/' s-no-verify.yml
smut "$out/ok.yaml" '/bash setup.sh/d' s-no-header.yaml

# The compose file names the images and the profiles, so it is signed like them, and verify-release
# checks its signature before it reads anything from it.
compose_signed() { # release.yml verify-release.yml
  local rel=$1 ver=$2 a b
  grep -q 'cosign sign-blob --yes --bundle compose.release.yaml.sigstore.json compose.release.yaml$' "$rel" || { echo "not signed"; return 1; }
  grep -q '| compose.release.yaml sha256 |' "$rel" || { echo "hash not in notes"; return 1; }
  grep -q 'bash\\nfor f in compose.release.yaml ' "$rel" || { echo "not in the verify snippet"; return 1; }
  grep -q "gh release create.* compose.release.yaml compose.release.yaml.sigstore.json " "$rel" || { echo "not attached"; return 1; }
  a=$(grep -n 'cosign verify-blob compose.release.yaml --bundle compose.release.yaml.sigstore.json' "$ver" | head -n 1 | cut -d: -f1)
  b=$(grep -n 'Read the digests from the release compose file' "$ver" | cut -d: -f1)
  [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || { echo "verify-release does not check it before it reads the digests"; return 1; }
}
compose_signed .github/workflows/release.yml .github/workflows/verify-release.yml || { echo "FAIL: compose.release.yaml is not signed or not verified"; fail=1; }
cmut() { # file sed-expression name
  sed "$2" "$1" > "$out/$3"
  cmp -s "$1" "$out/$3" && { echo "FAIL: the mutant $3 changed nothing"; fail=1; return; }
  case "$1" in *verify-release*) compose_signed .github/workflows/release.yml "$out/$3" >/dev/null ;; *) compose_signed "$out/$3" .github/workflows/verify-release.yml >/dev/null ;; esac && { echo "FAIL: accepted an unsigned or unverified compose file: $3"; fail=1; }
}
cmut .github/workflows/release.yml '/cosign sign-blob .*compose.release.yaml$/d' c-no-sign.yml
cmut .github/workflows/release.yml '/| compose.release.yaml sha256 |/d' c-no-hash.yml
cmut .github/workflows/release.yml 's/for f in compose.release.yaml /for f in /' c-no-snippet.yml
cmut .github/workflows/release.yml 's/ compose.release.yaml.sigstore.json seccomp-mcp.json/ seccomp-mcp.json/' c-no-attach.yml
cmut .github/workflows/verify-release.yml '/cosign verify-blob compose.release.yaml/d' c-no-verify.yml

# Every cosign identity check, in the workflows and in the docs, takes exactly one signer:
# release.yml of this repository on a v* tag. A looser one (any workflow of the repository, any
# ref) passes a signature that a branch or another workflow made. plans/ is history, not a
# command to run.
repo='(zoharbabin/onion-researcher-mcp|\$\{GITHUB_REPOSITORY\}|%s)'
tag='(v[0-9]+\.[0-9]+\.[0-9]+|\$\{?TAG\}?|\$\{?GITHUB_REF_NAME\}?|%s)'
strict="--certificate-identity \"(https://github\.com/$repo/\.github/workflows/release\.yml@refs/tags/$tag|\\\$IDENTITY)\""
identities_strict() { # file...
  local f n_cmd n_id
  for f in "$@"; do
    if grep -qE -- '--certificate-(identity-regexp|github-workflow)|--certificate-identity=' "$f"; then echo "$f: a pattern identity"; return 1; fi
    if grep -E -- '--certificate-identity([ "]|$)' "$f" | grep -vqE -- "$strict"; then echo "$f: an identity that is not release.yml on a v* tag"; return 1; fi
    # One identity for each command. A command is `cosign verify` or `verify-blob` with an argument.
    n_cmd=$(grep -cE 'cosign verify(-blob)? +("|\$|%s|--|<|ghcr\.io/|[A-Za-z0-9_./-]+\.(json|yaml|sh|toml))' "$f")
    n_id=$(grep -oE -- '--certificate-identity ' "$f" | wc -l)
    [ "$n_cmd" -le "$n_id" ] || { echo "$f: $n_cmd cosign checks, $n_id identities"; return 1; }
    if grep -q '"\$IDENTITY"' "$f"; then
      grep -qE 'echo "IDENTITY=https://github\.com/\$\{GITHUB_REPOSITORY\}/\.github/workflows/release\.yml@refs/tags/\$\{TAG\}" >> ' "$f" || { echo "$f: IDENTITY is not release.yml on the tag"; return 1; }
    fi
  done
}
files=$(git ls-files '*.md' '*.sh' '*.py' '*.yml' '*.yaml' Makefile | grep -vE '^(plans/|scripts/release-compose-test\.sh$)')
# shellcheck disable=SC2086
identities_strict $files || { echo "FAIL: a cosign identity check is too loose"; fail=1; }
[ "$(grep -c -- '--certificate-identity "' .github/workflows/verify-release.yml)" -ge 3 ] || { echo "FAIL: verify-release lost an identity check"; fail=1; }
imut() { # file sed-expression name
  sed "$2" "$1" > "$out/$3"
  cmp -s "$1" "$out/$3" && { echo "FAIL: the mutant $3 changed nothing"; fail=1; return; }
  identities_strict "$out/$3" >/dev/null && { echo "FAIL: accepted a loose identity check: $3"; fail=1; }
}
imut .github/workflows/release.yml 's|--certificate-identity "[^"]*"|--certificate-identity-regexp "^https://github.com/%s/"|' i-regexp.yml
imut .github/workflows/release.yml 's|workflows/release.yml@refs/tags/|workflows/release.yml@refs/heads/|' i-branch.yml
imut .github/workflows/release.yml 's|workflows/release.yml@|workflows/ci.yml@|' i-other-workflow.yml
imut .github/workflows/verify-release.yml 's|release.yml@refs/tags/${TAG}|release.yml@refs/heads/main|' i-env-branch.yml
imut .github/workflows/verify-release.yml '/--certificate-identity "$IDENTITY"/d' i-dropped.yml

# A command with no identity at all, in the forms the docs write it.
for line in 'cosign verify-blob compose.release.yaml --bundle b --certificate-oidc-issuer x' \
  'cosign verify ghcr.io/o/i@sha256:0 --certificate-oidc-issuer x' 'cosign verify "$img"' \
  'cosign verify-blob --bundle b setup.sh' 'cosign verify <image>'; do
  printf '%s\n' "$line" > "$out/bare"
  identities_strict "$out/bare" >/dev/null && { echo "FAIL: accepted a command with no identity: $line"; fail=1; }
done

# Known-false inputs must be rejected.
rej() { if "$@" >/dev/null 2>&1; then echo "FAIL: accepted: $*"; fail=1; fi; }
rej gen "sha256:short"
rej gen "ghcr.io/x:latest"
rej gen "$D1" "$D2" ""
rej gen "$D1" "$D2" "abc"
rej python3 -I scripts/release-compose.py --registry ghcr.io/example --mcp "$D1" --arti "$D2"
rej python3 -I scripts/release-compose.py --registry "bad registry" --mcp "$D1" --arti "$D2" --epoch 1700000000
grep -v 'seccomp=' compose.yaml > "$out/noseccomp.yaml"
rej gen "$D1" "$D2" 1700000000 --source "$out/noseccomp.yaml"
# No watch service: its image line is not found. A watch profile path that is not the repo one: not found.
python3 -I -c 'import sys; s = open("compose.yaml").read(); a = s.index("  # Opt-in:"); b = s.index("\nnetworks:\n", a); open(sys.argv[1], "w").write(s[:a] + s[b + 1:])' "$out/nowatch.yaml"
rej gen "$D1" "$D2" 1700000000 --source "$out/nowatch.yaml"
sed 's|seccomp=./docker/seccomp/watch.json|seccomp=./docker/seccomp/mcp.json|' compose.yaml > "$out/watchprofile.yaml"
rej gen "$D1" "$D2" 1700000000 --source "$out/watchprofile.yaml"
echo "const" > "$out/broken.yaml"
rej gen "$D1" "$D2" 1700000000 --source "$out/broken.yaml"

[ "$fail" = 0 ] && echo "release-compose: ok"
exit "$fail"
