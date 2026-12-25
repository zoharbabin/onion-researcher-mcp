#!/usr/bin/env bash
# Dockerfile policy checks. Read-only.
#   1. The Rust version in every RUST_IMAGE tag equals rust-toolchain.toml.
#   2. Every base image is pinned by digest (@sha256:).
#   3. The Arti crate is pinned by version and SHA-256.
#   4. The mcp build takes ONION_BUILD_EPOCH (empty by default) as an ARG inside
#      the build stage, checks it with docker/mcp/check-epoch.sh, exports it
#      before `cargo build`, and compose.yaml passes it as a build arg. The
#      check script is run here on good and known-false values, newlines included.
#   5. Both build stages install an optional local CA (docker/extra-ca) before their first network
#      step, the final stage never mentions it, git tracks no cert there, and .dockerignore keeps
#      the folder in the context.
#   6. The mcp build line names no feature and no wider target set, so the test
#      harness binary (feature `test-harness`) cannot get into the image.
#   7. No image build names an abuse denylist, and no workflow downloads one.
set -euo pipefail

want=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
[ -n "$want" ] || { echo "no channel in rust-toolchain.toml" >&2; exit 1; }

status=0
for f in docker/*/Dockerfile; do
  got=$(sed -n 's/^ARG RUST_IMAGE=rust:\([0-9.]*\)-.*/\1/p' "$f")
  if [ "$got" != "$want" ]; then
    echo "$f: Rust '$got' differs from rust-toolchain.toml '$want'" >&2
    status=1
  fi
  # Image references live in `ARG *_IMAGE=` lines; FROM lines may only use
  # those ARGs, `scratch`, or an earlier stage name.
  while IFS= read -r line; do
    case "$line" in
      *@sha256:*) ;;
      *) echo "$f: image not pinned by digest: $line" >&2; status=1 ;;
    esac
  done < <(grep -E '^ARG [A-Z_]*IMAGE=' "$f" || true)
  while IFS= read -r line; do
    ref=$(printf '%s' "$line" | awk '{print $2}')
    case "$ref" in
      scratch|'${'*) ;;
      *) echo "$f: FROM must use a pinned *_IMAGE arg or scratch: $line" >&2; status=1 ;;
    esac
  done < <(grep -E '^FROM ' "$f")
done

grep -Eq '^ARG ARTI_VERSION=[0-9]+\.[0-9]+\.[0-9]+$' docker/arti/Dockerfile \
  || { echo "docker/arti/Dockerfile: ARTI_VERSION must be an exact version" >&2; status=1; }
grep -Eq '^ARG ARTI_SHA256=[0-9a-f]{64}$' docker/arti/Dockerfile \
  || { echo "docker/arti/Dockerfile: ARTI_SHA256 must be a 64-char hex digest" >&2; status=1; }
grep -q 'sha256sum -c' docker/arti/Dockerfile \
  || { echo "docker/arti/Dockerfile: crate checksum is not verified" >&2; status=1; }

# The arti image: scratch, static-pie musl, and a config file whose mode is set by chmod. A plain
# COPY keeps the mode of the build context, which is 0664 under a umask of 0002, and Arti then
# refuses to start. `COPY --chmod` is not used (see the mcp checks below). Each rule below has a
# known-false case: a mutant of the real file that must fail.
arti_df=docker/arti/Dockerfile
# arti_problems <Dockerfile>: prints one line per rule the file breaks. Prints nothing if it is good.
arti_problems() {
  local f=$1
  grep -Eq '^FROM scratch$' "$f" || echo "the final stage must be FROM scratch"
  grep -Eq '^USER 65532:65532$' "$f" || echo "the image must run as USER 65532:65532"
  grep -Eq '^ARG ARTI_FEATURES=.*(^|,)harden(,|$)' "$f" || echo "ARTI_FEATURES must include harden"
  grep -q 'x86_64-unknown-linux-musl' "$f" && grep -q 'aarch64-unknown-linux-musl' "$f" \
    || echo "both targets must be musl (x86_64 and aarch64)"
  ! grep -Eq -- '-linux-gnu' "$f" || echo "no gnu target may be named"
  grep -Fq -- '--target "$target"' "$f" || echo "cargo install must build for the musl target"
  grep -Fq 'readelf -lW /out/bin/arti | grep -q INTERP' "$f" \
    || echo "the build must fail when the binary has a program interpreter (INTERP)"
  grep -Eq "readelf -hW /out/bin/arti \| grep -Eq 'Type:.*DYN'" "$f" \
    || echo "the build must fail when the binary is not position independent (ELF type DYN)"
  grep -Fq -- '-C relocation-model=pic' "$f" && grep -Fq -- '-C target-feature=+crt-static' "$f" \
    && grep -Fq -- '-C linker=musl-pie-gcc' "$f" \
    || echo "RUSTFLAGS must build a static-pie executable (crt-static, relocation-model=pic, linker musl-pie-gcc)"
  grep -Fq 'sha256sum -c' "$f" || echo "the crate checksum must be verified"
  grep -Fq '&& cargo auditable install --locked --path' "$f" \
    || echo "Arti must be installed with cargo auditable (for the SBOM) and --locked"
  grep -Fq "sed -n 's/^published-lock-sha256 //p' /arti-lock/lock-changes.txt" "$f" \
    || echo "the lock inside the crate must be checked against lock-changes.txt"
  grep -Fq 'cp /arti-lock/Cargo.lock "arti-${ARTI_VERSION}/Cargo.lock"' "$f" \
    || echo "the build must use docker/arti/Cargo.lock"
  grep -Eq '^ARG ARTI_FEATURES=.*(^|,)static-sqlite(,|$)' "$f" || echo "ARTI_FEATURES must include static-sqlite"
  grep -Fq 'COPY docker/arti/musl-pie-gcc docker/arti/musl-pie-specs /usr/local/bin/' "$f" \
    || echo "the linker wrapper and the specs script must be copied into the build stage"
  grep -Fq 'chmod 0755 /usr/local/bin/musl-pie-gcc /usr/local/bin/musl-pie-specs' "$f" \
    || echo "the linker wrapper and the specs script must get mode 0755 by chmod"
  grep -Fq 'musl-pie-specs "$(rustc --print sysroot)/lib/rustlib/$(cat /rust-target)/lib/self-contained" /usr/local/lib/musl-pie.specs' "$f" \
    || echo "the specs file must be made from the self-contained dir of the Rust musl target"
  grep -Fq -- '-C link-self-contained=no' "$f" && grep -Fq -- '-C link-arg=-L$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained' "$f" \
    || echo "RUSTFLAGS must use link-self-contained=no and the self-contained dir (-L)"
  grep -Fq 'COPY --from=build --chown=65532:65532 /stage-data/var/lib/arti /var/lib/arti' "$f" \
    || echo "the state folder must be copied with --chown=65532:65532"
  grep -Fq "printf 'root:x:0:0:" "$f" && grep -Fq '> /stage/etc/passwd' "$f" \
    && grep -Fq '> /stage/etc/group' "$f" \
    || echo "/etc/passwd and /etc/group must be written (Arti panics at start without them)"
  grep -Eq '^ *&& chmod 0644 /stage/etc/arti/arti\.toml( |$)' "$f" \
    || echo "arti.toml must get its mode (0644) by chmod in the staging stage"
  ! grep -Eq '^COPY .*--chmod' "$f" || echo "do not use COPY --chmod, set modes with chmod in the staging stage"
  # The chmod must come after the COPY of arti.toml, or the mode of the build context stays.
  local c m
  c=$(grep -n '^COPY docker/arti/arti.toml /stage/etc/arti/arti.toml' "$f" | head -n1 | cut -d: -f1 || true)
  m=$(grep -n 'chmod 0644 /stage/etc/arti/arti.toml' "$f" | head -n1 | cut -d: -f1 || true)
  if [ -z "$c" ] || [ -z "$m" ] || [ "$m" -le "$c" ]; then
    echo "the chmod of arti.toml must come after COPY docker/arti/arti.toml"
  fi
}
while IFS= read -r line; do
  echo "$arti_df: $line" >&2; status=1
done < <(arti_problems "$arti_df")
[ -x docker/arti/musl-pie-gcc ] || { echo "docker/arti/musl-pie-gcc must exist and be executable" >&2; status=1; }
grep -Fq -- '-static-pie' docker/arti/musl-pie-gcc 2>/dev/null \
  || { echo "docker/arti/musl-pie-gcc must link with -static-pie" >&2; status=1; }
# Known-false: each mutant of the real file must be rejected.
arti_mut() { # <name> <sed expression>
  local tmp; tmp=$(mktemp)
  sed -e "$2" "$arti_df" > "$tmp"
  if cmp -s "$tmp" "$arti_df"; then
    echo "check-dockerfiles: mutant '$1' changed nothing" >&2; status=1
  elif [ -z "$(arti_problems "$tmp")" ]; then
    echo "check-dockerfiles: accepted the arti Dockerfile mutant '$1'" >&2; status=1
  fi
  rm -f "$tmp"
}
arti_mut "INTERP check removed" 's#readelf -lW /out/bin/arti | grep -q INTERP#true#'
arti_mut "DYN check removed" "s#readelf -hW /out/bin/arti | grep -Eq 'Type:\[\[:space:\]\]+DYN'#true#"
arti_mut "gnu target" 's#amd64) echo x86_64-unknown-linux-musl#amd64) echo x86_64-unknown-linux-gnu#'
arti_mut "native target" 's#--target "$target"#--locked#'
arti_mut "harden removed" 's#,harden,#,#'
arti_mut "passwd removed" "s#> /stage/etc/passwd#> /dev/null#"
arti_mut "group removed" "s#> /stage/etc/group#> /dev/null#"
arti_mut "root user" 's#^USER 65532:65532#USER 0:0#'
arti_mut "glibc base" 's#^FROM scratch#FROM debian#'
arti_mut "no pic" 's#-C relocation-model=pic##'
arti_mut "no crt-static" 's#-C target-feature=+crt-static##'
arti_mut "plain musl-gcc linker" 's#-C linker=musl-pie-gcc#-C linker=musl-gcc#'
arti_mut "checksum not checked" 's#sha256sum -c#cat#'
arti_mut "no chmod of arti.toml" 's#chmod 0644 /stage/etc/arti/arti.toml#chmod 0644#'
arti_mut "wrong mode" 's#chmod 0644 /stage/etc/arti/arti.toml#chmod 0664 /stage/etc/arti/arti.toml#'
arti_mut "no --locked" 's#cargo auditable install --locked --path#cargo auditable install --path#'
arti_mut "not auditable" 's#cargo auditable install#cargo install#'
arti_mut "published lock not checked" 's#published-lock-sha256#other#'
arti_mut "committed lock not used" 's#cp /arti-lock/Cargo.lock#true#'
arti_mut "static-sqlite removed" 's#,static-sqlite##'
arti_mut "wrapper not copied" 's#^COPY docker/arti/musl-pie-gcc docker/arti/musl-pie-specs#COPY docker/arti/arti.toml#'
arti_mut "specs not made from the self-contained dir" 's#^ && musl-pie-specs "$(rustc#" \&\& true "$(rustc#'
arti_mut "link-self-contained removed" 's#-C link-self-contained=no ##'
arti_mut "self-contained -L removed" 's#-C link-arg=-L$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained##'
arti_mut "state COPY without chown" 's#--chown=65532:65532 /stage-data#/stage-data#'
arti_mut "wrapper mode not set" 's#chmod 0755 /usr/local/bin/musl-pie-gcc#chmod 0644 /usr/local/bin/musl-pie-gcc#'
arti_mut "COPY --chmod" 's#^COPY docker/arti/arti.toml#COPY --chmod=0644 docker/arti/arti.toml#'
# The chmod before the COPY: swap the order by moving the COPY line to the end of the file.
tmp_df=$(mktemp)
{ grep -v '^COPY docker/arti/arti.toml /stage/etc/arti/arti.toml' "$arti_df"; echo 'COPY docker/arti/arti.toml /stage/etc/arti/arti.toml'; } > "$tmp_df"
[ -n "$(arti_problems "$tmp_df")" ] \
  || { echo "check-dockerfiles: accepted the arti Dockerfile with the COPY after the chmod" >&2; status=1; }
rm -f "$tmp_df"

# The linker wrapper and the specs script. The rules match code lines, not the comments.
# wrapper_problems <file>
wrapper_problems() {
  grep -Eq '^exec gcc "\$@" -static-pie -specs /usr/local/lib/musl-pie\.specs$' "$1" \
    || echo "the wrapper must end with: exec gcc \"\$@\" -static-pie -specs /usr/local/lib/musl-pie.specs"
  grep -Eq '^ *case "\$a" in -static\|-no-pie\) ;;' "$1" \
    || echo "the wrapper must drop -static and -no-pie"
}
# specs_problems <file>
specs_problems() {
  local f=$1
  grep -Fq 's#${musl_lib}/Scrt1.o#${sc}/rcrt1.o#' "$f" || echo "specs: Scrt1.o must become the rcrt1.o of the self-contained dir"
  grep -Fq 's#${musl_lib}/crti.o#${sc}/crti.o#' "$f" || echo "specs: crti.o must come from the self-contained dir"
  grep -Fq 's#${musl_lib}/crtn.o#${sc}/crtn.o#' "$f" || echo "specs: crtn.o must come from the self-contained dir"
  grep -Fq 's#-dynamic-linker [^ ]* ##' "$f" || echo "specs: the dynamic linker must be dropped"
  grep -Fq '%{static-pie:-static -pie --no-dynamic-linker -z text}' "$f" || echo "specs: the static-pie link flags must be added"
  grep -Fq '[ -f "$sc/$f" ] ||' "$f" || echo "specs: a missing start file must fail"
  grep -Fxq 'grep -Fq "${sc}/rcrt1.o" "$out"' "$f" || echo "specs: the rcrt1.o change must be checked"
  grep -Fxq 'grep -Fq "${sc}/crti.o" "$out"' "$f" || echo "specs: the crti.o change must be checked"
  grep -Fxq 'grep -Fq "${sc}/crtn.o" "$out"' "$f" || echo "specs: the crtn.o change must be checked"
  grep -Fq '! grep -Eq "${musl_lib}/(Scrt1|rcrt1|crti|crtn)\.o" "$out"' "$f" || echo "specs: no start file of the Debian musl package may be left"
  grep -Fxq "grep -Fq 'static-pie' \"\$out\"" "$f" || echo "specs: the static-pie flags must be checked in the result"
  grep -Fxq "! grep -Fq 'dynamic-linker' \"\$out\"" "$f" || echo "specs: the result must have no dynamic linker"
  grep -Fq "s#^-nostdlib #-nostdlib %{static-pie:-static -pie --no-dynamic-linker -z text} #" "$f" \
    || echo "specs: the static-pie flags must be added at the -nostdlib anchor"
  grep -Fxq 'musl_lib="/usr/lib/$(uname -m)-linux-musl"' "$f" || echo "specs: the musl dir must come from uname -m (arm64 and amd64 builds)"
  ! grep -Eq '^[^#]*(x86_64|aarch64)' "$f" || echo "specs: no hard-coded architecture outside comments"
}
while IFS= read -r line; do echo "docker/arti/musl-pie-gcc: $line" >&2; status=1; done < <(wrapper_problems docker/arti/musl-pie-gcc)
while IFS= read -r line; do echo "docker/arti/musl-pie-specs: $line" >&2; status=1; done < <(specs_problems docker/arti/musl-pie-specs)
# file_mut <name> <file> <problem function> <old text> <new text>: a copy with the text replaced
# (plain text, no pattern) must be rejected.
file_mut() {
  local tmp; tmp=$(mktemp)
  python3 -I -c 'import sys; s = open(sys.argv[1]).read(); open(sys.argv[2], "w").write(s.replace(sys.argv[3], sys.argv[4], 1))' "$2" "$tmp" "$4" "$5"
  if cmp -s "$tmp" "$2"; then
    echo "check-dockerfiles: mutant '$1' changed nothing" >&2; status=1
  elif [ -z "$("$3" "$tmp")" ]; then
    echo "check-dockerfiles: accepted the mutant '$1'" >&2; status=1
  fi
  rm -f "$tmp"
}
# The header comment of the wrapper names -static-pie too: removing the real line must still fail.
w=docker/arti/musl-pie-gcc
file_mut "wrapper without -static-pie" $w wrapper_problems 'exec gcc "$@" -static-pie -specs' 'exec gcc "$@" -specs'
file_mut "wrapper keeps -static" $w wrapper_problems '-static|-no-pie) ;;' '-no-pie) ;;'
sp=docker/arti/musl-pie-specs
file_mut "specs: Scrt1 kept" $sp specs_problems 's#${musl_lib}/Scrt1.o#${sc}/rcrt1.o#' 's#${musl_lib}/Scrt1.o#${musl_lib}/rcrt1.o#'
file_mut "specs: crti from Debian" $sp specs_problems 's#${musl_lib}/crti.o#${sc}/crti.o#' 's#${musl_lib}/crti.o#${musl_lib}/crti.o#'
file_mut "specs: crtn from Debian" $sp specs_problems 's#${musl_lib}/crtn.o#${sc}/crtn.o#' 's#${musl_lib}/crtn.o#${musl_lib}/crtn.o#'
file_mut "specs: dynamic linker kept" $sp specs_problems "s#-dynamic-linker [^ ]* ##" "s#-dynamic-linkerX [^ ]* ##"
file_mut "specs: static-pie flags not added" $sp specs_problems '%{static-pie:-static -pie --no-dynamic-linker -z text} ' ''
file_mut "specs: a missing start file is not an error" $sp specs_problems '[ -f "$sc/$f" ] ||' 'true ||'
file_mut "specs: rcrt1 change not checked" $sp specs_problems 'grep -Fq "${sc}/rcrt1.o" "$out"' 'true'
file_mut "specs: crti change not checked" $sp specs_problems 'grep -Fq "${sc}/crti.o" "$out"' 'true'
file_mut "specs: crtn change not checked" $sp specs_problems 'grep -Fq "${sc}/crtn.o" "$out"' 'true'
file_mut "specs: static-pie result not checked" $sp specs_problems "grep -Fq 'static-pie' \"\$out\"" 'true'
file_mut "specs: dynamic linker may stay" $sp specs_problems "! grep -Fq 'dynamic-linker' \"\$out\"" 'true'
file_mut "specs: no -nostdlib anchor" $sp specs_problems "s#^-nostdlib #-nostdlib %{static-pie" "s#^-nostdlibX #-nostdlib %{static-pie"
file_mut "specs: hard-coded x86_64" $sp specs_problems 'musl_lib="/usr/lib/$(uname -m)-linux-musl"' 'musl_lib="/usr/lib/x86_64-linux-musl"'
file_mut "specs: hard-coded aarch64 elsewhere" $sp specs_problems 'set -eu' 'set -eu; arch=aarch64'
file_mut "specs: Debian start files may stay" $sp specs_problems '! grep -Eq "${musl_lib}/(Scrt1|rcrt1|crti|crtn)\.o" "$out"' 'true'

mcp=docker/mcp/Dockerfile
# The mcp binary is a static-pie executable too, built with the same recipe as the arti image.
# mcp_pie_problems <Dockerfile>: prints one line per rule the file breaks.
mcp_pie_problems() {
  local f=$1
  grep -Fq 'COPY docker/arti/musl-pie-gcc docker/arti/musl-pie-specs /usr/local/bin/' "$f" \
    || echo "the linker wrapper and the specs script must be copied into the build stage"
  grep -Fq 'chmod 0755 /usr/local/bin/musl-pie-gcc /usr/local/bin/musl-pie-specs' "$f" \
    || echo "the linker wrapper and the specs script must get mode 0755 by chmod"
  grep -Fq 'musl-pie-specs "$(rustc --print sysroot)/lib/rustlib/$(cat /rust-target)/lib/self-contained" /usr/local/lib/musl-pie.specs' "$f" \
    || echo "the specs file must be made from the self-contained dir of the Rust musl target"
  grep -Fq -- '-C link-self-contained=no' "$f" && grep -Fq -- '-C link-arg=-L$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained' "$f" \
    || echo "RUSTFLAGS must use link-self-contained=no and the self-contained dir (-L)"
  grep -Eq '^USER 65532:65532$' "$f" || echo "the image must run as USER 65532:65532"
  grep -Fq -- '-C relocation-model=pic' "$f" && grep -Fq -- '-C target-feature=+crt-static' "$f" \
    && grep -Fq -- '-C linker=musl-pie-gcc' "$f" \
    || echo "RUSTFLAGS must build a static-pie executable (crt-static, relocation-model=pic, linker musl-pie-gcc)"
  grep -Fq '&& cargo auditable build --release --locked ' "$f" \
    || echo "the binary must be built with cargo auditable (for the SBOM) and --locked"
  grep -Fq 'readelf -lW /onion-researcher-mcp | grep -q INTERP' "$f" \
    || echo "the build must fail when the binary has a program interpreter (INTERP)"
  grep -Eq "readelf -hW /onion-researcher-mcp \| grep -Eq 'Type:.*DYN'" "$f" \
    || echo "the build must fail when the binary is not position independent (ELF type DYN)"
}
while IFS= read -r line; do
  echo "$mcp: $line" >&2; status=1
done < <(mcp_pie_problems "$mcp")
grep -Fxq 'static-pie onion-researcher-mcp' docker/mcp/image-allowlist.txt \
  || { echo "docker/mcp/image-allowlist.txt: the binary must be on a static-pie line" >&2; status=1; }
grep -Fxq 'static-pie usr/local/bin/arti' docker/arti/image-allowlist.txt \
  || { echo "docker/arti/image-allowlist.txt: the binary must be on a static-pie line" >&2; status=1; }
mcp_mut() { # <name> <sed expression>
  local tmp; tmp=$(mktemp)
  sed -e "$2" "$mcp" > "$tmp"
  if cmp -s "$tmp" "$mcp"; then
    echo "check-dockerfiles: mutant '$1' changed nothing" >&2; status=1
  elif [ -z "$(mcp_pie_problems "$tmp")" ]; then
    echo "check-dockerfiles: accepted the mcp Dockerfile mutant '$1'" >&2; status=1
  fi
  rm -f "$tmp"
}
mcp_mut "no pic" 's#-C relocation-model=pic##'
mcp_mut "plain musl-gcc linker" 's#-C linker=musl-pie-gcc#-C linker=musl-gcc#'
mcp_mut "INTERP check removed" 's#readelf -lW /onion-researcher-mcp | grep -q INTERP#true#'
mcp_mut "DYN check removed" "s#readelf -hW /onion-researcher-mcp | grep -Eq 'Type:\[\[:space:\]\]+DYN'#true#"
mcp_mut "wrapper not copied" 's#^COPY docker/arti/musl-pie-gcc#COPY docker/arti/arti.toml#'
mcp_mut "specs not made from the self-contained dir" 's# musl-pie-specs "# true "#'
mcp_mut "link-self-contained removed" 's#-C link-self-contained=no ##'
mcp_mut "self-contained -L removed" 's#-C link-arg=-L$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained##'
mcp_mut "wrapper mode not set" 's#chmod 0755 /usr/local/bin/musl-pie-gcc#chmod 0644 /usr/local/bin/musl-pie-gcc#'
mcp_mut "root user" 's#^USER 65532:65532#USER 0:0#'
mcp_mut "not auditable" 's#cargo auditable build#cargo build#'

grep -Eq '^ARG ONION_BUILD_EPOCH=$' "$mcp" \
  || { echo "$mcp: missing 'ARG ONION_BUILD_EPOCH=' (empty default)" >&2; status=1; }
from_line=$(grep -n '^FROM ' "$mcp" | head -n1 | cut -d: -f1 || true)
arg_line=$(grep -n '^ARG ONION_BUILD_EPOCH=' "$mcp" | head -n1 | cut -d: -f1 || true)
export_line=$(grep -n 'export ONION_BUILD_EPOCH' "$mcp" | head -n1 | cut -d: -f1 || true)
build_line=$(grep -n 'cargo auditable build' "$mcp" | head -n1 | cut -d: -f1 || true)
# A global-scope ARG (before the first FROM) is not visible to RUN in the stage.
if [ -z "$from_line" ] || [ -z "$arg_line" ] || [ -z "$build_line" ] \
  || [ "$arg_line" -le "$from_line" ] || [ "$arg_line" -ge "$build_line" ]; then
  echo "$mcp: ARG ONION_BUILD_EPOCH must be in the build stage: after the first FROM, before cargo build" >&2
  status=1
fi
if [ -z "$export_line" ] || [ -z "$build_line" ] || [ "$export_line" -ge "$build_line" ]; then
  echo "$mcp: ONION_BUILD_EPOCH must be exported before cargo build" >&2; status=1
fi
grep -Fq 'sh /check-epoch.sh "${ONION_BUILD_EPOCH}"' "$mcp" \
  || { echo "$mcp: the build must run /check-epoch.sh on ONION_BUILD_EPOCH" >&2; status=1; }
grep -Fq 'COPY docker/mcp/check-epoch.sh /check-epoch.sh' "$mcp" \
  || { echo "$mcp: check-epoch.sh is not copied into the build stage" >&2; status=1; }
grep -Fq 'ONION_BUILD_EPOCH: "${ONION_BUILD_EPOCH:-}"' compose.yaml \
  || { echo "compose.yaml: mcp build.args must pass ONION_BUILD_EPOCH" >&2; status=1; }

# The abuse denylist is never in an image and never needed to build one (owner decision,
# 2026-12-22): the operator fetches it with scripts/setup.sh.
# Any line that is not a comment and names a denylist: a continuation line of a `RUN` counts too.
denylist_in_build() { grep -Ev '^[[:space:]]*#' "$1" | grep -Eiq 'denylist'; }
denylist_in_build "$mcp" && { echo "$mcp: the image build must not copy, fetch or check a denylist" >&2; status=1; }
# A workflow may copy and sign the setup scripts for a release. It never runs a download: a line
# that starts `setup.sh`, `fetch-denylist.sh` or `make denylist` without `--from`, or names the list.
denylist_in_workflow() {
  grep -Ev '^[[:space:]]*#' "$1" \
    | grep -Ev -- '--from ' \
    | grep -Eq '(^|&&|;|\|\|)[[:space:]]*(-[[:space:]]+)?(run:[[:space:]]+)?((env|bash|sh|source|\.|timeout([[:space:]]+[-0-9][^[:space:]]*)+|[A-Za-z_][A-Za-z0-9_]*=("[^"]*"|[^[:space:]"]*))[[:space:]]+)*"?([^[:space:]"]*/)?(fetch-denylist|setup)\.sh|make[[:space:]]+denylist([^a-z-]|$)|blacklist/banned'
}
for f in .github/workflows/*.yml; do
  denylist_in_workflow "$f" && { echo "$f: no job may fetch the denylist" >&2; status=1; }
done
# Known-false: each of these lines must be seen.
for line in 'COPY docker/mcp/denylist/denylist.txt /denylist/' 'ADD https://example.invalid/denylist.txt /' \
  'RUN scripts/fetch-denylist.sh /denylist' $'RUN true \\\n    && cp /src/denylist.txt /stage/'; do
  denylist_in_build <(printf '%s\n' "$line") \
    || { echo "check-dockerfiles: missed a denylist line: $line" >&2; status=1; }
done
for line in '        run: scripts/fetch-denylist.sh /tmp/d' '          bash setup.sh' \
  '          cd rel && bash "$PWD/fetch-denylist.sh" out' '        run: make denylist' \
  '          curl -fsS https://example.invalid/blacklist/banned/' '      - run: ./scripts/setup.sh' \
  '        run: ONION_CONFIG_HOST_DIR=x scripts/setup.sh' '        run: timeout 60 scripts/fetch-denylist.sh d' \
  '          A="b c" timeout -k 5 60 bash scripts/fetch-denylist.sh' '        run: env HOME=/tmp/h scripts/setup.sh'; do
  denylist_in_workflow <(printf '%s\n' "$line") \
    || { echo "check-dockerfiles: missed a workflow line: $line" >&2; status=1; }
done
for line in '          cp scripts/setup.sh scripts/fetch-denylist.sh .' '      - run: make denylist-script-test' \
  '          for f in setup.sh fetch-denylist.sh; do' '          X=1 timeout 60 cp scripts/setup.sh .' "            printf '| setup.sh sha256 |'" '          bash setup.sh --from list.txt'; do
  denylist_in_workflow <(printf '%s\n' "$line") \
    && { echo "check-dockerfiles: took a line for a download: $line" >&2; status=1; }
done
grep -Fq 'COPY --from=build /stage/ /' "$mcp" \
  || { echo "$mcp: the final image must be copied from the staging tree" >&2; status=1; }
# The state volume mount point (control MON-01): an empty /state owned by the image user with mode
# 0700. A new named volume copies owner and mode from it, so `watch` can write the volume as UID
# 65532 with no root step. Without these lines a fresh volume belongs to root and `watch` fails.
grep -Fq 'RUN mkdir -p /stage-state/state /stage-state/run/net' "$mcp" \
  && grep -Fq 'chmod 0700 /stage-state/state /stage-state/run/net' "$mcp" \
  || { echo "$mcp: /state and /run/net (the socket volume of net-run) must be staged empty with mode 0700" >&2; status=1; }
grep -Fq 'COPY --from=build --chown=65532:65532 /stage-state/ /' "$mcp" \
  || { echo "$mcp: /state must be copied with --chown=65532:65532 (the folder, not its contents, to keep mode 0700)" >&2; status=1; }
# `COPY --chmod` also sets the mode of the directories it creates on some BuildKit versions,
# which made /usr unsearchable for the image user. Modes are set with chmod in the build stage.
if grep -Eq '^COPY .*--chmod' "$mcp"; then
  echo "$mcp: do not use COPY --chmod, set modes with chmod in the staging stage" >&2; status=1
fi
# The image must never contain the test harness (`mcp-harness`, feature
# `test-harness`): it starts the server with injected self-check facts. The
# harness is built only when that feature is on, so the image build must name
# no feature and no wider target set, and the feature must not be a default.
cargo_build_ok() {
  ! printf '%s\n' "$1" | grep -Eq -- '--(all-)?features|--workspace|--all-targets|--bins|--bin[ =]|test-harness|--tests|--examples'
}
# The whole RUN statement that holds the build command, continuation lines included.
build_stmt_of() {
  awk '/^RUN /{s=""} {s=s $0 "\n"} !/\\$/{ if (s ~ /cargo auditable build/) printf "%s", s; s="" }' "$1"
}
cargo_build_ok "$(build_stmt_of "$mcp")" \
  || { echo "$mcp: cargo build must not name features or widen the targets (test-harness must stay out of the image)" >&2; status=1; }
for good in 'cargo build --release --locked --target x -p onion-researcher-mcp'; do
  cargo_build_ok "$good" || { echo "check-dockerfiles: rejected a good build line" >&2; status=1; }
done
for bad in 'cargo build --release --features test-harness' 'cargo build --all-features' \
  'cargo build --workspace' 'cargo build --bins' 'cargo build --bin mcp-harness' \
  'cargo build --features=test-harness' 'cargo build --all-targets' 'cargo build --tests'; do
  if cargo_build_ok "$bad"; then
    echo "check-dockerfiles: accepted a bad build line: $bad" >&2; status=1
  fi
done
# Known-false: a feature flag on a continuation line must still be seen.
tmp_df=$(mktemp)
printf 'RUN cargo auditable build --release \\\n    --features test-harness \\\n && true\n' > "$tmp_df"
if cargo_build_ok "$(build_stmt_of "$tmp_df")"; then
  echo "check-dockerfiles: a feature flag on a continuation line was not seen" >&2; status=1
fi
rm -f "$tmp_df"
if awk '/^\[features\]/{f=1;next} /^\[/{f=0} f && /^default/{found=1} END{exit !found}' crates/server/Cargo.toml; then
  echo "crates/server/Cargo.toml: test-harness must not be a default feature" >&2; status=1
fi

# Known-false values for the epoch check. Each must be rejected, newlines too.
epoch=docker/mcp/check-epoch.sh
for good in "" 123456789 1700000000 12345678901; do
  sh "$epoch" "$good" 2>/dev/null \
    || { echo "$epoch: rejected a good value '$good'" >&2; status=1; }
done
for bad in abc unknown 12345678 123456789012 " 1700000000" "1700000000 " "-1700000000" \
  "+1700000000" "1.7e9" "0x6553f100" $'1700000000\n' $'\n1700000000' $'abc\n1700000000' \
  $'1700000000\nabc' $'1700000000\n1700000001'; do
  if sh "$epoch" "$bad" 2>/dev/null; then
    echo "$epoch: accepted a bad value $(printf '%q' "$bad")" >&2; status=1
  fi
done

# Extra CA for builds behind a TLS-intercepting proxy (docker/extra-ca/README.md). Each build stage
# copies the folder and runs update-ca-certificates before its first other RUN (the first network
# step), and the final stage never mentions it. A cert in the folder is local: git must not track it.
# extra_ca_problems <Dockerfile>: prints one line per rule the file breaks.
extra_ca_problems() {
  local f=$1 c r first scratch
  c=$(grep -n '^COPY docker/extra-ca/ /usr/local/share/ca-certificates/extra/$' "$f" | head -n1 | cut -d: -f1 || true)
  r=$(grep -n '^RUN update-ca-certificates$' "$f" | head -n1 | cut -d: -f1 || true)
  first=$(grep -n '^RUN ' "$f" | grep -v ':RUN update-ca-certificates$' | head -n1 | cut -d: -f1 || true)
  scratch=$(grep -n '^FROM scratch' "$f" | head -n1 | cut -d: -f1 || true)
  [ -n "$c" ] || echo "the build stage must COPY docker/extra-ca/ /usr/local/share/ca-certificates/extra/"
  [ -n "$r" ] || echo "the build stage must RUN update-ca-certificates"
  if [ -n "$c" ] && [ -n "$r" ] && { [ -z "$first" ] || [ "$c" -ge "$r" ] || [ "$r" -ge "$first" ]; }; then
    echo "the extra CA must be copied, then installed, before the first other RUN"
  fi
  if [ -n "$scratch" ] && sed -n "${scratch},\$p" "$f" | grep -Eq 'extra-ca|ca-certificates'; then
    echo "the final stage must not mention extra-ca or ca-certificates"
  fi
}
for df in docker/arti/Dockerfile docker/mcp/Dockerfile; do
  while IFS= read -r line; do echo "$df: $line" >&2; status=1; done < <(extra_ca_problems "$df")
  file_mut "extra CA: COPY removed ($df)" "$df" extra_ca_problems 'COPY docker/extra-ca/ /usr/local/share/ca-certificates/extra/' '# no copy'
  file_mut "extra CA: update-ca-certificates removed ($df)" "$df" extra_ca_problems 'RUN update-ca-certificates' 'RUN true'
  file_mut "extra CA: after the first network step ($df)" "$df" extra_ca_problems 'COPY docker/extra-ca/' 'RUN rustup --version
COPY docker/extra-ca/'
  file_mut "extra CA: copied into the final stage ($df)" "$df" extra_ca_problems 'FROM scratch
' 'FROM scratch
COPY docker/extra-ca/ /etc/ssl/extra/
'
done
# extra_ca_tracked <repo dir>: prints every tracked file in docker/extra-ca except the two we ship.
extra_ca_tracked() {
  git -C "$1" ls-files -- docker/extra-ca | grep -Ev '^docker/extra-ca/(README\.md|\.gitkeep)$' || true
}
[ -f docker/extra-ca/README.md ] && [ -f docker/extra-ca/.gitkeep ] \
  || { echo "docker/extra-ca/README.md and docker/extra-ca/.gitkeep must exist" >&2; status=1; }
# The folder must stay in the build context, or the opt-in silently does nothing. A probe cert path
# must not be ignored by the rules of .dockerignore (scripts/dockerignore-match.py follows Docker:
# last matching rule wins, `!` re-includes, a rule on a parent folder hides its children). The
# README may be ignored. A <Dockerfile>.dockerignore would replace the root file, so none may exist.
probe=docker/extra-ca/probe.crt
dockerignore_keeps_probe() { python3 -I scripts/dockerignore-match.py "$1" "$probe"; }
dockerignore_keeps_probe .dockerignore \
  || { echo ".dockerignore hides docker/extra-ca from the build context" >&2; status=1; }
for f in docker/*/Dockerfile.dockerignore; do
  [ -e "$f" ] && { echo "$f: a Dockerfile-specific ignore file replaces .dockerignore, so the extra CA could be hidden" >&2; status=1; }
done
# Known-false: each rule below hides the probe (the last four use character classes).
tmp_ig=$(mktemp)
for rule in 'docker/extra-ca/*.crt' '**/extra-ca' 'docker/*' 'docker/extra-ca' 'docker/extra-ca/' '/docker' '**/*.crt' 'docker/extra-ca/**' \
  'docker/extra-ca/[p]robe.crt' 'docker/extra-ca/probe.cr[t]' 'docker/extra-ca/[^x]robe.crt' 'docker/ex[t]ra-ca'; do
  printf 'target\n%s\n' "$rule" > "$tmp_ig"
  dockerignore_keeps_probe "$tmp_ig" && { echo "check-dockerfiles: accepted .dockerignore rule '$rule'" >&2; status=1; }
done
# Known-false: a later `!` rule that re-includes the probe makes it pass, so a later hiding rule must win.
printf '**/*.crt\n!docker/extra-ca/probe.crt\n' > "$tmp_ig"
dockerignore_keeps_probe "$tmp_ig" || { echo "check-dockerfiles: rejected a re-included probe" >&2; status=1; }
printf '!docker/extra-ca/probe.crt\n**/*.crt\n' > "$tmp_ig"
dockerignore_keeps_probe "$tmp_ig" && { echo "check-dockerfiles: accepted a hiding rule after the re-include" >&2; status=1; }
# Good: the README rule, unrelated rules, `*.crt` (it matches the root only, as `docker build` shows),
# and character classes that cannot match the probe.
printf 'target\ndocker/extra-ca/README.md\n*.md\n*.crt\ntests\ndocs/[a-c]*.md\ndocker/extra-ca/[x]robe.crt\ndocker/extra-ca/[!x]robe.crt\n' > "$tmp_ig"
dockerignore_keeps_probe "$tmp_ig" || { echo "check-dockerfiles: rejected a good .dockerignore" >&2; status=1; }
rm -f "$tmp_ig"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  [ -z "$(extra_ca_tracked .)" ] \
    || { echo "docker/extra-ca: git tracks a file that must stay local: $(extra_ca_tracked .)" >&2; status=1; }
  for name in a.crt a.pem; do
    git check-ignore -q "docker/extra-ca/$name" \
      || { echo ".gitignore must ignore docker/extra-ca/$name" >&2; status=1; }
  done
  # Known-false: a committed cert fails. A local cert that git does not track passes.
  ca_repo=$(mktemp -d)
  git init -q "$ca_repo"
  mkdir -p "$ca_repo/docker/extra-ca"
  : > "$ca_repo/docker/extra-ca/README.md"; : > "$ca_repo/docker/extra-ca/.gitkeep"
  printf 'not a real certificate\n' > "$ca_repo/docker/extra-ca/proxy.crt"
  printf 'not a real certificate\n' > "$ca_repo/docker/extra-ca/proxy.pem"
  git -C "$ca_repo" add docker/extra-ca/README.md docker/extra-ca/.gitkeep
  [ -z "$(extra_ca_tracked "$ca_repo")" ] \
    || { echo "check-dockerfiles: rejected untracked certs next to the shipped files" >&2; status=1; }
  git -C "$ca_repo" add -f docker/extra-ca/proxy.crt
  [ -n "$(extra_ca_tracked "$ca_repo")" ] \
    || { echo "check-dockerfiles: accepted a tracked .crt in docker/extra-ca" >&2; status=1; }
  git -C "$ca_repo" rm -q --cached docker/extra-ca/proxy.crt
  git -C "$ca_repo" add -f docker/extra-ca/proxy.pem
  [ -n "$(extra_ca_tracked "$ca_repo")" ] \
    || { echo "check-dockerfiles: accepted a tracked .pem in docker/extra-ca" >&2; status=1; }
  rm -rf "$ca_repo"
fi

[ "$status" -eq 0 ] && echo "dockerfiles: ok (rust $want)"
exit "$status"
