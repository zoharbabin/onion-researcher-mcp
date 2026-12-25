#!/bin/sh
# Writes the licence texts of everything compiled into one image. Run in the build stage of both
# Dockerfiles, after the binary is built.
#
# Usage: collect.sh --crates <file> --out <folder> --libc-a <libc.a> [--title <text>]
#        [--project-license <file>] [--note <text>] [--registry <folder>] [--rust-doc <folder>]
#
# <file> holds the crates of the binary, one per line, from
#   cargo tree -e normal,no-proc-macro --prefix none --format '{p};{l};{r}'
#
# Output: <out>/THIRD-PARTY.txt (components and texts, each text once) and
# <out>/rust-std-COPYRIGHT.html (the standard library, as the toolchain ships it).
#
# It fails when a crate has no licence text: no licence file in its source and no line in
# no-licence-file.txt. It also fails when a line there names another licence than the crate
# does, and when the musl inside libc.a has no vendored notice.
set -eu
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
crates='' out='' libc='' title='this image' project='' note='' registry='' rustdoc=''
while [ $# -gt 1 ]; do
  case "$1" in
    --crates) crates=$2 ;;
    --out) out=$2 ;;
    --libc-a) libc=$2 ;;
    --title) title=$2 ;;
    --project-license) project=$2 ;;
    --note) note=$2 ;;
    --registry) registry=$2 ;;
    --rust-doc) rustdoc=$2 ;;
    *) echo "collect-licences: unknown option $1" >&2; exit 2 ;;
  esac
  shift 2
done
die() { echo "collect-licences: $1" >&2; exit 1; }
[ $# -eq 0 ] && [ -n "$out" ] || die "bad arguments"
[ -s "$crates" ] || die "the crate list is missing or empty"
[ -n "$registry" ] || registry=${CARGO_HOME:-$HOME/.cargo}/registry/src
[ -n "$rustdoc" ] || rustdoc=$(rustc --print sysroot)/share/doc/rust
[ -s "$rustdoc/COPYRIGHT-library.html" ] || die "no COPYRIGHT-library.html in $rustdoc"
[ -s "$rustdoc/licenses/Apache-2.0.txt" ] || die "no Apache-2.0 text in $rustdoc/licenses"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/texts"
: > "$work/components"

# add_text <component> <label> <file>: one copy of each text, with the list of who uses it.
add_text() {
  [ -s "$3" ] || return 0
  id=$(sha256sum "$3" | cut -c1-16)
  [ -f "$work/texts/$id" ] || cp "$3" "$work/texts/$id"
  printf '%s (%s)\n' "$1" "$2" >> "$work/texts/$id.users"
}

# Cargo marks repeats with (*) and macros with (proc-macro). Sorted, each crate once.
sed -e 's/ (\*)//g' -e 's/ (proc-macro)//g' "$crates" | sort -u > "$work/crates"
missing=0
while IFS=';' read -r pkg spdx repo; do
  [ -n "$pkg" ] || continue
  name=${pkg%% *}
  rest=${pkg#* v}
  version=${rest%% *}
  # A path package names its folder: "name v1.0.0 (/path)".
  dir=
  case "$pkg" in *" (/"*")") dir=${pkg#* (}; dir=${dir%)} ;; esac
  if [ -z "$dir" ]; then
    for d in "$registry"/*/"$name-$version"; do [ -d "$d" ] && dir=$d; done
  fi
  [ -n "$dir" ] && [ -d "$dir" ] || die "no source folder for $name $version"
  comp="$name $version"
  printf '%s | %s | %s\n' "$comp" "${spdx:-no licence field}" "$repo" >> "$work/components"

  find "$dir" -type f \
    \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'unlicense*' -o -iname 'notice*' \
       -o -iname 'copyright*' -o -ipath '*/licenses/*' \) \
    ! -name '*.rs' ! -name '*.sh' ! -name '*.c' ! -name '*.h' ! -name '*.py' | sort > "$work/files"
  has=0
  while IFS= read -r f; do
    rel=${f#"$dir"/}
    add_text "$comp" "$rel" "$f"
    # NOTICE and COPYRIGHT files go in too, but they are not a licence text.
    case "$(printf '%s' "$rel" | tr '[:upper:]' '[:lower:]')" in
      *licen[cs]e* | *copying*) [ -s "$f" ] && has=1 ;;
    esac
  done < "$work/files"
  [ "$has" = 1 ] && continue

  line=$(awk -F'|' -v n="$name" '$1 == n' "$here/no-licence-file.txt")
  if [ -z "$line" ]; then
    echo "collect-licences: $comp has no licence text ($spdx)" >&2
    missing=1
    continue
  fi
  want=$(printf '%s' "$line" | cut -d'|' -f2)
  text=$(printf '%s' "$line" | cut -d'|' -f3)
  if [ "$spdx" != "$want" ]; then
    echo "collect-licences: $comp is '$spdx' now, no-licence-file.txt says '$want'" >&2
    missing=1
    continue
  fi
  case "$text" in
    Apache-2.0) file=$rustdoc/licenses/Apache-2.0.txt ;;
    project) file=$project ;;
    *) file=$here/texts/$text ;;
  esac
  [ -n "$file" ] && [ -s "$file" ] || die "$comp: the text $text is missing or empty"
  add_text "$comp" "$text, the crate ships no licence file" "$file"
  # The authors the crate itself names, since there is no copyright line to carry.
  if [ -f "$dir/Cargo.toml" ]; then
    awk '/^authors *=/ { on = 1 } on { print } on && /\]/ { exit }' "$dir/Cargo.toml" |
      sed "s|^|    $comp: |" >> "$work/authors"
  fi
done < "$work/crates"
[ "$missing" = 0 ] || die "a crate has no licence text (see docker/licenses/no-licence-file.txt)"

# The static parts that are not crates.
[ -s "$libc" ] || die "libc.a is missing"
ar p "$libc" version.lo > "$work/version.lo" || die "cannot read the musl version from $libc"
musl=$(tr -c '0-9.\n' '\n' < "$work/version.lo" | grep -Ex '1\.[0-9]+\.[0-9]+' | head -n 1 || true)
[ -n "$musl" ] || die "cannot read the musl version from $libc"
[ -s "$here/texts/musl-$musl-COPYRIGHT.txt" ] ||
  die "the linked musl is $musl: add docker/licenses/texts/musl-$musl-COPYRIGHT.txt"
add_text "musl $musl" "COPYRIGHT" "$here/texts/musl-$musl-COPYRIGHT.txt"
add_text "LLVM libunwind" "LICENSE.TXT" "$here/texts/llvm-libunwind-LICENSE.txt"
for f in Apache-2.0 MIT LLVM-exception; do
  add_text "Rust standard library (see rust-std-COPYRIGHT.html)" "$f" "$rustdoc/licenses/$f.txt"
done
[ -z "$project" ] || add_text "onion-researcher-mcp" "LICENSE" "$project"

mkdir -p "$out"
{
  printf 'Third-party software in %s\n\n' "$title"
  printf 'The Rust standard library: rust-std-COPYRIGHT.html, next to this file.\n'
  printf 'musl libc %s and LLVM libunwind are linked statically. The start files and libgcc of\n' "$musl"
  printf 'GCC are under the GCC Runtime Library Exception.\n'
  [ -z "$note" ] || printf '%s\n' "$note"
  printf '\n== Crates (name version | licence | source) ==\n\n'
  cat "$work/components"
  if [ -s "$work/authors" ]; then
    printf '\n== Authors of crates that ship no licence file ==\n\n'
    cat "$work/authors"
  fi
  printf '\n== Licence texts ==\n'
  for t in "$work"/texts/*; do
    case "$t" in *.users) continue ;; esac
    printf '\n---------- used by:\n'
    cat "$t.users"
    printf -- '----------\n\n'
    cat "$t"
  done
} > "$out/THIRD-PARTY.txt"
cp "$rustdoc/COPYRIGHT-library.html" "$out/rust-std-COPYRIGHT.html"
chmod 0755 "$out"
chmod 0644 "$out/THIRD-PARTY.txt" "$out/rust-std-COPYRIGHT.html"
echo "collect-licences: $(wc -l < "$work/crates" | tr -d ' ') crates, $(wc -c < "$out/THIRD-PARTY.txt" | tr -d ' ') bytes"
