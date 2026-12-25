#!/usr/bin/env bash
# Usage: fetch-arti-source.sh <new folder>
# Downloads the Arti crate that docker/arti/Dockerfile pins, checks its SHA-256, unpacks it into
# the folder and puts docker/arti/Cargo.lock in place of its lock, as the image build does. The
# advisories workflow runs cargo-deny on the result. Prints `manifest=` and `features=` lines
# for a workflow step output. One clearnet request. Nothing from the crate is run.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=${1:?usage: fetch-arti-source.sh <new folder>}
arg() { sed -n "s/^ARG $1=//p" docker/arti/Dockerfile; }
version=$(arg ARTI_VERSION)
sum=$(arg ARTI_SHA256)
features=$(arg ARTI_FEATURES)
test -n "$version" && test -n "$sum" && test -n "$features"
mkdir "$dir"
curl -fsSL -o "$dir/arti.crate" "https://static.crates.io/crates/arti/arti-${version}.crate"
echo "${sum}  $dir/arti.crate" | sha256sum -c - >&2
tar -xzf "$dir/arti.crate" -C "$dir"
cp docker/arti/Cargo.lock "$dir/arti-${version}/Cargo.lock"
# Its own workspace: the folder may sit inside this repository, and cargo would otherwise take it
# for a lost member of our workspace. The lock does not change.
printf '\n[workspace]\n' >> "$dir/arti-${version}/Cargo.toml"
echo "manifest=$dir/arti-${version}/Cargo.toml"
echo "features=${features}"
