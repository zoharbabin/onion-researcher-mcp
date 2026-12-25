#!/usr/bin/env bash
# Usage: merge-image.sh <service>
# Joins the per-architecture images into one tagged multi-arch image, signs it
# by digest, and prints `digest=<sha256:...>` for the workflow step output.
# Needs: REGISTRY, GITHUB_REF_NAME, DIGEST_DIR, GITHUB_OUTPUT.
set -euo pipefail
service=$1
repo="${REGISTRY}/onion-researcher-${service}"

refs=()
for f in "${DIGEST_DIR}/digests-${service}-"*/*; do
  refs+=("${repo}@sha256:$(basename "$f")")
done
[ "${#refs[@]}" = 2 ] || { echo "expected 2 digests for ${service}, got ${#refs[@]}" >&2; exit 1; }

docker buildx imagetools create -t "${repo}:${GITHUB_REF_NAME}" "${refs[@]}"
digest=$(docker buildx imagetools inspect "${repo}:${GITHUB_REF_NAME}" --format '{{json .Manifest.Digest}}' | tr -d '"')
case "$digest" in sha256:????????????????????????????????????????????????????????????????) ;; *) echo "bad digest: $digest" >&2; exit 1 ;; esac
cosign sign --yes "${repo}@${digest}"
echo "digest=${digest}" >> "$GITHUB_OUTPUT"
