# Verify a release

Check that the files and images of a release were signed by `release.yml` of this repository, run for that tag. What the signatures do and do not prove: [supply chain](../compliance/supply-chain.md).

| Before you start | |
|---|---|
| Tools | `gh`, [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) and, for the images, Docker with `buildx` |

## 1. Download

```bash
TAG=$(gh release list --repo zoharbabin/onion-researcher-mcp --limit 1 --json tagName --jq '.[0].tagName')   # the newest, or set one
gh release download "$TAG" --repo zoharbabin/onion-researcher-mcp --dir "onion-$TAG"
cd "onion-$TAG"
```

## 2. Verify the signed files

Do this before you use any of them.

```bash
for f in compose.release.yaml seccomp-mcp.json seccomp-arti.json seccomp-watch.json seccomp-net.json setup.sh fetch-denylist.sh policy.example.toml; do
  cosign verify-blob "$f" --bundle "$f.sigstore.json" \
    --certificate-identity "https://github.com/zoharbabin/onion-researcher-mcp/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
```

Each file prints `Verified OK`.

## 3. Verify the images

```bash
for img in $(grep -oE 'ghcr\.io/[^ ]+@sha256:[0-9a-f]{64}' compose.release.yaml | sort -u); do
  cosign verify "$img" \
    --certificate-identity "https://github.com/zoharbabin/onion-researcher-mcp/.github/workflows/release.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
```

## 4. Look at the SBOM, provenance and licences

```bash
img=ghcr.io/zoharbabin/onion-researcher-mcp@sha256:<digest>   # from compose.release.yaml
docker buildx imagetools inspect "$img" --format '{{json .SBOM}}'
docker buildx imagetools inspect "$img" --format '{{json .Provenance}}'
id=$(docker create "$img") && docker cp "$id:/licenses" ./licenses && docker rm "$id"
```

| Part | Holds |
|---|---|
| SBOM | Lists the Rust crates. It can list a few crates that are not in the binary. |
| `licenses/` | `THIRD-PARTY.txt` and `rust-std-COPYRIGHT.html` |

## 5. Run it

Put `compose.release.yaml` and the four `seccomp-*.json` files in one folder. Run `bash setup.sh` there, then:

```bash
docker compose -f compose.release.yaml run --rm -T mcp
```

This starts Arti, which connects to Tor. `setup.sh` needs `fetch-denylist.sh` and `policy.example.toml` next to it.

Maintainers run the same checks for every release with [`verify-release.yml`](../../.github/workflows/verify-release.yml).
