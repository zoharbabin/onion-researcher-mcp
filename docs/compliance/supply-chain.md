# Supply chain

How code becomes a release, what protects each step, and what is not covered. To check a release yourself: [verify a release](../how-to/verify-release.md).

```mermaid
flowchart LR
  PR[Pull request] -->|CI: tests, policy checks, cargo-deny, image scan| main
  main -->|tag vX.Y.Z on a commit of main| build[release.yml: build amd64 and arm64 with SBOM and provenance]
  build --> sign[cosign keyless: sign images by digest and release files]
  sign --> pub[GitHub release: compose file, profiles, scripts]
  pub --> check[verify-release.yml, run by hand]
  pub --> you[You: cosign verify]
  weekly[Weekly: cargo-deny advisories] -.-> main
```

## Inputs

| Input | Control | Where |
|---|---|---|
| Rust crates | `Cargo.lock` committed, builds use `--locked`. Sources limited to crates.io. Advisories and yanked crates fail CI. | [`deny.toml`](../../deny.toml) |
| Banned crates (own network path, DNS, second TLS stack) | A script and `cargo-deny` reject them | [`scripts/check-banned-deps.sh`](../../scripts/check-banned-deps.sh) |
| Base images | Pinned by digest | [`docker/`](../../docker/) |
| Arti | The published crate, checked by SHA-256. Built with [`docker/arti/Cargo.lock`](../../docker/arti/Cargo.lock): the lock in the crate plus the patch updates listed in `lock-changes.txt`. Any other difference fails. | [`docker/arti/`](../../docker/arti/), [`scripts/check-arti-lock.py`](../../scripts/check-arti-lock.py) |
| Build tool `cargo-auditable` | Pinned version. It writes the crate list into both binaries. | `docker/*/Dockerfile` |
| GitHub Actions | Pinned by commit SHA | [`.github/workflows/`](../../.github/workflows/) |
| New advisories | A weekly `cargo-deny` run covers the workspace, `fuzz/` and the Arti dependency tree. A few Arti advisories are ignored, each with its reason. | [`advisories.yml`](../../.github/workflows/advisories.yml), [`docker/arti/deny.toml`](../../docker/arti/deny.toml) |
| Updates | Dependabot proposes Cargo (workspace and `fuzz/`) and Actions updates weekly | [`dependabot.yml`](../../.github/dependabot.yml) |

## Release outputs

| Output | Signed | Also has |
|---|---|---|
| `mcp` and `arti` images (`net` and `watch` use the `mcp` image) | Yes, keyless cosign, by digest | SBOM, build provenance, licence texts in `/licenses` |
| `compose.release.yaml` | Yes | SHA-256 and both image digests in the release notes |
| Four `seccomp-*.json` profiles | Yes | SHA-256 in the release notes |
| `setup.sh`, `fetch-denylist.sh`, `policy.example.toml` | Yes | SHA-256 in the release notes |

A signature passes only when `release.yml` of this repository made it for that tag.

Image content: one static binary (`mcp`), or Arti plus its config (`arti`), and the licence texts, built `FROM scratch`. `make image-scan` fails on a shell, a package manager, a setuid file, a file that is not on the allowlist, a missing licence file or a binary with no crate list. CI runs it on the images it builds.

## Not covered

| Gap | What it means |
|---|---|
| No SLSA level is claimed | Provenance exists. Nobody assessed it against a level. |
| The SBOM is not exact | It can list a few crates that are not in the binary. C libraries built into a binary are not listed as crates. |
| Arti's dependency tree is checked for advisories and yanked crates only | No licence, source or ban list applies to it. |
| Base image and Arti updates are manual | The images are set through `ARG`, which Dependabot does not update. It does not cover the Arti version either. |
| Builds are not shown to be reproducible | |
| Release tags are not signed | A release is a tag on a commit of `main`. The signatures cover the images and files, not the tag. |

An old build stops working: after 90 days it warns, after 180 days it refuses to fetch ([build age](../reference/configuration.md#build-age)). Take new releases.
