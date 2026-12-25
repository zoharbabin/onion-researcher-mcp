# Third-party components and licences

This project is [MIT](../../LICENSE).

## In the images

The release images, and images you build, hold:

| File | Content |
|---|---|
| `/licenses/THIRD-PARTY.txt` | Every crate in the binary with its licence and source, the licence texts, and musl and LLVM libunwind |
| `/licenses/rust-std-COPYRIGHT.html` | The Rust standard library |

The build fails when a crate has no licence text. A crate that ships no licence file needs a reviewed line in [`no-licence-file.txt`](../../docker/licenses/no-licence-file.txt). How to copy the folder out: [verify a release](../how-to/verify-release.md#4-look-at-the-sbom-provenance-and-licences).

## Rust crates

`cargo-deny` fails CI when a crate of this workspace has a licence outside the list in [`deny.toml`](../../deny.toml). The list holds permissive licences only, plus CDLA-Permissive-2.0 for the Mozilla root certificates. The `fuzz/` crate has [its own list](../../fuzz/deny.toml) and is never shipped.

List every workspace crate with its licence:

```bash
cargo tree --locked -e normal --prefix none --format '{p} {l}' | sort -u
```

## Other components

| Component | Used for | Licence or terms |
|---|---|---|
| [Arti](https://gitlab.torproject.org/tpo/core/arti), its crates and the C libraries they build (SQLite, zstd, xz) | The `arti` image | In its `/licenses`. SQLite is in the public domain. |
| AWS-LC (through `aws-lc-rs`) | TLS and signatures | In `/licenses` |
| [Ahmia abuse list](https://ahmia.fi/blacklist/banned/) | The denylist you download | The page states no licence. The repository does not ship it. |
| Ahmia search (on by default) | Remote search | Its terms forbid scraping without permission. See [acceptable use](acceptable-use.md#legal-points-to-check). |
| VormWeb search (opt-in) | Remote search | Its own terms. Read them before you turn it on. |
| MITRE ATLAS, OWASP, STIX, TLP names | Mapping and report format | Names of their owners |

## Not covered

- The licences of Arti's dependencies are collected, not checked against an allowed list.
- No legal review of the licences has been done.

Tor is a trademark of The Tor Project. This project is not endorsed by or affiliated with the Tor Project.
