# Extra CA for builds

Local and optional. Use it when your network runs a TLS-intercepting proxy and `make images` fails with `unable to get local issuer certificate` or `UnknownIssuer`.

## Use

1. Export the root CA of the proxy as PEM.
2. Save it here as `something.crt`. Only `*.crt` files are installed. A `.pem` or other name is ignored by the build.
3. Run `make images`.

With no `.crt` file here, the build is the same as for everyone else (CI included).

## Rules

| Rule | Why |
|---|---|
| The whole build stage trusts the CA: every process in it (rustup, cargo, curl, `build.rs` scripts, any https request of apt). | The CA goes into the system store of the build stage. Apt uses http mirrors today. The proxy can read and change that traffic. |
| Docker image pulls do not use it. | Docker uses the host store. |
| Git ignores `*.crt` and `*.pem` here. Never commit one. | `make verify` fails if git tracks one. |
| Only the `build` stage of each Dockerfile reads this folder. | The final images are `FROM scratch` and copy only a staged tree. `make image-scan` checks them. |
| Crates are still checked against `Cargo.lock` checksums, and the Arti crate against its pinned SHA-256. | The `rust-std` download of rustup has no pin of ours. |
| The CA is never in a running container. | No service mounts this folder. |
