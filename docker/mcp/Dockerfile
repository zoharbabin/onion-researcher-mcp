# syntax=docker/dockerfile:1
# Builds the onion-researcher-mcp binary as a static musl executable on scratch.
# Build context: repository root.
#
# rust-toolchain.toml is not copied in: the image tag pins the compiler, and
# scripts/check-dockerfiles.sh keeps the two versions equal.

ARG RUST_IMAGE=rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc

FROM ${RUST_IMAGE} AS build
ARG TARGETARCH
# Optional local CA for builds behind a TLS-intercepting proxy (docker/extra-ca/README.md). With
# no .crt file in that folder this changes nothing. It sits in the build stage only: the final
# stage copies /stage and /stage-state only, so no CA file reaches the image.
COPY docker/extra-ca/ /usr/local/share/ca-certificates/extra/
RUN update-ca-certificates

RUN case "${TARGETARCH}" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac > /rust-target \
 && rustup target add "$(cat /rust-target)"

# The TLS crypto provider (aws-lc) has C code. musl-gcc compiles it for the musl target.
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*

# Puts the crate list into the binary (section .dep-v0). The SBOM scanner of buildx reads it: the
# image has no lock file or package database to read. A build tool only, checked by crates.io.
ARG CARGO_AUDITABLE_VERSION=0.7.8
RUN cargo install --locked --version "=${CARGO_AUDITABLE_VERSION}" cargo-auditable

# A static-pie executable, so the code and data of the server get ASLR. rustc links
# aarch64-unknown-linux-musl as a non-PIE executable, so the link goes through the wrapper and the
# specs script that docker/arti/Dockerfile explains.
COPY docker/arti/musl-pie-gcc docker/arti/musl-pie-specs /usr/local/bin/
RUN chmod 0755 /usr/local/bin/musl-pie-gcc /usr/local/bin/musl-pie-specs \
 && musl-pie-specs "$(rustc --print sysroot)/lib/rustlib/$(cat /rust-target)/lib/self-contained" /usr/local/lib/musl-pie.specs

WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY crates ./crates
COPY docker/mcp/check-epoch.sh /check-epoch.sh
# Build time as Unix seconds, read by the server at compile time (`option_env!`).
# Empty means a dev build: the server reports `unknown` and never refuses for age.
# Any other value must be 9 to 11 digits and nothing else, or the build fails
# (/check-epoch.sh tests the whole value, newlines included). The ARG sits in
# this stage, after the COPY lines, so a new value rebuilds only the cargo step.
ARG ONION_BUILD_EPOCH=
RUN target="$(cat /rust-target)" \
 && export "CC_$(echo "$target" | tr - _)=musl-gcc" \
 && sh /check-epoch.sh "${ONION_BUILD_EPOCH}" \
 && export ONION_BUILD_EPOCH \
 && export RUSTFLAGS="-C linker=musl-pie-gcc -C link-self-contained=no -C target-feature=+crt-static -C relocation-model=pic -C link-arg=-L$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained" \
 && cargo auditable build --release --locked --target "$target" -p onion-researcher-mcp \
 && cp "target/$(cat /rust-target)/release/onion-researcher-mcp" /onion-researcher-mcp

# Same two checks as docker/arti/Dockerfile: no program interpreter, and ELF type DYN (static-pie).
RUN ! readelf -lW /onion-researcher-mcp | grep -q INTERP \
 && readelf -hW /onion-researcher-mcp | grep -Eq 'Type:[[:space:]]+DYN'

# The licence texts of what is compiled into the binary, staged for the final image. The build
# fails when a crate has none (docker/licenses/collect.sh).
COPY docker/licenses /licenses
COPY LICENSE /licenses/project-LICENSE
RUN target="$(cat /rust-target)" \
 && cargo tree --locked --offline -p onion-researcher-mcp --target "$target" \
      -e normal,no-proc-macro --prefix none --format '{p};{l};{r}' > /crates.txt \
 && sh /licenses/collect.sh --crates /crates.txt --out /stage/licenses \
      --title "the onion-researcher-mcp image" --project-license /licenses/project-LICENSE \
      --libc-a "$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained/libc.a"

# The image holds no abuse denylist (owner decision, 2026-12-22): the operator fetches it into the
# config folder with scripts/setup.sh.
#
# The final tree is staged here so its modes are set by chmod and not by `COPY --chmod`. A newer
# BuildKit also applies `--chmod=0444` to the directories it creates, and the image user then
# cannot search them. `scripts/check-image.py` fails the build when that happens.
RUN mkdir -p /stage \
 && cp /onion-researcher-mcp /stage/onion-researcher-mcp \
 && chmod 0755 /stage/onion-researcher-mcp

# The state volume mount point (`watch` writes it, `mcp` mounts it read-only). A new named volume
# copies the owner and mode of this folder, so the image user can use it with no root step. It is
# kept outside /stage because the plain `COPY` below sets no owner. Mode 0700 is fine for the
# image scan: the folder holds no file of the image.
#
# /run/net is the same for the socket volume `net-run`: `net-serve` creates its socket there, and
# `mcp` and `watch` mount the volume read-only. All three run as the image user.
RUN mkdir -p /stage-state/state /stage-state/run/net \
 && chmod 0700 /stage-state/state /stage-state/run/net

FROM scratch
COPY --from=build /stage/ /
COPY --from=build --chown=65532:65532 /stage-state/ /
USER 65532:65532
ENTRYPOINT ["/onion-researcher-mcp"]
CMD ["mcp"]
