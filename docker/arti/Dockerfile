# syntax=docker/dockerfile:1
# Builds the Tor Project's `arti` binary with a reduced feature set, as a static
# musl executable on scratch (the same shape as docker/mcp/Dockerfile).
# Build context: repository root (so docker/extra-ca/ is in it).

ARG RUST_IMAGE=rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc

FROM ${RUST_IMAGE} AS build
ARG TARGETARCH
ARG ARTI_VERSION=2.9.0
# SHA-256 of arti-${ARTI_VERSION}.crate as published by the crates.io API.
ARG ARTI_SHA256=b82ab0706dc491be86057cea8831ac6ad373654cee6647399a4fa0c58d96fd5a
# No dns-proxy, bridges, pluggable transports or HTTP CONNECT.
ARG ARTI_FEATURES=tokio,rustls,harden,compression,onion-service-client,vanguards,static-sqlite

# Optional local CA for builds behind a TLS-intercepting proxy (docker/extra-ca/README.md). With
# no .crt file in that folder this changes nothing. It sits in the build stage only: the final
# stage copies /stage and /stage-data, so no CA file reaches the image.
COPY docker/extra-ca/ /usr/local/share/ca-certificates/extra/
RUN update-ca-certificates

RUN case "${TARGETARCH}" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac > /rust-target \
 && rustup target add "$(cat /rust-target)"

# The C code of the dependencies (SQLite, zstd, xz, the TLS provider) is compiled by musl-gcc
# for the musl target.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake pkg-config curl ca-certificates musl-tools \
 && rm -rf /var/lib/apt/lists/*

# Puts the crate list into the binary (section .dep-v0), for the SBOM scanner of buildx, as in
# docker/mcp/Dockerfile.
ARG CARGO_AUDITABLE_VERSION=0.7.8
RUN cargo install --locked --version "=${CARGO_AUDITABLE_VERSION}" cargo-auditable

WORKDIR /src
RUN curl -fsSL -o arti.crate "https://static.crates.io/crates/arti/arti-${ARTI_VERSION}.crate" \
 && echo "${ARTI_SHA256}  arti.crate" | sha256sum -c - \
 && tar -xzf arti.crate

# A static-pie executable, so the code and data of Arti get ASLR. rustc builds a non-PIE static
# executable on aarch64-unknown-linux-musl, so the link goes through docker/arti/musl-pie-gcc and
# a specs file (docker/arti/musl-pie-specs) with the start files and the libc of the Rust musl
# target. RUSTFLAGS reach the target crates only: with --target, cargo does not pass them to
# build scripts.
COPY docker/arti/musl-pie-gcc docker/arti/musl-pie-specs /usr/local/bin/
RUN chmod 0755 /usr/local/bin/musl-pie-gcc /usr/local/bin/musl-pie-specs \
 && musl-pie-specs "$(rustc --print sysroot)/lib/rustlib/$(cat /rust-target)/lib/self-contained" /usr/local/lib/musl-pie.specs

# The lock of this build is docker/arti/Cargo.lock: the lock inside the crate with the patch
# updates that docker/arti/lock-changes.txt names (scripts/check-arti-lock.py). The first check
# shows that the list was made against this crate. --locked then uses our lock as it is.
COPY docker/arti/Cargo.lock docker/arti/lock-changes.txt /arti-lock/
RUN echo "$(sed -n 's/^published-lock-sha256 //p' /arti-lock/lock-changes.txt)  arti-${ARTI_VERSION}/Cargo.lock" \
      | sha256sum -c - \
 && cp /arti-lock/Cargo.lock "arti-${ARTI_VERSION}/Cargo.lock"

RUN target="$(cat /rust-target)" \
 && export "CC_$(echo "$target" | tr - _)=musl-gcc" \
 && export RUSTFLAGS="-C linker=musl-pie-gcc -C link-self-contained=no -C target-feature=+crt-static -C relocation-model=pic -C link-arg=-L$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained" \
 && cargo auditable install --locked --path "arti-${ARTI_VERSION}" --root /out --target "$target" \
      --no-default-features --features "${ARTI_FEATURES}"

# The image has no libc and no loader. A binary with a program interpreter would not start there,
# so the build fails if it has one. It must also be a position-independent executable (ELF type
# DYN, 3). `scripts/check-image.py` checks both again on the built image.
RUN ! readelf -lW /out/bin/arti | grep -q INTERP \
 && readelf -hW /out/bin/arti | grep -Eq 'Type:[[:space:]]+DYN'

# The licence texts of what is compiled into Arti, staged for the final image. The build fails
# when a crate has none (docker/licenses/collect.sh).
COPY docker/licenses /licenses
RUN target="$(cat /rust-target)" \
 && cargo tree --locked --offline --manifest-path "arti-${ARTI_VERSION}/Cargo.toml" \
      --no-default-features --features "${ARTI_FEATURES}" --target "$target" \
      -e normal,no-proc-macro --prefix none --format '{p};{l};{r}' > /crates.txt \
 && sh /licenses/collect.sh --crates /crates.txt --out /stage/licenses --title "the arti image" \
      --note "SQLite, built into the binary by libsqlite3-sys, is in the public domain." \
      --libc-a "$(rustc --print sysroot)/lib/rustlib/${target}/lib/self-contained/libc.a"

# The final tree is staged here so modes are set by chmod, as in docker/mcp/Dockerfile.
# The data folder is kept outside /stage because the plain COPY sets no owner. A new named volume
# copies the owner and mode of /var/lib/arti, so the image user can use it with no root step.
RUN mkdir -p /stage-data/var/lib/arti/cache /stage-data/var/lib/arti/state /stage/usr/local/bin /stage/etc/arti \
 && chmod -R 0700 /stage-data/var/lib/arti \
 && cp /out/bin/arti /stage/usr/local/bin/arti \
 && chmod 0755 /stage/usr /stage/usr/local /stage/usr/local/bin /stage/etc /stage/etc/arti /stage/usr/local/bin/arti
# COPY keeps the mode of the file in the build context. With a umask of 0002 (the Ubuntu default)
# that is 0664, and Arti refuses a config file that is group writable. The chmod below sets the
# mode, and `scripts/check-image.py` rejects any file in the image that others can write.
COPY docker/arti/arti.toml /stage/etc/arti/arti.toml
# Arti refuses to start without a passwd and group database: its file permission check
# (fs-mistrust) looks up its own user and group. These two files are the whole list.
RUN printf 'root:x:0:0:root:/nonexistent:/bin/false\narti:x:65532:65532:arti:/nonexistent:/bin/false\n' > /stage/etc/passwd \
 && printf 'root:x:0:\narti:x:65532:\n' > /stage/etc/group \
 && chmod 0644 /stage/etc/arti/arti.toml /stage/etc/passwd /stage/etc/group

FROM scratch
COPY --from=build /stage/ /
COPY --from=build --chown=65532:65532 /stage-data/var/lib/arti /var/lib/arti
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/arti", "proxy", "-c", "/etc/arti/arti.toml"]
