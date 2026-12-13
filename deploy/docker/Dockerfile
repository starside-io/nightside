# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# The nightside-drop image: the drop binary and nothing else. No Tor, no
# shell, no package manager, no CA certificates (the drop never makes an
# outbound request, spec/carriers/http.md H14). Tor runs next to it, as its
# own container or the host's tor daemon (deploy/docker/README.md).
#
# The binary is built with the drop's `dns` feature, so it can also be the
# name server of the DNS carrier (spec/carriers/dns.md). That listener is
# off unless `--dns-listen ADDR:PORT` is given. The crates.io crate and the
# CLI archives keep the default features.
#
# Build from the repository root, for one or both platforms:
#
#   docker buildx build -f deploy/docker/Dockerfile \
#     --platform linux/amd64,linux/arm64 --build-arg VERSION=0.8.0 .
#
# The builder runs on the build machine's own platform and cross-compiles
# a static musl binary for the target platform, so no emulation is needed
# for either architecture. The final stage only copies files.
#
# Base image pin. The builder is the official rust image at the exact
# version of rust-toolchain.toml, pinned by the digest of its multi-platform
# index. To refresh it (a new Rust version, or Debian security updates):
#
#   docker buildx imagetools inspect rust:<version>-slim-trixie
#
# and copy the "Digest:" line of the index into RUST_IMAGE below. Bump the
# tag together with rust-toolchain.toml: the build stops if they differ.
# The final stage is `scratch`, which is not an image and has no digest.

ARG RUST_IMAGE=rust:1.94.0-slim-trixie@sha256:f7bf1c266d9e48c8d724733fd97ba60464c44b743eb4f46f935577d3242d81d0

FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS build

ARG TARGETARCH
WORKDIR /src

# The toolchain of the image, not a download: RUSTUP_TOOLCHAIN overrides
# rust-toolchain.toml, whose extra components (rustfmt, clippy, wasm32)
# the drop does not need. The check below keeps the two in step.
ENV RUSTUP_TOOLCHAIN=1.94.0 \
    CARGO_TERM_COLOR=never

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

# The target for this platform, the matching standard library, and the
# linker: rust-lld from the toolchain itself, since the drop links no C.
# The release profile of the workspace is used unchanged. The path
# remapping is the one of packaging/release-env.sh.
RUN set -eu; \
    channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml); \
    [ "$channel" = "$RUSTUP_TOOLCHAIN" ] || { \
      echo "rust-toolchain.toml pins $channel, this Dockerfile builds with $RUSTUP_TOOLCHAIN: update RUST_IMAGE and RUSTUP_TOOLCHAIN" >&2; \
      exit 1; }; \
    case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-musl ;; \
      arm64) target=aarch64-unknown-linux-musl ;; \
      *) echo "unsupported platform: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    rustup target add "$target"; \
    cargo fetch --locked; \
    env "CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER=rust-lld" \
      RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=/src=/src -C target-feature=+crt-static" \
      cargo build --locked --release -p nightside-drop --bin nightside-drop --features dns --target "$target"; \
    mkdir -p /out/var/lib/nightside /out/etc/nightside /out/empty; \
    cp "target/$target/release/nightside-drop" /out/nightside-drop

FROM scratch

ARG VERSION=0.0.0-dev
LABEL org.opencontainers.image.title="nightside-drop" \
      org.opencontainers.image.description="The Nightside drop server (HTTP carrier), the binary only. Tor runs next to it, not inside it." \
      org.opencontainers.image.source="https://github.com/starside-io/nightside" \
      org.opencontainers.image.url="https://github.com/starside-io/nightside/tree/main/deploy/docker" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT" \
      org.opencontainers.image.version="${VERSION}"

# The store directory is owned by the drop's user with mode 0700: a new
# named volume takes both from the image, and the drop refuses a store
# that group or others can access. COPY of a directory copies what is in
# it and creates the destination itself with mode 0755, whatever --chmod
# says; so /var/lib is made first, owned by root, and the store directory
# is copied as an entry of /out/var/lib, which --chown and --chmod do set.
COPY --from=build /out/empty /var/lib
COPY --from=build --chown=65532:65532 --chmod=0700 /out/var/lib/ /var/lib/
COPY --from=build /out/etc/nightside /etc/nightside
COPY --from=build /out/nightside-drop /nightside-drop

USER 65532:65532
VOLUME ["/var/lib/nightside"]
# 8787 for HTTP; 53 only for the DNS carrier, when --dns-listen is given.
EXPOSE 8787 53/udp 53/tcp

# The descriptor is mounted read-only at /etc/nightside/descriptor.cbor.
# The drop listens on every address inside the container: what reaches it
# is decided by the container's networks and published ports, and the
# examples publish nothing to the clearnet.
ENTRYPOINT ["/nightside-drop"]
CMD ["--descriptor", "/etc/nightside/descriptor.cbor", "--store", "/var/lib/nightside", "--listen", "0.0.0.0:8787"]
