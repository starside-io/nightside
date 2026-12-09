# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# A minimal Tor for deploy/docker/compose.yaml: Debian stable, `tor` from
# Debian's own archive, and the torrc next to this file. It runs as the
# unprivileged `debian-tor` user the package creates. Not part of any
# release: the nightside-drop image never contains Tor.
#
# Base image pin: the digest of the multi-platform index of
# debian:trixie-slim. To refresh it (Debian point releases and security
# updates):
#
#   docker buildx imagetools inspect debian:trixie-slim
#
# and copy the "Digest:" line of the index into DEBIAN_IMAGE below. The tor
# package itself is not pinned: Debian replaces it with each security
# update, so rebuild the image to pick those up.

ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${DEBIAN_IMAGE}

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends tor; \
    rm -rf /var/lib/apt/lists/*; \
    install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor

COPY --chmod=0644 torrc /etc/tor/torrc

USER debian-tor
VOLUME ["/var/lib/tor"]

ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
