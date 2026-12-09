#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Builds the release archive of the nightside CLI for one target, the same
# way everywhere: release.yml on each CI runner, and packaging/reproduce.sh
# (so reproduce.yml too) on a fresh runner or a maintainer's machine.
#
#   packaging/build-target.sh TARGET
#
# Writes target/distrib/nightside-cli-TARGET.tar.gz (.zip on Windows) with
# the binary at nightside-cli-TARGET/nightside inside. Installs the dist
# version pinned in dist-workspace.toml under target/tools if it is not
# there yet, and the Rust toolchain pinned in rust-toolchain.toml. Run from
# the repository root.

set -eu

die() {
  printf 'build-target: %s\n' "$*" >&2
  exit 1
}

[ $# -eq 1 ] || die "usage: packaging/build-target.sh TARGET"
target=$1
packaging/targets.sh | grep -qx "$target" || die "not a release target: $target"

# The toolchain, components and targets pinned in rust-toolchain.toml.
rustup toolchain install
rustup target add "$target"

# dist at the exact version in dist-workspace.toml.
version=$(sed -n 's/^cargo-dist-version = "\([0-9.]*\)"$/\1/p' dist-workspace.toml)
[ -n "$version" ] || die "no cargo-dist-version in dist-workspace.toml"
dist=target/tools/bin/dist
if ! "$dist" --version 2>/dev/null | grep -qx "cargo-dist $version"; then
  cargo install --locked --root target/tools cargo-dist --version "$version"
fi

# Every dependency exactly as Cargo.lock has it; the build below cannot
# change the lockfile.
cargo fetch --locked

# The shared environment (packaging/release-env.sh), and a clean build
# directory so nothing from an earlier build is reused.
while IFS= read -r line; do
  export "${line?}"
done <<ENV
$(packaging/release-env.sh)
ENV
rm -rf "$CARGO_TARGET_DIR" target/distrib

"$dist" build --artifacts=local --target="$target" --output-format=json >target/dist-manifest-"$target".json

case $target in
  *windows*) archive=target/distrib/nightside-cli-$target.zip ;;
  *) archive=target/distrib/nightside-cli-$target.tar.gz ;;
esac
[ -f "$archive" ] || die "dist did not write $archive"
printf 'build-target: wrote %s\n' "$archive"
