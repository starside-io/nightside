#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Prints the environment every release build uses, one KEY=VALUE per line:
# release.yml and reproduce.yml append it to $GITHUB_ENV and
# packaging/reproduce.sh exports it, so the three builds match. Run from the
# repository root. The release profile itself is not touched.
#
# RUSTFLAGS: panic and error locations embed source paths in the binary.
# Mapping the checkout to /src and the Cargo home to /cargo makes the
# binary independent of where the repository was cloned.
#
# CARGO_TARGET_DIR: the macOS linker derives the binary's LC_UUID from the
# paths of the object files it links, so the build directory has to be the
# same absolute path on every machine.

set -eu

cargo_home=${CARGO_HOME:-$HOME/.cargo}
src=$(pwd)
target_dir=/tmp/nightside-release-target

# On Windows (Git Bash), rustc sees native paths.
if command -v cygpath >/dev/null 2>&1; then
  cargo_home=$(cygpath -w "$cargo_home")
  src=$(cygpath -w "$src")
  target_dir=C:/nightside-release-target
fi

printf 'RUSTFLAGS=--remap-path-prefix=%s=/cargo --remap-path-prefix=%s=/src\n' "$cargo_home" "$src"
printf 'CARGO_TARGET_DIR=%s\n' "$target_dir"
