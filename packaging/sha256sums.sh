#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Writes DIR/SHA256SUMS for the release archives in DIR:
#
#   packaging/sha256sums.sh DIR
#
# One line per archive and one per binary inside it, in the format of
# `sha256sum` ("<hash>  <name>"), sorted by name. A binary's line is named
# nightside-cli-<target>/nightside (nightside.exe on Windows), so the two
# Windows binaries cannot collide. That is the path the binary has once its
# archive is extracted next to SHA256SUMS: the .tar.gz archives dist builds
# hold that folder themselves, while its .zip archives are flat (the files
# at the top), so a zip is extracted into a folder of that name
# (`unzip X.zip -d nightside-cli-<target>`). Then
# `sha256sum -c --ignore-missing SHA256SUMS` checks the binaries too, and
# packaging/reproduce.sh can compare a rebuilt binary with the list.
#
# Every target in dist-workspace.toml must have its archive in DIR. Needs
# tar, unzip, and sha256sum or shasum. Run from the repository root.

set -eu

die() {
  printf 'sha256sums: %s\n' "$*" >&2
  exit 1
}

[ $# -eq 1 ] || die "usage: packaging/sha256sums.sh DIR"
dir=$1
[ -d "$dir" ] || die "no such directory: $dir"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "needs sha256sum or shasum"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

for target in $(packaging/targets.sh); do
  case $target in
    *windows*) archive=nightside-cli-$target.zip binary=nightside.exe ;;
    *) archive=nightside-cli-$target.tar.gz binary=nightside ;;
  esac
  [ -f "$dir/$archive" ] || die "missing archive for $target: $dir/$archive"

  case $archive in
    *.zip) unzip -q "$dir/$archive" -d "$work/nightside-cli-$target" ;;
    *) tar -xzf "$dir/$archive" -C "$work" ;;
  esac
  inner=nightside-cli-$target/$binary
  [ -f "$work/$inner" ] || die "$archive does not contain $inner"

  printf '%s  %s\n' "$(sha256 "$dir/$archive")" "$archive" >>"$work/lines"
  printf '%s  %s\n' "$(sha256 "$work/$inner")" "$inner" >>"$work/lines"
done

LC_ALL=C sort -k 2 "$work/lines" >"$dir/SHA256SUMS"
cat "$dir/SHA256SUMS"
