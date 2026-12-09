#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# RELEASING.md step 5: rebuild a release on this machine and compare the
# binary with the one the release's SHA256SUMS lists.
#
#   git checkout vX.Y.Z
#   packaging/reproduce.sh vX.Y.Z [SHA256SUMS] [TARGET]
#
# Builds the host's release target (on Linux the static musl one) with
# packaging/build-target.sh, exactly as release.yml did, and fails unless
# the rebuilt binary has the sha256 SHA256SUMS lists for it. Without a
# SHA256SUMS argument it is fetched from the published release with `gh`.
# TARGET overrides the host target; reproduce.yml uses it on each CI
# runner.
#
# The archives themselves are compared too, for information only: dist
# writes each file's modification time into them, so they are not expected
# to match byte for byte. The binaries are.
#
# Needs a clean checkout of the tag, rustup, a C compiler (and musl-gcc,
# from musl-tools, on Linux), tar, unzip or 7z, and sha256sum or shasum.

set -eu

die() {
  printf 'reproduce: %s\n' "$*" >&2
  exit 1
}

[ $# -ge 1 ] && [ $# -le 3 ] || die "usage: packaging/reproduce.sh TAG [SHA256SUMS] [TARGET]"
tag=$1
sums=${2:-}
target=${3:-}

[ -f dist-workspace.toml ] || die "run from the repository root"
[ "$(git describe --exact-match --tags HEAD 2>/dev/null || true)" = "$tag" ] ||
  die "HEAD is not the tag $tag: run git checkout $tag first"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "the checkout has local changes"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "needs sha256sum or shasum"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

if [ -z "$sums" ]; then
  command -v gh >/dev/null 2>&1 || die "pass the release's SHA256SUMS, or install gh"
  gh release download "$tag" --pattern SHA256SUMS --dir "$work"
  sums=$work/SHA256SUMS
fi
[ -f "$sums" ] || die "no such file: $sums"

if [ -z "$target" ]; then
  host=$(rustc -vV | sed -n 's/^host: //p')
  case $host in
    *-unknown-linux-gnu) target=${host%-gnu}-musl ;;
    *) target=$host ;;
  esac
fi
case $target in
  *windows*) archive=nightside-cli-$target.zip inner=nightside-cli-$target/nightside.exe ;;
  *) archive=nightside-cli-$target.tar.gz inner=nightside-cli-$target/nightside ;;
esac

expected=$(awk -v name="$inner" '$2 == name { print $1 }' "$sums")
[ -n "$expected" ] || die "SHA256SUMS lists no $inner"

packaging/build-target.sh "$target"

# dist's .zip archives are flat and its .tar.gz archives hold a
# nightside-cli-<target>/ folder; both end up at that folder here.
case $archive in
  *.zip)
    if command -v unzip >/dev/null 2>&1; then
      unzip -q "target/distrib/$archive" -d "$work/nightside-cli-$target"
    elif command -v 7z >/dev/null 2>&1; then
      7z x -bd -o"$work/nightside-cli-$target" "target/distrib/$archive" >/dev/null
    else
      die "needs unzip or 7z"
    fi
    ;;
  *) tar -xzf "target/distrib/$archive" -C "$work" ;;
esac
actual=$(sha256 "$work/$inner")

archive_expected=$(awk -v name="$archive" '$2 == name { print $1 }' "$sums")
archive_actual=$(sha256 "target/distrib/$archive")
if [ "$archive_expected" = "$archive_actual" ]; then
  printf 'reproduce: %s matches too\n' "$archive"
else
  printf 'reproduce: %s differs (expected: archives record file times)\n' "$archive"
fi

printf 'reproduce: %s\n  release: %s\n  rebuilt: %s\n' "$inner" "$expected" "$actual"
[ "$expected" = "$actual" ] || die "MISMATCH: the rebuilt $inner differs from the release"
printf 'reproduce: %s %s reproduced\n' "$tag" "$target"
