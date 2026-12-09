#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Prints the Homebrew formula for one release:
#
#   packaging/homebrew/render-formula.sh VERSION SHA256SUMS > nightside.rb
#
# VERSION is the release version without the leading v. Each archive's
# sha256 comes from SHA256SUMS, the file the offline minisign key signed, so
# the formula pins exactly the signed archives. Fails if a placeholder is
# left unfilled. Run from the repository root.

set -eu

die() {
  printf 'render-formula: %s\n' "$*" >&2
  exit 1
}

[ $# -eq 2 ] || die "usage: packaging/homebrew/render-formula.sh VERSION SHA256SUMS"
version=$1
sums=$2
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' ||
  die "not a release version: $version"
[ -f "$sums" ] || die "no such file: $sums"

script="s/@VERSION@/$version/g"
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
  hash=$(awk -v name="nightside-cli-$target.tar.gz" '$2 == name { print $1 }' "$sums")
  printf '%s\n' "$hash" | grep -Eq '^[0-9a-f]{64}$' || die "no sha256 for nightside-cli-$target.tar.gz in $sums"
  script="$script;s/@SHA256_$target@/$hash/g"
done

formula=$(sed "$script" packaging/homebrew/nightside.rb.in)
case $formula in
  *@*@*) die "unfilled placeholder left in the formula" ;;
esac
printf '%s\n' "$formula"
