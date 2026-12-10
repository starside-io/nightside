#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# The order the release publishes the crates in, and its check:
#
#   packaging/crates.sh order   prints the crates, one per line, in publish order
#   packaging/crates.sh check   fails unless that order is complete and valid
#
# `check` reads `cargo metadata` and requires that:
#   - the order lists every workspace crate whose `publish` is not false,
#     and no other;
#   - every nightside-* dependency of a listed crate (normal, build, and dev
#     ones, which carry a version requirement and are checked by cargo at
#     publish) is listed earlier.
# The release workflow runs `check` in its plan job and publishes in this
# order in its crates job. Needs cargo and jq. Run from the repository root.

set -eu

ORDER="nightside-core
nightside-discovery
nightside-armor
nightside-protocol
nightside-carriers
nightside-drop
nightside-cli"

die() {
  printf 'crates: %s\n' "$*" >&2
  exit 1
}

case ${1:-} in
  order)
    printf '%s\n' "$ORDER"
    ;;
  check)
    metadata=$(cargo metadata --locked --no-deps --format-version 1)
    publishable=$(printf '%s' "$metadata" |
      jq -r '.packages[] | select(.publish != []) | .name' | LC_ALL=C sort)
    listed=$(printf '%s\n' "$ORDER" | LC_ALL=C sort)
    if [ "$publishable" != "$listed" ]; then
      printf 'publishable crates:\n%s\nin the order:\n%s\n' "$publishable" "$listed" >&2
      die "the publish order does not list exactly the publishable crates"
    fi
    before=
    for crate in $ORDER; do
      deps=$(printf '%s' "$metadata" |
        jq -r --arg name "$crate" '.packages[] | select(.name == $name)
          | .dependencies[] | select(.name | startswith("nightside-")) | .name' |
        LC_ALL=C sort -u)
      for dep in $deps; do
        case " $before " in
          *" $dep "*) ;;
          *) die "$crate depends on $dep, which is not published before it" ;;
        esac
      done
      before="$before $crate"
    done
    printf 'crates: publish order is complete and in dependency order\n'
    ;;
  *)
    die "usage: packaging/crates.sh order|check"
    ;;
esac
