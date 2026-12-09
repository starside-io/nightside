#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Publishes the four JavaScript libraries from a maintainer machine, the
# fallback for when the release workflow cannot (CI is the normal path:
# packaging/README.md). In dependency order:
#
#   @starside-io/nightside, @starside-io/nightside-carrier-http,
#   @starside-io/nightside-drop, @starside-io/nightside-form
#
# Usage, from anywhere in the repository:
#
#   scripts/publish.sh             build, test, pack and publish
#   scripts/publish.sh --dry-run   build, test, pack and list; no token, publishes nothing
#   scripts/publish.sh --force     publish from a dirty tree or off main
#
# The token is an npm granular access token with read and write on the
# @starside-io scope and 2FA bypass, so publishing asks for no one-time
# password. It comes from NPM_TOKEN in the environment, or from the line
# NPM_TOKEN=... in the git-ignored .env at the repository root (see
# .env.example). It is never printed. npm and pnpm read a throwaway npmrc
# (mktemp, mode 600, removed on exit) through npm_config_userconfig, so
# ~/.npmrc is never read or written; that npmrc holds only a reference to
# NODE_AUTH_TOKEN, never the token itself.
#
# pnpm packs each library, which rewrites every `workspace:*` to the exact
# version, and npm publishes the tarball. Provenance needs a CI provider, so
# it is turned off here; releases from CI carry it. A version already on
# npm is skipped.

set -euo pipefail

usage() {
  cat <<'EOF'
usage: scripts/publish.sh [--dry-run] [--force]
  --dry-run  build, test, pack and list each tarball; needs no token, publishes nothing
  --force    run on a dirty tree or off main
EOF
}

die() {
  printf 'publish: %s\n' "$*" >&2
  exit 1
}

dry_run=false
force=false
for arg in "$@"; do
  case $arg in
    --dry-run) dry_run=true ;;
    --force) force=true ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $arg (see --help)" ;;
  esac
done

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"

# A real publish only from a clean main. A dry run publishes nothing, so it
# only warns.
branch=$(git rev-parse --abbrev-ref HEAD)
problems=
[ -z "$(git status --porcelain)" ] || problems="the working tree has changes"
[ "$branch" = main ] || problems="${problems:+$problems; }on $branch, not main"
if [ -n "$problems" ] && [ "$force" != true ]; then
  if [ "$dry_run" = true ]; then
    printf 'publish: warning: %s (a real publish would refuse without --force)\n' "$problems" >&2
  else
    die "$problems (use --force to publish anyway)"
  fi
fi

# Directory and package name, in publish order.
packages=(
  "js @starside-io/nightside"
  "carrier-http @starside-io/nightside-carrier-http"
  "drop @starside-io/nightside-drop"
  "form @starside-io/nightside-form"
)

# One version for all four: pnpm pins each `workspace:*` dependency to it.
version=
for entry in "${packages[@]}"; do
  dir=${entry%% *}
  found=$(node -p 'require(process.argv[1]).version' "$root/packages/$dir/package.json")
  private=$(node -p 'require(process.argv[1]).private === true' "$root/packages/$dir/package.json")
  [ "$private" = false ] || die "packages/$dir is private"
  if [ -z "$version" ]; then
    version=$found
  elif [ "$found" != "$version" ]; then
    die "packages/$dir is at $found, not $version: the four libraries are published at one version"
  fi
done
dist_tag=latest
case $version in
  *-*) dist_tag=next ;;
esac

# Scratch space under the git-ignored target/, and the throwaway npmrc.
mkdir -p "$root/target"
work=$(mktemp -d "$root/target/publish.XXXXXX")
npmrc=$(umask 077 && mktemp)
cleanup() {
  rm -f "$npmrc"
  rm -rf "$work"
}
trap cleanup EXIT INT TERM
export npm_config_userconfig=$npmrc
export NPM_CONFIG_USERCONFIG=$npmrc
export npm_config_update_notifier=false

if [ "$dry_run" != true ]; then
  token=${NPM_TOKEN:-}
  if [ -z "$token" ] && [ -f "$root/.env" ]; then
    token=$(sed -n 's/^NPM_TOKEN=//p' "$root/.env" | tail -n 1)
    token=${token%\"}
    token=${token#\"}
    token=${token%\'}
    token=${token#\'}
  fi
  [ -n "$token" ] || die "no NPM_TOKEN in the environment or in .env (see .env.example)"
  export NODE_AUTH_TOKEN=$token
  unset token NPM_TOKEN
  # shellcheck disable=SC2016 # the reference stays literal: npm expands it.
  printf '%s\n' '//registry.npmjs.org/:_authToken=${NODE_AUTH_TOKEN}' >"$npmrc"
fi

printf 'publish: %s of the four libraries, dist-tag %s%s\n' "$version" "$dist_tag" \
  "$([ "$dry_run" = true ] && printf ' (dry run, nothing is published)')"

# The same build and checks as the release workflow's npm-libs job.
pnpm install --frozen-lockfile
cargo build -p nightside-cli -p nightside-drop
pnpm build
pnpm --filter @starside-io/nightside --filter @starside-io/nightside-carrier-http \
  --filter @starside-io/nightside-drop --filter @starside-io/nightside-form test
node size/measure.mjs

for entry in "${packages[@]}"; do
  dir=${entry%% *}
  name=${entry#* }
  (cd "$root/packages/$dir" && pnpm pack --pack-destination "$work" >/dev/null)
  base=${name#@}
  tarball=$work/${base//\//-}-$version.tgz
  [ -f "$tarball" ] || die "pnpm pack wrote no tarball for $name ($tarball)"

  printf '\npublish: %s\n' "$name"
  npm pack --dry-run "$tarball"
  printf 'publish: dependencies of %s as packed: ' "$name"
  tar -xOzf "$tarball" package/package.json |
    node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const m=JSON.parse(s);console.log(JSON.stringify({dependencies:m.dependencies??{},devDependencies:m.devDependencies??{}}))})'
  if tar -xOzf "$tarball" package/package.json | grep -q '"workspace:'; then
    die "$name still has a workspace: range in its packed package.json"
  fi

  if [ "$dry_run" = true ]; then
    continue
  fi
  if npm view "$name@$version" version >/dev/null 2>&1; then
    printf 'publish: %s@%s is already published\n' "$name" "$version"
    continue
  fi
  npm publish "$tarball" --access public --tag "$dist_tag" --provenance=false
done

if [ "$dry_run" = true ]; then
  printf '\npublish: dry run done, nothing was published\n'
fi
