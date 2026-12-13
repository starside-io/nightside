#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Publishes the nine JavaScript libraries from a maintainer machine, the
# fallback for when the release workflow cannot (CI is the normal path:
# packaging/README.md). In dependency order:
#
#   @starside-io/nightside, @starside-io/nightside-carrier-http,
#   @starside-io/nightside-drop, @starside-io/nightside-form,
#   @starside-io/nightside-carrier-file, @starside-io/nightside-carrier-qr,
#   @starside-io/nightside-carrier-dns, @starside-io/nightside-carrier-folder,
#   @starside-io/nightside-mcp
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
  "carrier-file @starside-io/nightside-carrier-file"
  "carrier-qr @starside-io/nightside-carrier-qr"
  "carrier-dns @starside-io/nightside-carrier-dns"
  "carrier-folder @starside-io/nightside-carrier-folder"
  "mcp @starside-io/nightside-mcp"
)

# One version for all nine: pnpm pins each `workspace:*` dependency to it.
version=
for entry in "${packages[@]}"; do
  dir=${entry%% *}
  found=$(node -p 'require(process.argv[1]).version' "$root/packages/$dir/package.json")
  private=$(node -p 'require(process.argv[1]).private === true' "$root/packages/$dir/package.json")
  [ "$private" = false ] || die "packages/$dir is private"
  if [ -z "$version" ]; then
    version=$found
  elif [ "$found" != "$version" ]; then
    die "packages/$dir is at $found, not $version: the nine libraries are published at one version"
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

printf 'publish: %s of the nine libraries, dist-tag %s%s\n' "$version" "$dist_tag" \
  "$([ "$dry_run" = true ] && printf ' (dry run, nothing is published)')"

# The same build and checks as the release workflow's npm-libs job.
pnpm install --frozen-lockfile
cargo build -p nightside-cli -p nightside-drop
pnpm build
pnpm --filter @starside-io/nightside --filter @starside-io/nightside-carrier-http \
  --filter @starside-io/nightside-drop --filter @starside-io/nightside-form \
  --filter @starside-io/nightside-carrier-file --filter @starside-io/nightside-carrier-qr \
  --filter @starside-io/nightside-carrier-dns --filter @starside-io/nightside-carrier-folder \
  --filter @starside-io/nightside-mcp test
node size/measure.mjs

# Checks one extracted package directory (DIR/package): every file its
# package.json exports, main, types and bin name exists; every file those
# reach through relative imports, dynamic imports and
# `new URL("...", import.meta.url)` exists too; every bare import is a
# dependency or a Node built-in; the form's one-file build has each module
# its JSON names, with the SHA-256 it states; and nothing but package.json,
# README.md, the licence files, NOTICE and dist/ (without tests, TypeScript
# sources or build info) is in the tarball.
cat >"$work/check-package.mjs" <<'CHECK'
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { builtinModules } from "node:module";
import { dirname, join, normalize, relative } from "node:path";

const root = process.argv[2];
const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const problems = [];

const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else files.push(relative(root, path));
  }
})(root);

const top = new Set(["package.json", "README.md", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE"]);
for (const file of files) {
  if (!(top.has(file) || file.startsWith("dist/"))) problems.push(`unexpected file ${file}`);
  if (/(^|\/)(test|tests|__tests__|src|scripts)\//.test(file)) problems.push(`unexpected file ${file}`);
  if (/\.test\.|\.spec\.|\.tsbuildinfo$/.test(file)) problems.push(`unexpected file ${file}`);
  if (/\.(ts|mts|cts)$/.test(file) && !/\.d\.(ts|mts|cts)$/.test(file)) problems.push(`TypeScript source ${file}`);
}

const entries = new Set();
const collect = (value) => {
  if (typeof value === "string") entries.add(value);
  else if (value && typeof value === "object") for (const v of Object.values(value)) collect(v);
};
collect(manifest.exports);
for (const key of ["main", "module", "types", "typings"]) collect(manifest[key]);
collect(manifest.bin);

const deps = new Set([
  ...Object.keys(manifest.dependencies ?? {}),
  ...Object.keys(manifest.peerDependencies ?? {}),
  ...Object.keys(manifest.optionalDependencies ?? {}),
]);
const builtins = new Set(builtinModules);
const seen = new Set();
const queue = [];
for (const entry of entries) {
  if (entry.includes("*")) {
    problems.push(`export pattern ${entry} is not checked`);
    continue;
  }
  const file = normalize(entry);
  if (!existsSync(join(root, file))) problems.push(`exported ${entry} is missing`);
  else queue.push(file);
}

// A module specifier or file name: no spaces, brackets or separators.
const reference =
  /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)["']([^"'\s(){};,]+)["']|new URL\(\s*["']([^"'\s(){};,]+)["']\s*,\s*import\.meta\.url\s*\)/g;
// The form's one-file script bundles the library, including the default
// module URLs of its wasm-bindgen glue, which the form never uses: it
// passes its own pinned modules, checked below from nightside-form.json.
const bundle = manifest.name === "@starside-io/nightside-form" ? "dist/nightside-form.js" : null;
while (queue.length > 0) {
  const file = queue.pop();
  if (seen.has(file)) continue;
  seen.add(file);
  if (!/\.(m?js|d\.ts)$/.test(file)) continue;
  const text = readFileSync(join(root, file), "utf8");
  for (const match of text.matchAll(reference)) {
    const spec = match[1] ?? match[2];
    const isUrl = match[2] !== undefined;
    if (isUrl && file === bundle) continue;
    if (/^[a-z][a-z0-9+.-]*:/i.test(spec) && !spec.startsWith("node:")) continue;
    if (spec.startsWith("node:") || builtins.has(spec)) continue;
    if (!isUrl && !spec.startsWith(".")) {
      const bare = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0];
      if (!deps.has(bare)) problems.push(`${file} imports ${spec}, not a dependency`);
      continue;
    }
    const target = normalize(join(dirname(file), spec));
    if (target.startsWith("..")) problems.push(`${file} refers to ${spec}, outside the package`);
    else if (!existsSync(join(root, target))) problems.push(`${file} refers to ${spec}, missing`);
    else queue.push(target);
  }
}

if (manifest.name === "@starside-io/nightside-form") {
  const info = JSON.parse(readFileSync(join(root, "dist/nightside-form.json"), "utf8"));
  const pairs = [
    [info.script, info.sha256],
    [info.wasm, info.wasmSha256],
    [info.replyWasm, info.replyWasmSha256],
    [info.discoveryWasm, info.discoveryWasmSha256],
  ];
  for (const [name, sha256] of pairs) {
    const path = join(root, "dist", String(name));
    if (!name || !existsSync(path)) {
      problems.push(`nightside-form.json names ${name}, missing`);
      continue;
    }
    const actual = createHash("sha256").update(readFileSync(path)).digest("hex");
    if (actual !== sha256) problems.push(`dist/${name} does not have the SHA-256 nightside-form.json states`);
  }
  const script = readFileSync(join(root, "dist", info.script), "utf8");
  const pinned = [...script.matchAll(/new URL\(\s*["'](nightside-form[^"'\/]*\.wasm)["']\s*,\s*import\.meta\.url/g)];
  if (pinned.length !== 3) problems.push(`${info.script} pins ${pinned.length} modules, not 3`);
  for (const [, name] of pinned) {
    if (!existsSync(join(root, "dist", name))) problems.push(`${info.script} loads ${name}, missing`);
  }
}

if (problems.length > 0) {
  for (const problem of [...new Set(problems)]) console.error(`  ${problem}`);
  process.exit(1);
}
console.log(`${files.length} files, ${entries.size} export targets and ${seen.size} files reached from them present`);
CHECK

# Pack and check all nine first, so a bad tarball stops the run before
# anything is published.
tarballs=()
for entry in "${packages[@]}"; do
  dir=${entry%% *}
  name=${entry#* }
  (cd "$root/packages/$dir" && pnpm pack --pack-destination "$work" >/dev/null)
  base=${name#@}
  tarball=$work/${base//\//-}-$version.tgz
  [ -f "$tarball" ] || die "pnpm pack wrote no tarball for $name ($tarball)"
  tarballs+=("$tarball")

  printf '\npublish: %s\n' "$name"
  npm pack --dry-run "$tarball"
  printf 'publish: dependencies of %s as packed: ' "$name"
  tar -xOzf "$tarball" package/package.json |
    node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const m=JSON.parse(s);console.log(JSON.stringify({dependencies:m.dependencies??{},devDependencies:m.devDependencies??{}}))})'
  if tar -xOzf "$tarball" package/package.json | grep -q '"workspace:'; then
    die "$name still has a workspace: range in its packed package.json"
  fi
  extracted=$work/extract-$dir
  mkdir -p "$extracted"
  tar -xzf "$tarball" -C "$extracted"
  printf 'publish: contents of %s: ' "$name"
  node "$work/check-package.mjs" "$extracted/package" || die "$name: the tarball is missing files or holds files it should not"
done

if [ "$dry_run" = true ]; then
  printf '\npublish: dry run done, nothing was published\n'
  exit 0
fi

index=0
for entry in "${packages[@]}"; do
  name=${entry#* }
  tarball=${tarballs[$index]}
  index=$((index + 1))
  if npm view "$name@$version" version >/dev/null 2>&1; then
    printf 'publish: %s@%s is already published\n' "$name" "$version"
    continue
  fi
  npm publish "$tarball" --access public --tag "$dist_tag" --provenance=false
done
