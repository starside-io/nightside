#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Builds the npm packages of one release from its binaries: one package per
// platform (@starside-io/nightside-cli-darwin-arm64 and so on) holding the binary, and
// the @starside-io/nightside-cli wrapper with those packages as exact optional
// dependencies. Nothing here touches the network; publishing is a separate
// step (the npm job of .github/workflows/release.yml).
//
//   node packaging/npm/build-platform-packages.mjs \
//     --version 0.1.0 --binaries DIR --out DIR
//
// DIR for --binaries holds the extracted release archives, so each binary is
// at DIR/nightside-cli-<target>/nightside (nightside.exe on Windows). The
// .tar.gz archives extract to that folder; the .zip archives are flat and
// are extracted into it (release.yml does both). The
// platform table comes from packages/cli/dist/platforms.js, so run
// `pnpm --filter @starside-io/nightside-cli build` first. Prints the package
// directories in publish order: platform packages first, the wrapper last.
//
// The repository's packages/cli stays private at version 0.0.0; only the
// copy written here is made public and versioned. No dependencies.

import { chmod, copyFile, cp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { argv, exit, stderr, stdout } from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WRAPPER = join(ROOT, "packages/cli");
const LICENSES = ["LICENSE-APACHE", "LICENSE-MIT"];
// The binary embeds the EFF large wordlist (CC BY 4.0), so its attribution
// in nightside-cli's NOTICE goes into every package, as in the archives.
const NOTICE = join(ROOT, "crates/nightside-cli/NOTICE");
const VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const REPOSITORY = {
  type: "git",
  url: "git+https://github.com/starside-io/nightside.git",
  directory: "packages/cli",
};

/** The platform table of the launcher, from the built @starside-io/nightside-cli. */
export async function loadPlatforms() {
  const built = join(WRAPPER, "dist/platforms.js");
  try {
    await stat(built);
  } catch {
    throw new Error(`${built} is missing: run pnpm --filter @starside-io/nightside-cli build first`);
  }
  const { PLATFORMS } = await import(pathToFileURL(built).href);
  return PLATFORMS;
}

function checkVersion(version) {
  if (!VERSION.test(version)) {
    throw new Error(`not a release version: ${version}`);
  }
}

async function writeJson(path, value) {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

async function copyLicenses(to) {
  for (const name of LICENSES) {
    await copyFile(join(ROOT, name), join(to, name));
  }
  await copyFile(NOTICE, join(to, "NOTICE"));
}

/**
 * Writes the package for one platform into outDir/cli-<os>-<cpu> and
 * returns that directory. `binary` is the path of the built binary.
 */
export async function buildPlatformPackage({ platform, binary, version, outDir }) {
  checkVersion(version);
  const dir = join(outDir, `cli-${platform.os}-${platform.cpu}`);
  await rm(dir, { recursive: true, force: true });
  await mkdir(join(dir, "bin"), { recursive: true });
  const target = join(dir, "bin", platform.binary);
  await copyFile(binary, target);
  await chmod(target, 0o755);
  await copyLicenses(dir);
  await writeFile(
    join(dir, "README.md"),
    `# ${platform.packageName}\n\n` +
      `The \`nightside\` binary for ${platform.os}-${platform.cpu} (${platform.target}), ` +
      "built from the same release tag as every other channel. Install " +
      "[@starside-io/nightside-cli](https://www.npmjs.com/package/@starside-io/nightside-cli) instead: it " +
      "depends on this package on this platform only, and runs the binary.\n",
  );
  // No "bin" here: the wrapper owns the `nightside` command. No scripts.
  await writeJson(join(dir, "package.json"), {
    name: platform.packageName,
    version,
    description: `The nightside binary for ${platform.os}-${platform.cpu}, used by @starside-io/nightside-cli.`,
    license: "Apache-2.0 OR MIT",
    repository: REPOSITORY,
    homepage: "https://github.com/starside-io/nightside",
    os: [platform.os],
    cpu: [platform.cpu],
    files: ["bin", ...LICENSES, "NOTICE", "README.md"],
    publishConfig: { access: "public", provenance: true },
  });
  return dir;
}

/**
 * Writes the publishable copy of @starside-io/nightside-cli into outDir/cli and returns
 * that directory: not private, at `version`, with every platform in
 * `platforms` as an exact optional dependency.
 */
export async function buildWrapperPackage({ version, platforms, outDir }) {
  checkVersion(version);
  const dir = join(outDir, "cli");
  await rm(dir, { recursive: true, force: true });
  await mkdir(dir, { recursive: true });
  const manifest = JSON.parse(await readFile(join(WRAPPER, "package.json"), "utf8"));
  await cp(join(WRAPPER, "dist"), join(dir, "dist"), { recursive: true });
  await copyFile(join(WRAPPER, "README.md"), join(dir, "README.md"));
  await copyLicenses(dir);

  delete manifest.private;
  delete manifest.scripts;
  if (!manifest.files.includes("NOTICE")) {
    manifest.files = [...manifest.files, "NOTICE"];
  }
  delete manifest.devDependencies;
  manifest.version = version;
  manifest.optionalDependencies = Object.fromEntries(
    platforms.map((platform) => [platform.packageName, version]),
  );
  await writeJson(join(dir, "package.json"), manifest);
  return dir;
}

function options(args) {
  const out = {};
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i];
    const value = args[i + 1];
    if (!["--version", "--binaries", "--out"].includes(key) || value === undefined) {
      throw new Error(`usage: build-platform-packages.mjs --version X --binaries DIR --out DIR`);
    }
    out[key.slice(2)] = value;
  }
  for (const key of ["version", "binaries", "out"]) {
    if (out[key] === undefined) {
      throw new Error(`missing --${key}`);
    }
  }
  return out;
}

async function main() {
  const { version, binaries, out } = options(argv.slice(2));
  const platforms = await loadPlatforms();
  const outDir = resolve(out);
  const dirs = [];
  for (const platform of platforms) {
    const binary = join(resolve(binaries), `nightside-cli-${platform.target}`, platform.binary);
    try {
      await stat(binary);
    } catch {
      throw new Error(`missing binary for ${platform.os}-${platform.cpu}: ${binary}`);
    }
    dirs.push(await buildPlatformPackage({ platform, binary, version, outDir }));
  }
  dirs.push(await buildWrapperPackage({ version, platforms, outDir }));
  stdout.write(`${dirs.join("\n")}\n`);
}

if (resolve(argv[1] ?? "") === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    stderr.write(`build-platform-packages: ${error.message}\n`);
    exit(1);
  });
}
