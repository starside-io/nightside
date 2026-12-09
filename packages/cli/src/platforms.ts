// SPDX-License-Identifier: Apache-2.0 OR MIT
// The platforms the nightside binary ships for, and the npm package that
// carries each one. packaging/npm/build-platform-packages.mjs builds the
// platform packages from this same table, so the launcher and the published
// packages cannot disagree.

/** One prebuilt binary: where it runs, and which package carries it. */
export interface Platform {
  /** `process.platform` it runs on, also the package's `os` field. */
  readonly os: "darwin" | "linux" | "win32";
  /** `process.arch` it runs on, also the package's `cpu` field. */
  readonly cpu: "arm64" | "x64";
  /** The Rust target triple the release archive was built for. */
  readonly target: string;
  /** The npm package that carries the binary. */
  readonly packageName: string;
  /** The binary's file name inside that package's `bin/` folder. */
  readonly binary: "nightside" | "nightside.exe";
}

function platform(os: Platform["os"], cpu: Platform["cpu"], target: string): Readonly<Platform> {
  return Object.freeze({
    os,
    cpu,
    target,
    packageName: `@starside-io/nightside-cli-${os}-${cpu}`,
    binary: os === "win32" ? "nightside.exe" : "nightside",
  });
}

/**
 * Every supported platform. The Linux binaries are static (musl), so they
 * run on glibc and musl systems alike and the packages carry no `libc`
 * field.
 */
export const PLATFORMS: readonly Platform[] = Object.freeze([
  platform("darwin", "arm64", "aarch64-apple-darwin"),
  platform("darwin", "x64", "x86_64-apple-darwin"),
  platform("linux", "arm64", "aarch64-unknown-linux-musl"),
  platform("linux", "x64", "x86_64-unknown-linux-musl"),
  platform("win32", "arm64", "aarch64-pc-windows-msvc"),
  platform("win32", "x64", "x86_64-pc-windows-msvc"),
]);

/** The platform entry for `os` and `cpu`, or `undefined` when none ships. */
export function findPlatform(os: string, cpu: string): Platform | undefined {
  return PLATFORMS.find((p) => p.os === os && p.cpu === cpu);
}

/** The one-line error printed when no binary ships for `os` and `cpu`. */
export function unsupportedPlatformMessage(os: string, cpu: string): string {
  const supported = PLATFORMS.map((p) => `${p.os}-${p.cpu}`).join(", ");
  return (
    `nightside: no prebuilt binary for ${os}-${cpu}. ` +
    `Supported platforms: ${supported}. ` +
    "Elsewhere, build it from source with: cargo install nightside-cli"
  );
}

/** The one-line error printed when the matching platform package is absent. */
export function missingPackageMessage(entry: Platform): string {
  return (
    `nightside: the package ${entry.packageName} for ${entry.os}-${entry.cpu} is not installed. ` +
    "It is an optional dependency of @starside-io/nightside-cli: reinstall without --omit=optional or --no-optional."
  );
}
