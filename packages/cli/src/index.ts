// SPDX-License-Identifier: Apache-2.0 OR MIT
// The platform table and binary lookup behind the `nightside` command, for
// tools that want the binary's path rather than a child process.

export { type BinaryLookup, findBinary, type Resolve } from "./launcher.js";
export {
  findPlatform,
  missingPackageMessage,
  PLATFORMS,
  type Platform,
  unsupportedPlatformMessage,
} from "./platforms.js";
