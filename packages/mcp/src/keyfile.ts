// SPDX-License-Identifier: Apache-2.0 OR MIT
// The key file (spec/plugins.md P8): read when a call needs it, through
// @starside-io/nightside's decoder (the CLI's own), and wiped when the call
// ends. Nothing of it is kept between calls.

import { constants } from "node:fs";
import { open } from "node:fs/promises";
import process from "node:process";
import { type KeyFile, readKeyFile } from "@starside-io/nightside/open";
import { MESSAGES, NightsideToolError } from "./errors.js";
import { keyConfigured, type Settings } from "./settings.js";

/** The largest key file read, as the CLI's limit. A real one is about 3 KiB. */
const MAX_KEY_FILE = 1 << 20;

const unavailable = (message: string) => new NightsideToolError("unavailable", message);

/** The key file's bytes, refused on unix when group or others can access it, as the CLI refuses it. */
async function readBytes(path: string): Promise<Uint8Array> {
  let file: Awaited<ReturnType<typeof open>>;
  try {
    file = await open(path, constants.O_RDONLY);
  } catch {
    throw unavailable(MESSAGES.keyUnreadable);
  }
  try {
    const stat = await file.stat();
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
      throw unavailable(MESSAGES.keyOpen);
    }
    if (!stat.isFile() || stat.size > MAX_KEY_FILE) {
      throw unavailable(MESSAGES.keyUnreadable);
    }
    const bytes = new Uint8Array(stat.size);
    let at = 0;
    while (at < bytes.length) {
      const { bytesRead } = await file.read(bytes, at, bytes.length - at, at);
      if (bytesRead === 0) {
        break;
      }
      at += bytesRead;
    }
    return bytes.subarray(0, at);
  } catch (e) {
    throw e instanceof NightsideToolError ? e : unavailable(MESSAGES.keyUnreadable);
  } finally {
    await file.close();
  }
}

/**
 * Reads and decodes the key file, runs `work` with it, and wipes every
 * copy when `work` ends, whatever it does.
 */
export async function withKey<T>(s: Settings, work: (key: KeyFile) => Promise<T>): Promise<T> {
  if (s.key === undefined || !keyConfigured(s)) {
    throw unavailable(MESSAGES.noKey);
  }
  const bytes = await readBytes(s.key.path);
  let key: KeyFile;
  try {
    key = await readKeyFile(bytes);
  } catch {
    throw unavailable(MESSAGES.keyUnreadable);
  } finally {
    bytes.fill(0);
  }
  try {
    return await work(key);
  } finally {
    key.wipe();
  }
}

/** Throws `unavailable` unless a key file is configured. Reads nothing. */
export function needKey(s: Settings): void {
  if (!keyConfigured(s)) {
    throw unavailable(MESSAGES.noKey);
  }
}
