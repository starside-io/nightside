// SPDX-License-Identifier: Apache-2.0 OR MIT
// The arguments and environment of the `nightside-mcp` binary (spec/plugins.md
// P7). An argument wins over the environment variable of the same setting.

import { type Config, type Enable, SettingError } from "./settings.js";

const VALUES = {
  "--key": "NIGHTSIDE_KEY",
  "--at": "NIGHTSIDE_AT",
  "--doh": "NIGHTSIDE_DOH",
  "--dir": "NIGHTSIDE_DIR",
} as const;
const LISTS = {
  "--allow-profile": "NIGHTSIDE_ALLOW_PROFILE",
  "--enable": "NIGHTSIDE_ENABLE",
} as const;
const PLAIN = "--insecure-plain-http-loopback";

type Value = keyof typeof VALUES;
type List = keyof typeof LISTS;

const isValue = (a: string): a is Value => Object.hasOwn(VALUES, a);
const isList = (a: string): a is List => Object.hasOwn(LISTS, a);

/** The settings the binary starts with. Throws a SettingError naming the argument. */
export function parseArgs(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): Config {
  const values = new Map<Value, string>();
  const lists = new Map<List, string[]>();
  let plain = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === PLAIN) {
      plain = true;
      continue;
    }
    if (!isValue(a) && !isList(a)) {
      throw new SettingError(
        "unknown argument (the arguments are --key, --at, --doh, --dir, --allow-profile, --enable and --insecure-plain-http-loopback)",
      );
    }
    const value = argv[i + 1];
    if (value === undefined || value === "" || value.startsWith("--")) {
      throw new SettingError(`${a} needs a value`);
    }
    i++;
    if (isValue(a)) {
      if (values.has(a)) {
        throw new SettingError(`${a} is given twice`);
      }
      values.set(a, value);
    } else {
      lists.set(a, [...(lists.get(a) ?? []), value]);
    }
  }
  const value = (a: Value) => {
    const fromEnv = env[VALUES[a]];
    return values.get(a) ?? (fromEnv === "" ? undefined : fromEnv);
  };
  const list = (a: List) => {
    const fromEnv = env[LISTS[a]];
    return (
      lists.get(a) ??
      (fromEnv === undefined || fromEnv === ""
        ? undefined
        : fromEnv.split(",").map((v) => v.trim()))
    );
  };
  const config: Config = {};
  const key = value("--key");
  const at = value("--at");
  const doh = value("--doh");
  const dir = value("--dir");
  const allow = list("--allow-profile");
  const enable = list("--enable");
  if (key !== undefined) {
    config.key = key;
  }
  if (at !== undefined) {
    config.at = at;
  }
  if (doh !== undefined) {
    config.doh = doh;
  }
  if (dir !== undefined) {
    config.dir = dir;
  }
  if (allow !== undefined) {
    config.allowProfiles = allow;
  }
  if (enable !== undefined) {
    config.enable = enable as Enable[];
  }
  if (plain) {
    config.insecurePlainHttpLoopback = true;
  }
  return config;
}
