// SPDX-License-Identifier: Apache-2.0 OR MIT
// The settings of spec/plugins.md P7, checked and with their defaults, for
// the server and the bridge alike. Where the key file, the drop and the
// messages folder are is fixed here, at start, and never by a tool.

import { lstatSync, readFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import process from "node:process";
import type { Processor } from "./processors.js";

/** The needs-ok tools an owner can list (P15, rule 5). */
export type Enable = "ack" | "reply";

/** The settings of P7, as an owner's program gives them to `serve` or `nightsideTools`. */
export interface Config {
  /** The key file of `nightside init`. Default: `$XDG_CONFIG_HOME/nightside/key.cbor`, else `$HOME/.config/nightside/key.cbor`. */
  key?: string;
  /** The owner's drop: a drop URL, a key address, a name address (with `doh`) or a descriptor file. */
  at?: string;
  /** The DNS over HTTPS server for a name address, an `https` URL. */
  doh?: string;
  /** The messages folder. Default: `$XDG_STATE_HOME/nightside/messages`, else `$HOME/.local/state/nightside/messages`. */
  dir?: string;
  /** Profiles whose sender data tools show besides the default set (only `tip` has a meaning). */
  allowProfiles?: string[];
  /** The needs-ok tools to list: `ack`, `reply`. */
  enable?: Enable[];
  /** The owner's own processors, run in this order on each message `nightside.collect` stores (P2, P3). */
  processors?: Processor[];
  /** Each processor run's time limit, in milliseconds. Default 30,000 (P3). */
  processorTimeout?: number;
  /** For tests only, as the CLI's switch: plain `http` to an `https` address on a loopback host. */
  insecurePlainHttpLoopback?: boolean;
}

/** What `--at` names, told apart as `nightside inbox` tells them apart. */
export type Source =
  | { kind: "url" | "key" | "name"; text: string; onion: boolean }
  | { kind: "file"; bytes: Uint8Array | undefined };

/** The checked settings every tool reads. */
export interface Settings {
  /** The key file path, and whether it was given (else it is the default). */
  key: { path: string; given: boolean } | undefined;
  /** `--at` as given, for `nightside.status`. */
  atText: string | undefined;
  at: Source | undefined;
  doh: string | undefined;
  dir: string | undefined;
  allowProfiles: readonly string[];
  enable: readonly Enable[];
  processors: readonly Processor[];
  processorTimeout: number;
  plain: boolean;
}

/** A setting that cannot be used: the binary ends with status 2, the bridge throws. */
export class SettingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SettingError";
  }
}

/** The profiles a descriptor can offer (spec/schema.md), in this order for `nightside.status`. */
export const PROFILES = ["tip", "secret", "contact", "file", "report", "hook", "agent"] as const;

/** The profile not shown unless the owner allows it (P15, rule 3). */
export const HIDDEN_BY_DEFAULT = "tip";

const PROFILE_NAME = /^[a-z][a-z0-9-]{0,31}$/;
const PROCESSOR_NAME = /^[a-z0-9._-]{1,64}$/;

/** The host of an http or https URL, lowercased, or undefined. */
function hostOf(text: string): string | undefined {
  try {
    return new URL(text).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

const isOnion = (host: string | undefined) => host !== undefined && /\.onion\.?$/.test(host);

function source(at: string): Source {
  if (at === "") {
    throw new SettingError("--at is empty");
  }
  if (at.slice(0, 4).toLowerCase() === "ns1:") {
    const host = at.slice(at.lastIndexOf("@") + 1).toLowerCase();
    return { kind: "key", text: at, onion: isOnion(host) };
  }
  if (!at.includes("/") && at.split("@").length === 2) {
    return { kind: "name", text: at, onion: false };
  }
  if (at.startsWith("http://")) {
    const host = hostOf(at);
    if (!isOnion(host)) {
      throw new SettingError("--at must be an https URL; plain http is only for onion addresses");
    }
    return { kind: "url", text: at, onion: true };
  }
  if (at.startsWith("https://")) {
    const host = hostOf(at);
    if (host === undefined) {
      throw new SettingError("--at is not a URL");
    }
    return { kind: "url", text: at, onion: isOnion(host) };
  }
  // A descriptor file: public data, read once here so that no tool reads a
  // file outside the messages folder but the key file (P15, rule 8).
  let bytes: Uint8Array | undefined;
  try {
    bytes = new Uint8Array(readFileSync(resolve(at)));
  } catch {
    bytes = undefined;
  }
  return { kind: "file", bytes };
}

/** A directory under an absolute environment variable, else under HOME. */
function underHome(variable: string, home: string[], tail: string[]): string | undefined {
  const env = process.env;
  const base = env[variable];
  if (base !== undefined && isAbsolute(base)) {
    return join(base, ...tail);
  }
  const h = env.HOME;
  return h !== undefined && h !== "" ? join(h, ...home, ...tail) : undefined;
}

function checkProcessors(processors: unknown): Processor[] {
  if (processors === undefined) {
    return [];
  }
  if (!Array.isArray(processors)) {
    throw new SettingError("processors must be an array");
  }
  const names = new Set<string>();
  for (const p of processors as unknown[]) {
    const name = (p as { name?: unknown } | null)?.name;
    if (
      typeof name !== "string" ||
      !PROCESSOR_NAME.test(name) ||
      typeof (p as { run?: unknown }).run !== "function"
    ) {
      throw new SettingError(
        "each processor is { name, run }, its name 1 to 64 characters of a-z, 0-9, '.', '_' and '-'",
      );
    }
    // `agent` is the name nightside.label keeps its result under (P10).
    if (name === "agent" || names.has(name)) {
      throw new SettingError("processor names are unique, and none is named agent");
    }
    names.add(name);
  }
  return [...(processors as Processor[])];
}

/** Checks `config` and applies the defaults of P7. Throws a SettingError. */
export function settings(config: Config = {}): Settings {
  const { at, doh, key, dir } = config;
  for (const [name, value] of Object.entries({ at, doh, key, dir })) {
    if (value !== undefined && (typeof value !== "string" || value === "")) {
      throw new SettingError(`--${name} needs a value`);
    }
  }
  if (doh !== undefined && !doh.startsWith("https://")) {
    throw new SettingError("--doh must be an https URL");
  }
  const allowProfiles = [...new Set(config.allowProfiles ?? [])];
  if (!allowProfiles.every((p) => typeof p === "string" && PROFILE_NAME.test(p))) {
    throw new SettingError("--allow-profile takes a profile name");
  }
  const enable = [...new Set(config.enable ?? [])];
  if (!enable.every((t) => t === "ack" || t === "reply")) {
    throw new SettingError("--enable takes ack or reply");
  }
  const timeout = config.processorTimeout ?? 30_000;
  if (!Number.isSafeInteger(timeout) || timeout < 1) {
    throw new SettingError("processorTimeout is a positive integer of milliseconds");
  }
  const keyPath =
    key !== undefined
      ? { path: resolve(key), given: true }
      : (() => {
          const path = underHome("XDG_CONFIG_HOME", [".config"], ["nightside", "key.cbor"]);
          return path === undefined ? undefined : { path, given: false };
        })();
  return {
    key: keyPath,
    atText: at,
    at: at === undefined ? undefined : source(at),
    doh,
    dir:
      dir !== undefined
        ? resolve(dir)
        : underHome("XDG_STATE_HOME", [".local", "state"], ["nightside", "messages"]),
    allowProfiles,
    enable: (["ack", "reply"] as const).filter((t) => enable.includes(t)),
    processors: checkProcessors(config.processors),
    processorTimeout: timeout,
    plain: config.insecurePlainHttpLoopback === true,
  };
}

/** Whether a key file is configured: given, or the default one exists. */
export function keyConfigured(s: Settings): boolean {
  if (s.key === undefined) {
    return false;
  }
  if (s.key.given) {
    return true;
  }
  try {
    lstatSync(s.key.path);
    return true;
  } catch {
    return false;
  }
}

/** Whether tools show sender data of `profile` (P15, rule 3). Unknown is not shown. */
export function shown(s: Settings, profile: string | null): boolean {
  return profile !== null && (profile !== HIDDEN_BY_DEFAULT || s.allowProfiles.includes(profile));
}
