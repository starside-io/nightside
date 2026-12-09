// SPDX-License-Identifier: Apache-2.0 OR MIT
// Everything <nightside-form> does that is not DOM: reading its attributes,
// its states, the flow getDescriptor, seal, send (spec/carriers/http.md H16)
// and the message for each way it can fail. No DOM access here, so all of
// it runs under `node --test`.

import {
  CarrierError,
  type DescriptorOptions,
  type Drop,
  getDescriptor,
  NightsideError,
  type Sealed,
  type SealOptions,
  type SendOptions,
  type SendResult,
  seal,
  send,
} from "@starside-io/nightside/seal";
import type { Strings } from "./strings.js";
import { IntegrityError } from "./wasm.js";

/** The attributes of the element, checked. */
export interface Config {
  /** The drop URL (H16, decision 32). */
  to: string;
  /** The owner fingerprint, 52 characters, when the page pins one. */
  fingerprint?: string;
  profile: string;
  type: string;
}

export const DEFAULT_PROFILE = "contact";
export const DEFAULT_TYPE = "contact/v1";

/** Every reason the form refuses or fails, by its key in the strings table. */
export type Cause =
  | "toMissing"
  | "toInvalid"
  | "fingerprintInvalid"
  | "wasmInvalid"
  | "messageMissing"
  | "unreachable"
  | "descriptor"
  | "fingerprint"
  | "profile"
  | "type"
  | "onionMissing"
  | "tooLarge"
  | "refused"
  | "busy"
  | "full"
  | "integrity"
  | "failed";

/** Why the form refused or failed, and the drop's error code (H4) when it gave one. */
export class FormFailure extends Error {
  readonly reason: Cause;
  readonly code: string | undefined;

  constructor(reason: Cause, code?: string, options?: { cause?: unknown }) {
    super(code === undefined ? reason : `${reason} (${code})`, options);
    this.name = "FormFailure";
    this.reason = reason;
    this.code = code;
  }
}

const FINGERPRINT = /^[a-z2-7]{52}$/;

/** The attribute values as the element reads them; `null` when absent. */
export interface Attributes {
  to: string | null;
  fingerprint: string | null;
  profile: string | null;
  type: string | null;
}

/**
 * Checks the attributes before anything is fetched: `to` is an `https`
 * URL, or `http` on a `.onion` host, with no user information (H2, H16);
 * `fingerprint`, when present, is 52 characters of lowercase base32
 * (schema decision 11). An empty `profile` or `type` means the default.
 */
export function readConfig(attributes: Attributes): Config | FormFailure {
  const to = attributes.to?.trim() ?? "";
  if (to === "") {
    return new FormFailure("toMissing");
  }
  let url: URL;
  try {
    url = new URL(to);
  } catch {
    return new FormFailure("toInvalid");
  }
  const onion = url.protocol === "http:" && url.hostname.endsWith(".onion");
  if ((url.protocol !== "https:" && !onion) || url.username !== "" || url.password !== "") {
    return new FormFailure("toInvalid");
  }
  const config: Config = {
    to,
    profile: attributes.profile?.trim() || DEFAULT_PROFILE,
    type: attributes.type?.trim() || DEFAULT_TYPE,
  };
  const fingerprint = attributes.fingerprint?.trim() ?? "";
  if (fingerprint !== "") {
    if (!FINGERPRINT.test(fingerprint)) {
      return new FormFailure("fingerprintInvalid");
    }
    config.fingerprint = fingerprint;
  }
  return config;
}

/** The states of the form. */
export type State = "idle" | "working" | "sent" | "failed";

/** What happens to the form. */
export type Event = "submit" | "done" | "fail" | "edit";

const transitions: Record<State, Partial<Record<Event, State>>> = {
  idle: { submit: "working", fail: "failed" },
  working: { done: "sent", fail: "failed" },
  sent: { submit: "working", edit: "idle", fail: "failed" },
  failed: { submit: "working", edit: "idle", fail: "failed" },
};

/** The state after `event`, or `undefined` when `event` is ignored in `state`. */
export function next(state: State, event: Event): State | undefined {
  return transitions[state][event];
}

/** The text shown for a failure. */
export function messageFor(failure: FormFailure, strings: Strings): string {
  return strings[failure.reason].replace("{code}", failure.code ?? "");
}

/** Whether `to` is an onion address: its host ends in `.onion` (spec/carriers/onion.md). */
export function isOnion(to: string): boolean {
  try {
    return new URL(to).hostname.endsWith(".onion");
  } catch {
    return false;
  }
}

/**
 * The address the form sends to (spec/carriers/onion.md, O4, "In a
 * browser"). For an onion `to`: the first address of the descriptor's
 * first `onion` carrier, or a failure when it lists none; never an `http`
 * address. Otherwise `undefined`: `send` takes the first `http` address,
 * as in 0.1.
 */
export function chooseAddress(drop: Drop, config: Config): string | undefined | FormFailure {
  if (!isOnion(config.to)) {
    return undefined;
  }
  const onion = drop.carriers.find((c) => c.kind === "onion");
  return onion === undefined ? new FormFailure("onionMissing") : onion.address;
}

/**
 * Refuses a verified descriptor that does not fit the form: another owner
 * fingerprint than the form's, a profile it does not offer, a type it
 * does not accept, no onion address for an onion `to`. Nothing is sealed
 * for such a drop.
 */
export function checkDrop(drop: Drop, config: Config): FormFailure | undefined {
  if (config.fingerprint !== undefined && drop.fingerprint !== config.fingerprint) {
    return new FormFailure("fingerprint");
  }
  if (!drop.profiles.includes(config.profile)) {
    return new FormFailure("profile");
  }
  if (!drop.accepts.includes(config.type)) {
    return new FormFailure("type");
  }
  const address = chooseAddress(drop, config);
  return address instanceof FormFailure ? address : undefined;
}

/** The calls the form makes, as in @starside-io/nightside/seal. Tests pass fakes. */
export interface Calls {
  getDescriptor(where: string, options: DescriptorOptions): Promise<Drop>;
  seal(drop: Drop, options: SealOptions): Promise<Sealed>;
  send(drop: Drop, sealed: Sealed, options: SendOptions): Promise<SendResult>;
}

const realCalls: Calls = { getDescriptor, seal, send };

/** What the sender typed. */
export interface Input {
  message: string;
  /** The sender details field; sealed as the manifest `from` only when not blank. */
  from?: string;
  files: readonly Blob[];
}

/** UTF-8 length of `text`, without copying it (a lone surrogate counts as U+FFFD). */
export function utf8Length(text: string): number {
  let length = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit < 0x80) {
      length += 1;
    } else if (unit < 0x800) {
      length += 2;
    } else if (
      unit >= 0xd800 &&
      unit <= 0xdbff &&
      i + 1 < text.length &&
      (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00
    ) {
      length += 4;
      i++;
    } else {
      length += 3;
    }
  }
  return length;
}

/**
 * The largest envelope the address the form sends to takes, by
 * spec/schema.md, "Compact cap": the smaller of `limits.compact` and that
 * carrier's `max`, when it has one. The address is `address` when given,
 * else the one `send` uses when given none (the descriptor's first `http`
 * address).
 */
export function compactCap(drop: Drop, address?: string): number {
  const carrier =
    address === undefined
      ? drop.carriers.find((c) => c.kind === "http")
      : drop.carriers.find((c) => c.address === address);
  const max = carrier?.max;
  return max === undefined ? drop.limits.compact : Math.min(drop.limits.compact, max);
}

/**
 * Refuses, before anything is sealed, input whose plaintext alone (the
 * message's UTF-8 bytes and the files' sizes) is already over
 * `compactCap`: the sealed envelope can only be larger. A cheap early check only;
 * `send` still checks the exact envelope before it posts anything.
 */
export function checkSize(input: Input, drop: Drop, address?: string): FormFailure | undefined {
  let size = utf8Length(input.message);
  for (const file of input.files) {
    size += file.size;
  }
  return size > compactCap(drop, address) ? new FormFailure("tooLarge") : undefined;
}

/** The form tried to reach an origin H16 does not allow. Never expected. */
class OriginRefused extends Error {}

function originOf(address: string): string | undefined {
  try {
    return new URL(address).origin;
  } catch {
    return undefined;
  }
}

/**
 * A fetch that refuses every origin not in `allowed` (H16, "Nothing kept,
 * nothing else contacted") and records whether the network failed.
 */
function guardedFetch(base: () => typeof fetch, allowed: ReadonlySet<string>) {
  const track = { threw: false };
  const guarded = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const origin = originOf(url);
    if (origin === undefined || !allowed.has(origin)) {
      throw new OriginRefused(`refused a request to ${origin ?? "an invalid URL"}`);
    }
    try {
      return await base()(input, init);
    } catch (e) {
      track.threw = true;
      throw e;
    }
  };
  return { fetch: guarded as typeof fetch, track };
}

/** The stable code of an error @starside-io/nightside threw from WebAssembly, if it is one. */
function codeOf(e: unknown): string | undefined {
  return e instanceof NightsideError ? e.code : undefined;
}

/**
 * Maps an error of the descriptor step (`stage` "descriptor"), the seal
 * step or the send step to a failure. Errors from WebAssembly are told
 * apart by their stable code only (a NightsideError): `fingerprint-mismatch`
 * (the descriptor's fingerprint is not the one the form expects) and
 * `over-compact-cap` (an envelope `send` refused before sending).
 */
export function classify(
  e: unknown,
  stage: "descriptor" | "seal" | "send",
  networkFailed: boolean,
): FormFailure {
  if (e instanceof FormFailure) {
    return e;
  }
  if (e instanceof IntegrityError) {
    return new FormFailure("integrity", undefined, { cause: e });
  }
  if (networkFailed) {
    return new FormFailure("unreachable", undefined, { cause: e });
  }
  if (e instanceof CarrierError) {
    if (e.status === 429) {
      return new FormFailure("busy", e.code, { cause: e });
    }
    if (e.status === 503) {
      return new FormFailure("full", e.code, { cause: e });
    }
    if (stage === "descriptor") {
      return new FormFailure("descriptor", e.code, { cause: e });
    }
    if (e.status === 413) {
      return new FormFailure("tooLarge", e.code, { cause: e });
    }
    return new FormFailure("refused", e.code ?? String(e.status), { cause: e });
  }
  const code = codeOf(e);
  if (stage === "descriptor" && !(e instanceof OriginRefused)) {
    return new FormFailure(
      code === "fingerprint-mismatch" ? "fingerprint" : "descriptor",
      undefined,
      { cause: e },
    );
  }
  if (stage === "seal" && code === "fingerprint-mismatch") {
    return new FormFailure("fingerprint", undefined, { cause: e });
  }
  if (stage === "send" && code === "over-compact-cap") {
    return new FormFailure("tooLarge", undefined, { cause: e });
  }
  return new FormFailure("failed", undefined, { cause: e });
}

/**
 * The flow of one form: the verified descriptor, fetched once and kept
 * until a failure, then seal and send. Holds no plaintext between calls.
 */
export class Sender {
  readonly config: Config;
  readonly #calls: Calls;
  readonly #fetch: () => typeof fetch;
  #drop: Promise<Drop> | undefined;

  constructor(config: Config, calls: Calls = realCalls, fetchImpl?: typeof fetch) {
    this.config = config;
    this.#calls = calls;
    this.#fetch = () => fetchImpl ?? globalThis.fetch;
  }

  /**
   * The drop's descriptor, fetched from the origin of `to` and verified
   * (both owner signatures, and the form's fingerprint when it has one),
   * then checked against the form's profile and type. Fetched once; a
   * failure is forgotten, so the next call fetches again.
   */
  descriptor(): Promise<Drop> {
    if (this.#drop === undefined) {
      const pending = this.#fetchDescriptor();
      this.#drop = pending;
      pending.catch(() => {
        if (this.#drop === pending) {
          this.#drop = undefined;
        }
      });
    }
    return this.#drop;
  }

  async #fetchDescriptor(): Promise<Drop> {
    const { config } = this;
    const allowed = new Set([originOf(config.to) ?? ""]);
    const { fetch, track } = guardedFetch(this.#fetch, allowed);
    let drop: Drop;
    try {
      const options: DescriptorOptions = { fetch };
      if (config.fingerprint !== undefined) {
        options.fingerprint = config.fingerprint;
      }
      drop = await this.#calls.getDescriptor(config.to, options);
    } catch (e) {
      throw classify(e, "descriptor", track.threw);
    }
    const refused = checkDrop(drop, config);
    if (refused !== undefined) {
      throw refused;
    }
    return drop;
  }

  /**
   * Seals what the sender typed to the drop and sends it. Resolves once the
   * drop answered 2xx; rejects with a FormFailure. A failure forgets the
   * descriptor, so the next try fetches it again.
   */
  async submit(input: Input): Promise<void> {
    if (input.message.trim() === "") {
      throw new FormFailure("messageMissing");
    }
    try {
      await this.#submit(input);
    } catch (e) {
      this.#drop = undefined;
      throw e;
    }
  }

  async #submit(input: Input): Promise<void> {
    const { config } = this;
    const drop = await this.descriptor();
    const address = chooseAddress(drop, config);
    if (address instanceof FormFailure) {
      throw address;
    }
    const tooLarge = checkSize(input, drop, address);
    if (tooLarge !== undefined) {
      throw tooLarge;
    }
    let sealed: Sealed;
    try {
      const options: SealOptions = {
        message: input.message,
        files: input.files,
        type: config.type,
        profile: config.profile,
      };
      if (config.fingerprint !== undefined) {
        options.fingerprint = config.fingerprint;
      }
      // Sender details only if typed (spec/schema.md, manifest key 2).
      if (input.from !== undefined && input.from.trim() !== "") {
        options.from = input.from;
      }
      sealed = await this.#calls.seal(drop, options);
    } catch (e) {
      throw classify(e, "seal", false);
    }
    const allowed = new Set([config.to, ...drop.addresses].map((a) => originOf(a) ?? ""));
    const { fetch, track } = guardedFetch(this.#fetch, allowed);
    // An onion `to` sends to the onion address only (O4); otherwise `send`
    // picks the first `http` address, as in 0.1.
    const options: SendOptions = address === undefined ? { fetch } : { fetch, address };
    try {
      await this.#calls.send(drop, sealed, options);
    } catch (e) {
      throw classify(e, "send", track.threw);
    } finally {
      sealed.envelope.fill(0);
    }
  }
}
