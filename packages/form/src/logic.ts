// SPDX-License-Identifier: Apache-2.0 OR MIT
// Everything <nightside-form> does that is not DOM: reading its attributes,
// its states, the flow getDescriptor, seal, send (spec/carriers/http.md H16),
// the upload of a message over the compact cap (H23, H31), the receipt
// phrase it hands back once the drop has the message (H35), the key and
// name addresses of spec/discovery.md, and the message for each way it can
// fail. No DOM access here, so all of it runs under `node --test`.

import type { resolve } from "@starside-io/nightside/discovery";
import {
  CarrierError,
  type DescriptorOptions,
  type Drop,
  dropAddresses,
  getDescriptor,
  NightsideError,
  type ReceiptPhrase,
  type Sealed,
  type SealOptions,
  SendError,
  type SendOptions,
  type SendResult,
  seal,
  send,
} from "@starside-io/nightside/seal";
import type {
  createUploads,
  RetryOptions,
  SealStream,
  sealStream,
  Upload,
  UploadProgress,
} from "@starside-io/nightside/upload";
import type { Strings } from "./strings.js";
import { IntegrityError, loadDiscovery } from "./wasm.js";

/**
 * The three forms of a drop address (spec/discovery.md D1): a drop URL, a
 * key address `ns1:{fingerprint}@{host}`, or a name address
 * `{local}@{domain}`, told apart by their first characters.
 */
export type AddressKind = "url" | "key" | "name";

/** Where a form or a receipt check goes, checked. */
export interface Target {
  /** The address as the page gave it, trimmed. */
  to: string;
  /** Which of the three forms `to` is. */
  address: AddressKind;
  /** The owner fingerprint, 52 characters, when the page pins one. */
  fingerprint?: string;
  /** The DNS over HTTPS server, an https URL, used for a name address only. */
  doh?: string;
}

/** The attributes of the element, checked. */
export interface Config extends Target {
  profile: string;
  type: string;
  /** False when the page turned receipts off (`receipt="off"`); absent for the library default. */
  receipt?: false;
}

export const DEFAULT_PROFILE = "contact";
export const DEFAULT_TYPE = "contact/v1";

/** Every reason the form refuses or fails, by its key in the strings table. */
export type Cause =
  | "toMissing"
  | "toInvalid"
  | "fingerprintInvalid"
  | "wasmInvalid"
  | "dohMissing"
  | "dohInvalid"
  | "receiptInvalid"
  | "messageMissing"
  | "unreachable"
  | "descriptor"
  | "fingerprint"
  | "fingerprintPair"
  | "lookup"
  | "record"
  | "profile"
  | "type"
  | "onionMissing"
  | "tooLarge"
  | "overMessageCap"
  | "interrupted"
  | "cancelled"
  | "conflict"
  | "refused"
  | "busy"
  | "full"
  | "integrity"
  | "failed"
  | "wordsMissing"
  | "wordsInvalid"
  | "checkIntegrity"
  | "replyInvalid";

/**
 * Two owner fingerprints that differ (spec/discovery.md D3 step 4, D6): the
 * one the page or the address expects, and the one found. Both are public.
 */
export interface FingerprintPair {
  expected: string;
  found: string;
}

/** Why the form refused or failed, and the drop's error code (H4) when it gave one. */
export class FormFailure extends Error {
  readonly reason: Cause;
  readonly code: string | undefined;
  /** For `fingerprintPair`: both fingerprints, to show side by side. */
  readonly pair: FingerprintPair | undefined;

  constructor(reason: Cause, code?: string, options?: { cause?: unknown; pair?: FingerprintPair }) {
    super(code === undefined ? reason : `${reason} (${code})`, options);
    this.name = "FormFailure";
    this.reason = reason;
    this.code = code;
    this.pair = options?.pair;
  }
}

const FINGERPRINT = /^[a-z2-7]{52}$/;

/** The attribute values as the element reads them; `null` or absent when not set. */
export interface Attributes {
  to: string | null;
  fingerprint: string | null;
  profile?: string | null;
  type?: string | null;
  doh?: string | null;
  receipt?: string | null;
}

/**
 * Which form of D1 `to` is, by its first characters: `https://` or
 * `http://` a drop URL, `ns1:` a key address (ASCII case folded, D2),
 * anything else with exactly one `@` a name address; `undefined` for
 * anything else. The grammar of a key or name address is checked later,
 * by the discovery module, before anything is fetched.
 */
export function addressKind(to: string): AddressKind | undefined {
  if (/^https?:\/\//i.test(to)) {
    return "url";
  }
  if (/^ns1:/i.test(to)) {
    return "key";
  }
  return to.split("@").length === 2 ? "name" : undefined;
}

/**
 * Checks the address attributes before anything is fetched: `to` is a drop
 * URL (`https`, or `http` on a `.onion` host, with no user information:
 * H2, H16), a key address or a name address (spec/discovery.md D1);
 * `fingerprint`, when present, is 52 characters of lowercase base32
 * (schema decision 11); `doh`, when present, is an `https` URL. A name
 * address without `doh` is refused here, before any request: there is no
 * default DNS over HTTPS server (D5, decision 7).
 */
export function readTarget(attributes: Attributes): Target | FormFailure {
  const to = attributes.to?.trim() ?? "";
  if (to === "") {
    return new FormFailure("toMissing");
  }
  const address = addressKind(to);
  if (address === undefined) {
    return new FormFailure("toInvalid");
  }
  if (address === "url") {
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
  }
  const target: Target = { to, address };
  const fingerprint = attributes.fingerprint?.trim() ?? "";
  if (fingerprint !== "") {
    if (!FINGERPRINT.test(fingerprint)) {
      return new FormFailure("fingerprintInvalid");
    }
    target.fingerprint = fingerprint;
  }
  const doh = attributes.doh?.trim() ?? "";
  if (doh !== "") {
    let url: URL | undefined;
    try {
      url = new URL(doh);
    } catch {
      url = undefined;
    }
    if (url?.protocol !== "https:" || url.username !== "" || url.password !== "") {
      return new FormFailure("dohInvalid");
    }
    target.doh = url.href;
  }
  if (address === "name" && target.doh === undefined) {
    return new FormFailure("dohMissing");
  }
  return target;
}

/**
 * Checks the attributes before anything is fetched: the address ones as
 * `readTarget`; an empty `profile` or `type` means the default; `receipt`
 * is absent, empty, or `off` (no receipt, whatever the profile).
 */
export function readConfig(attributes: Attributes): Config | FormFailure {
  const target = readTarget(attributes);
  if (target instanceof FormFailure) {
    return target;
  }
  const receipt = attributes.receipt?.trim().toLowerCase() ?? "";
  if (receipt !== "" && receipt !== "off") {
    return new FormFailure("receiptInvalid");
  }
  const config: Config = {
    ...target,
    profile: attributes.profile?.trim() || DEFAULT_PROFILE,
    type: attributes.type?.trim() || DEFAULT_TYPE,
  };
  if (receipt === "off") {
    config.receipt = false;
  }
  return config;
}

/** The states of the form. */
export type State = "idle" | "working" | "sent" | "failed";

/** What happens to the form. `resume` continues an interrupted upload. */
export type Event = "submit" | "resume" | "done" | "fail" | "edit";

const transitions: Record<State, Partial<Record<Event, State>>> = {
  idle: { submit: "working", fail: "failed" },
  working: { done: "sent", fail: "failed" },
  sent: { submit: "working", edit: "idle", fail: "failed" },
  failed: { submit: "working", resume: "working", edit: "idle", fail: "failed" },
};

/** The state after `event`, or `undefined` when `event` is ignored in `state`. */
export function next(state: State, event: Event): State | undefined {
  return transitions[state][event];
}

/** The text shown for a failure. */
export function messageFor(failure: FormFailure, strings: Strings): string {
  return strings[failure.reason]
    .replace("{code}", failure.code ?? "")
    .replace("{expected}", failure.pair?.expected ?? "")
    .replace("{found}", failure.pair?.found ?? "");
}

/** How far an upload has gone, in bytes of the message's compact envelope. */
export interface Progress {
  sent: number;
  total: number;
}

/** Whole percent of `progress`, from 0 to 100; 100 only once everything is sent. */
export function percent(progress: Progress): number {
  if (progress.total <= 0 || progress.sent >= progress.total) {
    return progress.total <= 0 ? 0 : 100;
  }
  return Math.min(99, Math.floor((progress.sent * 100) / progress.total));
}

/** The text shown while uploading. */
export function progressText(progress: Progress, strings: Strings): string {
  return strings.uploading.replace("{percent}", String(percent(progress)));
}

/**
 * Whether `to` is an onion address: its host ends in `.onion`, with or
 * without a final dot (spec/carriers/onion.md). The same test as `send`
 * makes on its `to`, which @starside-io/nightside does not export; a test
 * checks that both agree.
 */
export function isOnion(to: string): boolean {
  try {
    return /\.onion\.?$/.test(new URL(to).hostname);
  } catch {
    return false;
  }
}

/**
 * How long one request of the form may take before that address counts as
 * failed, in ms: 300,000 through an onion address (spec/carriers/onion.md,
 * O5), 120,000 otherwise, so a hung address never holds the form.
 */
export function requestTimeout(to: string): number {
  return isOnion(to) ? 300_000 : 120_000;
}

/**
 * The kind of carrier `send` posts to for this form (spec/carriers/onion.md,
 * O4, "In a browser"): `send` is given the form's `to` and picks the
 * descriptor's first `onion` address for an onion `to`, else its first
 * `http` address, as in 0.1. The form only uses this to fail early and to
 * check the size against the right cap.
 */
export function carrierKind(config: { to: string }): "http" | "onion" {
  return isOnion(config.to) ? "onion" : "http";
}

/**
 * Refuses a verified descriptor that does not fit the form: another owner
 * fingerprint than the form's, a profile it does not offer, a type it
 * does not accept, no onion address for an onion `to`. Nothing is sealed
 * for such a drop. `to` is the drop URL the descriptor came from: the
 * form's `to` for a drop URL, the resolved one for a key or name address.
 */
export function checkDrop(
  drop: Drop,
  config: Config,
  to: string = config.to,
): FormFailure | undefined {
  if (config.fingerprint !== undefined && drop.fingerprint !== config.fingerprint) {
    return new FormFailure("fingerprint");
  }
  if (!drop.profiles.includes(config.profile)) {
    return new FormFailure("profile");
  }
  if (!drop.accepts.includes(config.type)) {
    return new FormFailure("type");
  }
  if (isOnion(to) && !drop.carriers.some((c) => c.kind === "onion")) {
    return new FormFailure("onionMissing");
  }
  return undefined;
}

/** The one call of @starside-io/nightside/discovery the form uses. */
export interface DiscoveryClient {
  resolve: typeof resolve;
}

/** The two calls of @starside-io/nightside/upload the form uses. */
export interface UploadClient {
  sealStream: typeof sealStream;
  createUploads: typeof createUploads;
}

/**
 * The calls the form makes, as in @starside-io/nightside/seal, and the
 * loader of the upload client. Tests pass fakes; a call left out is the
 * real one.
 */
export interface Calls {
  getDescriptor(where: string, options: DescriptorOptions): Promise<Drop>;
  seal(drop: Drop, options: SealOptions): Promise<Sealed>;
  send(drop: Drop, sealed: Sealed, options: SendOptions): Promise<SendResult>;
  /**
   * Loads @starside-io/nightside/upload, on the first message over the
   * compact cap only: a page that sends small messages never loads it.
   */
  loadUpload(): Promise<UploadClient>;
  /**
   * Loads @starside-io/nightside/discovery, for a key or name address
   * only: a form whose `to` is a drop URL never loads it, nor its module.
   */
  loadDiscovery(): Promise<DiscoveryClient>;
}

const realCalls: Calls = {
  getDescriptor,
  seal,
  send,
  loadUpload: () => import("@starside-io/nightside/upload"),
  loadDiscovery,
};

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

/** For each address of `kind` the form sends to (H37): the smaller of `limit` and its carrier's `max`. */
function caps(drop: Drop, kind: "http" | "onion", limit: number): number[] {
  return drop.carriers
    .filter((c) => c.kind === kind)
    .map((c) => (c.max === undefined ? limit : Math.min(limit, c.max)));
}

/**
 * The largest envelope every address the form sends to takes, by
 * spec/schema.md, "Compact cap": the smallest, over the descriptor's
 * addresses of `kind` (`carrierKind`), of `limits.compact` and that
 * carrier's `max`.
 */
export function compactCap(drop: Drop, kind: "http" | "onion" = "http"): number {
  return Math.min(...caps(drop, kind, drop.limits.compact));
}

/**
 * The largest message any of those addresses takes in any way
 * (spec/carriers/http.md H23, `M`): the largest, over them, of the
 * smaller of `limits.message` and the carrier's `max`.
 */
export function messageCap(drop: Drop, kind: "http" | "onion" = "http"): number {
  return Math.max(...caps(drop, kind, drop.limits.message));
}

/**
 * Whether the drop takes uploads: some address's message cap is above the
 * compact cap. A drop that takes none sets `limits.message` equal to
 * `limits.compact` (H23, decision 51).
 */
export function takesUploads(drop: Drop, kind: "http" | "onion" = "http"): boolean {
  return messageCap(drop, kind) > compactCap(drop, kind);
}

/** The plaintext the sender gave: the message's UTF-8 bytes and the files' sizes. */
export function plaintextSize(input: Input): number {
  let size = utf8Length(input.message);
  for (const file of input.files) {
    size += file.size;
  }
  return size;
}

/**
 * Refuses, before anything is sealed, input whose plaintext alone (the
 * message's UTF-8 bytes and the files' sizes) is already over what the
 * drop takes: over `compactCap` when the drop takes no uploads
 * (`tooLarge`), over `messageCap` when it does (`overMessageCap`). The
 * sealed envelope can only be larger. A cheap early check only; `send` and
 * `createUpload` still check the exact envelope before they send anything.
 */
export function checkSize(
  input: Input,
  drop: Drop,
  kind: "http" | "onion" = "http",
): FormFailure | undefined {
  const size = plaintextSize(input);
  if (size <= compactCap(drop, kind)) {
    return undefined;
  }
  if (!takesUploads(drop, kind)) {
    return new FormFailure("tooLarge");
  }
  return size > messageCap(drop, kind) ? new FormFailure("overMessageCap") : undefined;
}

/** The form tried to reach an origin H16 does not allow. Never expected. */
export class OriginRefused extends Error {}

export function originOf(address: string): string | undefined {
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
export function guardedFetch(base: () => typeof fetch, allowed: ReadonlySet<string>) {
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

/** For a send that no address took (a SendError), the first address's error. */
export function firstError(e: unknown): unknown {
  return e instanceof SendError ? (e.result.addresses.find((o) => o.error)?.error ?? e) : e;
}

/** The stable code of an error @starside-io/nightside threw from WebAssembly, if it is one. */
export function codeOf(e: unknown): string | undefined {
  return e instanceof NightsideError ? e.code : undefined;
}

/**
 * Both fingerprints of a FingerprintMismatchError of
 * @starside-io/nightside/discovery (a NightsideError with `expected` and
 * `found`), told by its shape so that this file does not load the
 * discovery entry point.
 */
function pairOf(e: unknown): FingerprintPair | undefined {
  if (codeOf(e) !== "fingerprint-mismatch") {
    return undefined;
  }
  const { expected, found } = e as { expected?: unknown; found?: unknown };
  return typeof expected === "string" && typeof found === "string"
    ? { expected, found }
    : undefined;
}

/**
 * Maps an error of the descriptor step (`stage` "descriptor"), the seal
 * step or the send step to a failure. Errors from WebAssembly are told
 * apart by their stable code only (a NightsideError): `fingerprint-mismatch`
 * (the descriptor's fingerprint is not the one the form expects),
 * `over-compact-cap` (an envelope `send` refused before sending) and
 * `over-message-cap` (a message `createUpload` refused before sending).
 */
export function classify(
  error: unknown,
  stage: "descriptor" | "seal" | "send",
  networkFailed: boolean,
): FormFailure {
  const e = firstError(error);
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
    const pair = pairOf(e);
    if (pair !== undefined) {
      // A key or name address (spec/discovery.md D3 step 4, decision 6).
      return new FormFailure("fingerprintPair", undefined, { cause: e, pair });
    }
    if (code === "address-invalid") {
      return new FormFailure("toInvalid", undefined, { cause: e });
    }
    if (code === "doh-required") {
      return new FormFailure("dohMissing", undefined, { cause: e });
    }
    if (code === "lookup-failed") {
      return new FormFailure("lookup", undefined, { cause: e });
    }
    if (code === "record-invalid") {
      return new FormFailure("record", undefined, { cause: e });
    }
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
  if (stage === "send" && code === "over-message-cap") {
    return new FormFailure("overMessageCap", undefined, { cause: e });
  }
  return new FormFailure("failed", undefined, { cause: e });
}

/**
 * Maps an error of a running upload (`Upload.send`) to a failure, and says
 * whether the same upload can go on (`resumable`): after a cancel, a network
 * failure, or a drop that is busy, full or failing (429, 5xx), it can, with
 * the same envelope id and nothing sealed again (H27). A 409 (`conflict`: a
 * chunk slot holds other bytes; `incomplete` that a fresh open did not fix)
 * or a chunk the drop lost and the form no longer holds (`part-size`) can
 * never complete: the message has to be sealed again.
 */
export function classifyUpload(
  e: unknown,
  networkFailed: boolean,
  cancelled: boolean,
): { failure: FormFailure; resumable: boolean } {
  if (cancelled) {
    return { failure: new FormFailure("cancelled", undefined, { cause: e }), resumable: true };
  }
  if (e instanceof FormFailure) {
    return { failure: e, resumable: false };
  }
  if (networkFailed) {
    return { failure: new FormFailure("interrupted", undefined, { cause: e }), resumable: true };
  }
  if (e instanceof CarrierError) {
    if (e.status === 409) {
      return { failure: new FormFailure("conflict", e.code, { cause: e }), resumable: false };
    }
    if (e.status === 429 || e.status >= 500) {
      const reason = e.status === 429 ? "busy" : e.status === 503 ? "full" : "interrupted";
      return { failure: new FormFailure(reason, e.code, { cause: e }), resumable: true };
    }
    if (e.status === 413) {
      // Over the message cap once the exact length is known (H24 step 6, H26 step 8).
      return { failure: new FormFailure("overMessageCap", e.code, { cause: e }), resumable: false };
    }
    if (e.status === 404) {
      // A drop that takes no uploads answers every upload path 404 (H23).
      return { failure: new FormFailure("tooLarge", e.code, { cause: e }), resumable: false };
    }
    const code = e.code ?? String(e.status);
    return { failure: new FormFailure("refused", code, { cause: e }), resumable: false };
  }
  const code = codeOf(e);
  if (code === "part-size") {
    return { failure: new FormFailure("conflict", undefined, { cause: e }), resumable: false };
  }
  if (code === "over-message-cap") {
    return {
      failure: new FormFailure("overMessageCap", undefined, { cause: e }),
      resumable: false,
    };
  }
  return { failure: new FormFailure("failed", undefined, { cause: e }), resumable: false };
}

/** What the element hears while a message is sent. */
export interface SubmitOptions {
  /** Cancels the send; an upload cancelled this way can be resumed. */
  signal?: AbortSignal;
  /** Called once when the message goes as an upload, before its first request. */
  onUpload?: () => void;
  /** Called after every change of an upload's progress. */
  onProgress?: (progress: Progress) => void;
}

/** Uploads, one per address, that may be resumed while the page is open. */
interface Pending {
  /** The uploads that have not committed. */
  uploads: Upload[];
  /** How many addresses the form sends to. */
  readonly tried: number;
  readonly track: { threw: boolean };
  /** The message's receipt phrase, handed out once the upload completes. */
  receipt: ReceiptPhrase | undefined;
  /** Frees the sealer, drops every held chunk, wipes a whole envelope and the phrase. */
  release(): void;
}

/** How many addresses took the message, out of how many the form sends to (H38). */
export interface Count {
  committed: number;
  tried: number;
}

/** A verified drop, and the drop URL its descriptor came from. */
export interface Resolved {
  drop: Drop;
  /**
   * The form's `to` for a drop URL; for a key or name address, the URL
   * the descriptor was fetched from (spec/discovery.md D2, D3). Its origin
   * is the origin of `to` of H16, and it decides the onion rule of O4.
   */
  to: string;
}

const DESCRIPTOR_PATH = "/.well-known/nightside";

function urlOf(input: RequestInfo | URL): string {
  return typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
}

/**
 * The origin a key address's descriptor is fetched from (D2): `https://`
 * and the host, or `http://` for an onion host.
 */
function keyOrigin(to: string): string | undefined {
  const host = to.slice(to.lastIndexOf("@") + 1).toLowerCase();
  return originOf(`${/\.onion\.?$/.test(host) ? "http" : "https"}://${host}`);
}

/**
 * The fetch `resolve` of @starside-io/nightside/discovery is given for a key
 * or name address. H16 allows the origin of `to`; for these forms that is
 * the origin the descriptor comes from, and for a name address also the
 * DNS over HTTPS server, and nothing else:
 *
 * - a key address: one `GET {origin}/.well-known/nightside` on the host of
 *   the address;
 * - a name address: one `POST` to exactly the `doh` URL, then one `GET
 *   {origin}/.well-known/nightside` on the origin the record named.
 *
 * Any other request is refused before it is made. A network failure of
 * the DNS over HTTPS server is not counted as the drop's: `resolve` gives
 * it its own code (`lookup-failed`).
 */
function resolveFetch(base: () => typeof fetch, target: Target) {
  const track = { threw: false };
  const doh = target.address === "name" ? target.doh : undefined;
  const expected = target.address === "key" ? keyOrigin(target.to) : undefined;
  let asked = false;
  let fetched = false;
  const guarded = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = urlOf(input);
    const origin = originOf(url);
    const method = (init?.method ?? "GET").toUpperCase();
    const isDoh = doh !== undefined && !asked && url === doh && method === "POST";
    const isDescriptor =
      !fetched &&
      origin !== undefined &&
      method === "GET" &&
      url === `${origin}${DESCRIPTOR_PATH}` &&
      (target.address === "key" ? origin === expected : asked);
    if (isDoh) {
      asked = true;
    } else if (isDescriptor) {
      fetched = true;
    } else {
      throw new OriginRefused(`refused a request to ${origin ?? "an invalid URL"}`);
    }
    try {
      return await base()(input, init);
    } catch (e) {
      if (!isDoh) {
        track.threw = true;
      }
      throw e;
    }
  };
  return { fetch: guarded as typeof fetch, track };
}

/**
 * Fetches and verifies the descriptor `target` leads to: on the origin of a
 * drop URL (H2, H5), or through @starside-io/nightside/discovery for a key
 * or name address (spec/discovery.md D2, D3), loaded only then. Both owner
 * signatures are verified, and the page's fingerprint checked, before
 * anything is returned. Rejects with a FormFailure.
 */
export async function resolveTarget(
  target: Target,
  calls: Pick<Calls, "getDescriptor" | "loadDiscovery">,
  base: () => typeof fetch,
): Promise<Resolved> {
  if (target.address === "url") {
    const { fetch, track } = guardedFetch(base, new Set([originOf(target.to) ?? ""]));
    try {
      const options: DescriptorOptions = { fetch };
      if (target.fingerprint !== undefined) {
        options.fingerprint = target.fingerprint;
      }
      return { drop: await calls.getDescriptor(target.to, options), to: target.to };
    } catch (e) {
      throw classify(e, "descriptor", track.threw);
    }
  }
  const { fetch, track } = resolveFetch(base, target);
  try {
    const client = await calls.loadDiscovery();
    const options: NonNullable<Parameters<typeof resolve>[1]> = { fetch };
    if (target.fingerprint !== undefined) {
      options.fingerprint = target.fingerprint;
    }
    if (target.doh !== undefined) {
      options.doh = target.doh;
    }
    const resolved = await client.resolve(target.to, options);
    return { drop: resolved.drop, to: resolved.to };
  } catch (e) {
    throw classify(e, "descriptor", track.threw);
  }
}

/**
 * The origins H16 allows once the drop is known: those of `to` (the
 * resolved one) and of the descriptor's addresses.
 */
export function allowedOrigins(resolved: Resolved): Set<string> {
  return new Set([resolved.to, ...resolved.drop.addresses].map((a) => originOf(a) ?? ""));
}

/**
 * The flow of one form: the verified descriptor, fetched once and kept
 * until a failure, then seal and send. A message whose plaintext is over
 * the compact cap is sealed by streaming and uploaded (H31): the upload
 * client is loaded then, files are read by slices of one chunk, and at most
 * a few sealed chunks are held. An interrupted upload is kept in memory,
 * and only there, so that `resume()` can go on with the same envelope id;
 * it is released once it completes, fails for good, or on `release()`.
 * Holds no plaintext between calls. A message sealed with a receipt hands
 * its phrase to the caller once the drop has the message, and only then;
 * a phrase of a message that did not arrive is wiped.
 */
export class Sender {
  readonly config: Config;
  readonly #calls: Calls;
  readonly #fetch: () => typeof fetch;
  readonly #retry: RetryOptions & { timeout?: number };
  #target: Promise<Resolved> | undefined;
  #pending: Pending | undefined;
  #running: AbortController | undefined;
  #count: Count | undefined;

  /**
   * `retry` tunes how often an upload request is sent again before the
   * upload counts as interrupted (`RetryOptions` of
   * @starside-io/nightside/upload); the defaults are the library's. Its
   * `timeout` is how long one request may take, in ms (default
   * `requestTimeout`).
   */
  constructor(
    config: Config,
    calls: Partial<Calls> = realCalls,
    fetchImpl?: typeof fetch,
    retry: RetryOptions & { timeout?: number } = {},
  ) {
    this.config = config;
    this.#calls = { ...realCalls, ...calls };
    this.#fetch = () => fetchImpl ?? globalThis.fetch;
    this.#retry = retry;
  }

  /** Whether an interrupted upload is held, so that `resume()` can go on with it. */
  get resumable(): boolean {
    return this.#pending !== undefined;
  }

  /** After a send: how many addresses took it, out of how many (H38). */
  get count(): Count | undefined {
    return this.#count;
  }

  /**
   * The drop's descriptor, fetched from the origin of `to` (or found from a
   * key or name address) and verified (both owner signatures, and the
   * form's fingerprint when it has one), then checked against the form's
   * profile and type. Fetched once; a failure is forgotten, so the next
   * call fetches again.
   */
  async descriptor(): Promise<Drop> {
    return (await this.#resolved()).drop;
  }

  #resolved(): Promise<Resolved> {
    if (this.#target === undefined) {
      const pending = this.#fetchDescriptor();
      this.#target = pending;
      pending.catch(() => {
        if (this.#target === pending) {
          this.#target = undefined;
        }
      });
    }
    return this.#target;
  }

  async #fetchDescriptor(): Promise<Resolved> {
    const resolved = await resolveTarget(this.config, this.#calls, this.#fetch);
    const refused = checkDrop(resolved.drop, this.config, resolved.to);
    if (refused !== undefined) {
      throw refused;
    }
    return resolved;
  }

  /**
   * Whether `input` would go as an upload: its plaintext is over the
   * compact cap and the drop takes uploads. Fetches the descriptor if
   * needed; false when it cannot be had. Seals nothing.
   */
  async needsUpload(input: Input): Promise<boolean> {
    let resolved: Resolved;
    try {
      resolved = await this.#resolved();
    } catch {
      return false;
    }
    const kind = carrierKind(resolved);
    return (
      plaintextSize(input) > compactCap(resolved.drop, kind) && takesUploads(resolved.drop, kind)
    );
  }

  /**
   * Seals what the sender typed to the drop and sends it. Resolves once the
   * drop answered 2xx, to the message's receipt phrase when it has one (the
   * caller shows it once, then wipes it), else `undefined`; rejects with a
   * FormFailure. A failure forgets the descriptor, so the next try fetches
   * it again. A submit releases any interrupted upload first: what is sent
   * is sealed again, with a new phrase.
   */
  async submit(input: Input, options: SubmitOptions = {}): Promise<ReceiptPhrase | undefined> {
    if (input.message.trim() === "") {
      throw new FormFailure("messageMissing");
    }
    this.release();
    this.#count = undefined;
    try {
      return await this.#submit(input, options);
    } catch (e) {
      this.#target = undefined;
      throw e;
    }
  }

  /**
   * Goes on with the interrupted upload: a fresh open, then only the chunks
   * the drop does not hold, then the commit. Same envelope id, nothing sealed
   * again. Resolves and rejects as `submit`.
   */
  async resume(options: SubmitOptions = {}): Promise<ReceiptPhrase | undefined> {
    if (this.#pending === undefined) {
      throw new FormFailure("failed");
    }
    options.onUpload?.();
    return this.#run(options);
  }

  /**
   * Stops a running upload and releases an interrupted one: the sealer and
   * its keys are freed, held chunks dropped, a whole envelope and the
   * phrase wiped. Called when the element leaves the page or the sender
   * edits the form.
   */
  release(): void {
    this.#running?.abort();
    this.#running = undefined;
    const pending = this.#pending;
    this.#pending = undefined;
    pending?.release();
  }

  #sealOptions(input: Input): SealOptions {
    const { config } = this;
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
    // The library's default otherwise: a receipt for tip and contact (decision 77).
    if (config.receipt === false) {
      options.receipt = false;
    }
    return options;
  }

  async #submit(input: Input, options: SubmitOptions): Promise<ReceiptPhrase | undefined> {
    const resolved = await this.#resolved();
    const { drop } = resolved;
    const kind = carrierKind(resolved);
    const tooLarge = checkSize(input, drop, kind);
    if (tooLarge !== undefined) {
      throw tooLarge;
    }
    if (plaintextSize(input) > compactCap(drop, kind)) {
      // Over the compact cap whatever the overhead: seal by streaming and upload.
      return this.#upload(resolved, { stream: this.#sealOptions(input) }, options);
    }
    let sealed: Sealed;
    try {
      sealed = await this.#calls.seal(drop, this.#sealOptions(input));
    } catch (e) {
      throw classify(e, "seal", false);
    }
    const { fetch, track } = guardedFetch(this.#fetch, allowedOrigins(resolved));
    // `send` picks the addresses from `to`: every onion address for an
    // onion `to` (O4, H37), else every `http` address.
    const sendOptions: SendOptions = {
      fetch,
      to: resolved.to,
      timeout: this.#retry.timeout ?? requestTimeout(resolved.to),
    };
    let handedOver = false;
    let sent = false;
    try {
      const result = await this.#calls.send(drop, sealed, sendOptions);
      sent = true;
      if (typeof result.committed === "number") {
        this.#count = { committed: result.committed, tried: result.tried };
      }
      return sealed.receipt;
    } catch (e) {
      if (codeOf(firstError(e)) === "over-compact-cap" && takesUploads(drop, kind)) {
        // The plaintext fits but the envelope is just over C: upload this
        // very envelope, with nothing sealed again. It is wiped on release,
        // and its phrase handed out once the upload completes.
        handedOver = true;
        return this.#upload(
          resolved,
          { envelope: sealed.envelope, receipt: sealed.receipt },
          options,
        );
      }
      throw classify(e, "send", track.threw);
    } finally {
      if (!handedOver) {
        sealed.envelope.fill(0);
        if (!sent) {
          sealed.receipt?.wipe();
        }
      }
    }
  }

  /**
   * Prepares the uploads of a message, one per address: sealed by streaming
   * from `stream`'s options (once for every address), or a compact
   * envelope already sealed. `createUploads` picks the addresses as `send`
   * does, the onion rule included (O4, H37), and leaves out those whose
   * message cap the exact length is over. Then runs them.
   */
  async #upload(
    resolved: Resolved,
    source: { stream: SealOptions } | { envelope: Uint8Array; receipt: ReceiptPhrase | undefined },
    options: SubmitOptions,
  ): Promise<ReceiptPhrase | undefined> {
    const { drop } = resolved;
    let receipt = "envelope" in source ? source.receipt : undefined;
    const wipe = () => {
      if ("envelope" in source) {
        source.envelope.fill(0);
      }
      receipt?.wipe();
    };
    let client: UploadClient;
    let message: SealStream | Uint8Array;
    try {
      client = await this.#calls.loadUpload();
      if ("envelope" in source) {
        message = source.envelope;
      } else {
        const stream = await client.sealStream(drop, source.stream);
        message = stream;
        receipt = stream.receipt;
      }
    } catch (e) {
      wipe();
      throw classify(e, "seal", false);
    }
    const { fetch, track } = guardedFetch(this.#fetch, allowedOrigins(resolved));
    let uploads: Upload[];
    try {
      uploads = await client.createUploads(drop, message, {
        timeout: requestTimeout(resolved.to),
        ...this.#retry,
        fetch,
        to: resolved.to,
      });
    } catch (e) {
      if (!(message instanceof Uint8Array)) {
        message.close();
      }
      wipe();
      throw classify(e, "send", track.threw);
    }
    const pending: Pending = {
      uploads,
      tried: dropAddresses(drop, { to: resolved.to }).length,
      track,
      receipt,
      release: () => {
        for (const upload of pending.uploads) {
          upload.close();
        }
        if ("envelope" in source) {
          source.envelope.fill(0);
        }
        pending.receipt?.wipe();
        pending.receipt = undefined;
      },
    };
    this.#pending = pending;
    options.onUpload?.();
    return this.#run(options);
  }

  /**
   * Runs the held uploads at once, each to its address. Once any commits,
   * the message is sent: resolves to its phrase, if any, and releases the
   * rest. While none has, keeps those that can be resumed, if any.
   */
  async #run(options: SubmitOptions): Promise<ReceiptPhrase | undefined> {
    const pending = this.#pending;
    if (pending === undefined) {
      throw new FormFailure("failed");
    }
    const controller = new AbortController();
    this.#running = controller;
    const outer = options.signal;
    const onAbort = () => controller.abort(outer?.reason);
    if (outer?.aborted) {
      controller.abort(outer.reason);
    } else {
      outer?.addEventListener("abort", onAbort, { once: true });
    }
    pending.track.threw = false;
    const onProgress = options.onProgress;
    // Progress is summed over the uploads, so it reads as one.
    const each = new Map<Upload, UploadProgress>(pending.uploads.map((u) => [u, u.progress]));
    const report = () => {
      let sent = 0;
      let total = 0;
      for (const p of each.values()) {
        sent += p.sentBytes;
        total += p.totalBytes;
      }
      onProgress?.({ sent, total });
    };
    try {
      const results = await Promise.allSettled(
        pending.uploads.map((upload) =>
          upload.send({
            signal: controller.signal,
            onProgress: (p: UploadProgress) => {
              each.set(upload, p);
              report();
            },
          }),
        ),
      );
      const committed = results.filter((r) => r.status === "fulfilled").length;
      if (committed === 0) {
        const failures = results.map((r) =>
          classifyUpload(
            (r as PromiseRejectedResult).reason,
            pending.track.threw,
            controller.signal.aborted,
          ),
        );
        // Keep the uploads that can go on; close the others.
        pending.uploads = pending.uploads.filter((upload, i) => {
          const keep = failures[i]?.resumable === true;
          if (!keep) {
            upload.close();
          }
          return keep;
        });
        const failure = failures.find((f) => f.resumable) ?? failures[0];
        // Released already when it is no longer the one held (release(), a new submit).
        if (pending.uploads.length === 0 && this.#pending === pending) {
          this.#pending = undefined;
          pending.release();
        }
        throw failure?.failure ?? new FormFailure("failed");
      }
      this.#count = { committed, tried: pending.tried };
    } finally {
      outer?.removeEventListener("abort", onAbort);
      if (this.#running === controller) {
        this.#running = undefined;
      }
    }
    // Sent: nothing of it is kept here; the phrase goes to the caller.
    if (this.#pending !== pending) {
      // Released while the last request was answered: the phrase is wiped.
      return undefined;
    }
    this.#pending = undefined;
    const receipt = pending.receipt;
    pending.receipt = undefined;
    pending.release();
    return receipt;
  }
}
