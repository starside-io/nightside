// SPDX-License-Identifier: Apache-2.0 OR MIT
// Everything <nightside-form> does that is not DOM: reading its attributes,
// its states, the flow getDescriptor, seal, send (spec/carriers/http.md H16),
// the upload of a message over the compact cap (H23, H31) and the message
// for each way it can fail. No DOM access here, so all of it runs under
// `node --test`.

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
import type {
  createUpload,
  RetryOptions,
  SealStream,
  sealStream,
  Upload,
  UploadProgress,
} from "@starside-io/nightside/upload";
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
  | "overMessageCap"
  | "interrupted"
  | "cancelled"
  | "conflict"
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
  return strings[failure.reason].replace("{code}", failure.code ?? "");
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
 * The kind of carrier `send` posts to for this form (spec/carriers/onion.md,
 * O4, "In a browser"): `send` is given the form's `to` and picks the
 * descriptor's first `onion` address for an onion `to`, else its first
 * `http` address, as in 0.1. The form only uses this to fail early and to
 * check the size against the right cap.
 */
export function carrierKind(config: Config): "http" | "onion" {
  return isOnion(config.to) ? "onion" : "http";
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
  if (isOnion(config.to) && !drop.carriers.some((c) => c.kind === "onion")) {
    return new FormFailure("onionMissing");
  }
  return undefined;
}

/** The two calls of @starside-io/nightside/upload the form uses. */
export interface UploadClient {
  sealStream: typeof sealStream;
  createUpload: typeof createUpload;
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
}

const realCalls: Calls = {
  getDescriptor,
  seal,
  send,
  loadUpload: () => import("@starside-io/nightside/upload"),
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

/**
 * The largest envelope the address `send` posts to takes, by
 * spec/schema.md, "Compact cap": the smaller of `limits.compact` and that
 * carrier's `max`, when it has one. That address is the descriptor's first
 * address of `kind` (`carrierKind`): its first `http` address unless the
 * form's `to` is an onion address.
 */
export function compactCap(drop: Drop, kind: "http" | "onion" = "http"): number {
  const carrier = drop.carriers.find((c) => c.kind === kind);
  const max = carrier?.max;
  return max === undefined ? drop.limits.compact : Math.min(drop.limits.compact, max);
}

/**
 * The largest message the same address takes in any way (spec/carriers/http.md
 * H23, `M`): the smaller of `limits.message` and that carrier's `max`.
 */
export function messageCap(drop: Drop, kind: "http" | "onion" = "http"): number {
  const carrier = drop.carriers.find((c) => c.kind === kind);
  const max = carrier?.max;
  return max === undefined ? drop.limits.message : Math.min(drop.limits.message, max);
}

/**
 * Whether the drop takes uploads at that address: its message cap is above
 * its compact cap. A drop that takes none sets `limits.message` equal to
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
 * (the descriptor's fingerprint is not the one the form expects),
 * `over-compact-cap` (an envelope `send` refused before sending) and
 * `over-message-cap` (a message `createUpload` refused before sending).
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

/** An upload that failed and may be resumed while the page is open. */
interface Pending {
  readonly upload: Upload;
  readonly track: { threw: boolean };
  /** Frees the sealer, drops every held chunk and wipes a whole envelope. */
  release(): void;
}

/**
 * The flow of one form: the verified descriptor, fetched once and kept
 * until a failure, then seal and send. A message whose plaintext is over
 * the compact cap is sealed by streaming and uploaded (H31): the upload
 * client is loaded then, files are read by slices of one chunk, and at most
 * a few sealed chunks are held. An interrupted upload is kept in memory,
 * and only there, so that `resume()` can go on with the same envelope id;
 * it is released once it completes, fails for good, or on `release()`.
 * Holds no plaintext between calls.
 */
export class Sender {
  readonly config: Config;
  readonly #calls: Calls;
  readonly #fetch: () => typeof fetch;
  readonly #retry: RetryOptions;
  #drop: Promise<Drop> | undefined;
  #pending: Pending | undefined;
  #running: AbortController | undefined;

  /**
   * `retry` tunes how often an upload request is sent again before the
   * upload counts as interrupted (`RetryOptions` of
   * @starside-io/nightside/upload); the defaults are the library's.
   */
  constructor(
    config: Config,
    calls: Partial<Calls> = realCalls,
    fetchImpl?: typeof fetch,
    retry: RetryOptions = {},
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
   * Whether `input` would go as an upload: its plaintext is over the
   * compact cap and the drop takes uploads. Fetches the descriptor if
   * needed; false when it cannot be had. Seals nothing.
   */
  async needsUpload(input: Input): Promise<boolean> {
    let drop: Drop;
    try {
      drop = await this.descriptor();
    } catch {
      return false;
    }
    const kind = carrierKind(this.config);
    return plaintextSize(input) > compactCap(drop, kind) && takesUploads(drop, kind);
  }

  /**
   * Seals what the sender typed to the drop and sends it. Resolves once the
   * drop answered 2xx; rejects with a FormFailure. A failure forgets the
   * descriptor, so the next try fetches it again. A submit releases any
   * interrupted upload first: what is sent is sealed again.
   */
  async submit(input: Input, options: SubmitOptions = {}): Promise<void> {
    if (input.message.trim() === "") {
      throw new FormFailure("messageMissing");
    }
    this.release();
    try {
      await this.#submit(input, options);
    } catch (e) {
      this.#drop = undefined;
      throw e;
    }
  }

  /**
   * Goes on with the interrupted upload: a fresh open, then only the chunks
   * the drop does not hold, then the commit. Same envelope id, nothing sealed
   * again. Rejects with a FormFailure, as `submit`.
   */
  async resume(options: SubmitOptions = {}): Promise<void> {
    if (this.#pending === undefined) {
      throw new FormFailure("failed");
    }
    options.onUpload?.();
    await this.#run(options);
  }

  /**
   * Stops a running upload and releases an interrupted one: the sealer and
   * its keys are freed, held chunks dropped, a whole envelope wiped. Called
   * when the element leaves the page or the sender edits the form.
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
    return options;
  }

  async #submit(input: Input, options: SubmitOptions): Promise<void> {
    const { config } = this;
    const drop = await this.descriptor();
    const kind = carrierKind(config);
    const tooLarge = checkSize(input, drop, kind);
    if (tooLarge !== undefined) {
      throw tooLarge;
    }
    if (plaintextSize(input) > compactCap(drop, kind)) {
      // Over the compact cap whatever the overhead: seal by streaming and upload.
      await this.#upload(drop, { stream: this.#sealOptions(input) }, options);
      return;
    }
    let sealed: Sealed;
    try {
      sealed = await this.#calls.seal(drop, this.#sealOptions(input));
    } catch (e) {
      throw classify(e, "seal", false);
    }
    const { fetch, track } = guardedFetch(this.#fetch, this.#allowed(drop));
    // `send` picks the address from `to`: the onion address only for an
    // onion `to` (O4), else the first `http` address, as in 0.1.
    const sendOptions: SendOptions = { fetch, to: config.to };
    let handedOver = false;
    try {
      await this.#calls.send(drop, sealed, sendOptions);
    } catch (e) {
      if (codeOf(e) === "over-compact-cap" && takesUploads(drop, kind)) {
        // The plaintext fits but the envelope is just over C: upload this
        // very envelope, with nothing sealed again. It is wiped on release.
        handedOver = true;
        await this.#upload(drop, { envelope: sealed.envelope }, options);
        return;
      }
      throw classify(e, "send", track.threw);
    } finally {
      if (!handedOver) {
        sealed.envelope.fill(0);
      }
    }
  }

  /** The origins H16 allows for sending: those of `to` and of the descriptor's addresses. */
  #allowed(drop: Drop): Set<string> {
    return new Set([this.config.to, ...drop.addresses].map((a) => originOf(a) ?? ""));
  }

  /**
   * Prepares the upload of a message: sealed by streaming from `stream`'s
   * options, or a compact envelope already sealed. `createUpload` checks the
   * exact length against the message cap and picks the address as `send`
   * does, the onion rule included (O4). Then runs it.
   */
  async #upload(
    drop: Drop,
    source: { stream: SealOptions } | { envelope: Uint8Array },
    options: SubmitOptions,
  ): Promise<void> {
    const wipe = () => {
      if ("envelope" in source) {
        source.envelope.fill(0);
      }
    };
    let client: UploadClient;
    let message: SealStream | Uint8Array;
    try {
      client = await this.#calls.loadUpload();
      message =
        "envelope" in source ? source.envelope : await client.sealStream(drop, source.stream);
    } catch (e) {
      wipe();
      throw classify(e, "seal", false);
    }
    const { fetch, track } = guardedFetch(this.#fetch, this.#allowed(drop));
    let upload: Upload;
    try {
      upload = await client.createUpload(drop, message, {
        ...this.#retry,
        fetch,
        to: this.config.to,
      });
    } catch (e) {
      if (!(message instanceof Uint8Array)) {
        message.close();
      }
      wipe();
      throw classify(e, "send", track.threw);
    }
    this.#pending = {
      upload,
      track,
      release: () => {
        upload.close();
        wipe();
      },
    };
    options.onUpload?.();
    await this.#run(options);
  }

  /** Runs the held upload once; keeps it only when it can be resumed. */
  async #run(options: SubmitOptions): Promise<void> {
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
    try {
      await pending.upload.send({
        signal: controller.signal,
        onProgress: (p: UploadProgress) => onProgress?.({ sent: p.sentBytes, total: p.totalBytes }),
      });
    } catch (e) {
      const { failure, resumable } = classifyUpload(
        e,
        pending.track.threw,
        controller.signal.aborted,
      );
      // Released already when it is no longer the one held (release(), a new submit).
      if (!resumable && this.#pending === pending) {
        this.#pending = undefined;
        pending.release();
      }
      throw failure;
    } finally {
      outer?.removeEventListener("abort", onAbort);
      if (this.#running === controller) {
        this.#running = undefined;
      }
    }
    // Sent: nothing of it is kept.
    if (this.#pending === pending) {
      this.#pending = undefined;
      pending.release();
    }
  }
}
