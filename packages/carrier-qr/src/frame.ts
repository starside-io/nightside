// SPDX-License-Identifier: Apache-2.0 OR MIT
// Frames (Q2), splitting and the tag (Q3), the set builder (Q4) and the
// size limit (Q6) of spec/carriers/qr.md. The same rules as the `qr`
// feature of nightside-carriers, byte for byte (test-vectors/v1/qr/).

/** What a set of frames carries: `M` a compact envelope, `D` a signed descriptor. */
export type Kind = "M" | "D";

/** The largest payload, in bytes (Q6). */
export const MAX_PAYLOAD = 32_768;
/** The most frames in a set (Q6). */
export const MAX_FRAMES = 99;
/** The smallest `F` a writer may choose (Q3). */
export const MIN_FRAME_BYTES = 16;
/** The largest `F`: what one version 40 symbol holds at level L (Q3). */
export const MAX_FRAME_BYTES = 2_667;
/** The `F` a writer uses unless told otherwise (Q3). */
export const DEFAULT_FRAME_BYTES = 1_000;
/** The most characters of framing in one frame: `NS1M/99/99/`, the tag and its `/`. */
export const MAX_FRAMING = 28;

/** Why a writer or the encoder refuses. */
export type QrErrorCode = "frame-bytes" | "empty" | "too-large" | "not-alphanumeric" | "too-long";

/** A refusal of the writer (Q3, Q6) or of the encoder. */
export class QrError extends Error {
  readonly code: QrErrorCode;

  constructor(code: QrErrorCode, message: string) {
    super(message);
    this.name = "QrError";
    this.code = code;
  }
}

interface Subtle {
  digest(algorithm: "SHA-256", data: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer>;
}

/** SHA-256 from Web Crypto, in browsers and in Node. */
async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const subtle = (globalThis as { crypto?: { subtle?: Subtle } }).crypto?.subtle;
  if (subtle === undefined) {
    throw new Error("crypto.subtle is not available, so the tag of a set cannot be computed");
  }
  return new Uint8Array(await subtle.digest("SHA-256", new Uint8Array(bytes)));
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Uppercase base32 (RFC 4648, section 6), no padding. */
function base32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(buffer >> bits) & 31];
    }
  }
  if (bits > 0) {
    out += B32[(buffer << (5 - bits)) & 31];
  }
  return out;
}

/**
 * Strict uppercase base32: `undefined` for non-zero pad bits. The length
 * and the characters are already checked.
 */
function unbase32(text: string): Uint8Array | undefined {
  const out = new Uint8Array(Math.floor((text.length * 5) / 8));
  let buffer = 0;
  let bits = 0;
  let n = 0;
  for (const c of text) {
    buffer = ((buffer << 5) | B32.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (buffer >> bits) & 0xff;
    }
  }
  return (buffer & ((1 << bits) - 1)) === 0 ? out : undefined;
}

/** The tag of a payload: the first 10 bytes of SHA-256 of it, as 16 characters of base32 (Q3 step 4). */
export async function tag(payload: Uint8Array): Promise<string> {
  return base32((await sha256(payload)).subarray(0, 10));
}

/**
 * The frames of a payload, byte for byte as Q3 defines them. Throws a
 * QrError: `frame-bytes` for an `F` outside 16 to 2,667, `empty`, and
 * `too-large` over 32,768 bytes or 99 frames (Q6).
 */
export async function frames(
  kind: Kind,
  payload: Uint8Array,
  frameBytes: number = DEFAULT_FRAME_BYTES,
): Promise<string[]> {
  if (
    !Number.isInteger(frameBytes) ||
    frameBytes < MIN_FRAME_BYTES ||
    frameBytes > MAX_FRAME_BYTES
  ) {
    throw new QrError("frame-bytes", "the payload bytes per frame must be 16 to 2667");
  }
  const n = payload.length;
  if (n === 0) {
    throw new QrError("empty", "the payload is empty");
  }
  const count = Math.ceil(n / frameBytes);
  if (n > MAX_PAYLOAD || count > MAX_FRAMES) {
    throw new QrError(
      "too-large",
      "the payload is too large for QR codes: at most 32768 bytes in at most 99 codes",
    );
  }
  const len = Math.ceil(n / count);
  const t = await tag(payload);
  const out: string[] = [];
  for (let i = 1; i <= count; i++) {
    const slice = payload.subarray((i - 1) * len, Math.min(i * len, n));
    out.push(`NS1${kind}/${i}/${count}/${t}/${base32(slice)}`);
  }
  return out;
}

/** A scanned text folded as Q2 says: trimmed of spaces, tabs, CR and LF, ASCII letters in uppercase. */
export function fold(text: string): string {
  return text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "").replace(/[a-z]/g, (c) => c.toUpperCase());
}

/** One frame, parsed. */
export interface Frame {
  kind: Kind;
  index: number;
  count: number;
  tag: string;
  data: Uint8Array;
}

/** Why a text that starts like a frame is a damaged frame (Q4 step 2). */
export type FrameErrorReason = "grammar" | "index-over-count" | "base32-length" | "base32-pad-bits";

/** What one scanned text is (Q4 steps 1 and 2). */
export type Parsed =
  | { type: "frame"; frame: Frame }
  | { type: "not-a-frame" }
  | { type: "damaged-frame"; reason: FrameErrorReason };

const FRAME = /^NS1([MD])\/([1-9][0-9]?)\/([1-9][0-9]?)\/([A-Z2-7]{16})\/([A-Z2-7]+)$/;

/**
 * Parses one scanned text, folded first. `not-a-frame`: the text does not
 * start with `NS1M/` or `NS1D/`, and a reader that takes addresses passes
 * the original text to spec/discovery.md D1. A damaged frame is never read
 * as an address.
 */
export function parseFrame(text: string): Parsed {
  const folded = fold(text);
  if (!folded.startsWith("NS1M/") && !folded.startsWith("NS1D/")) {
    return { type: "not-a-frame" };
  }
  const m = FRAME.exec(folded);
  if (m === null) {
    return { type: "damaged-frame", reason: "grammar" };
  }
  const [, kind, index, count, t, data] = m as unknown as [
    string,
    Kind,
    string,
    string,
    string,
    string,
  ];
  if (Number(index) > Number(count)) {
    return { type: "damaged-frame", reason: "index-over-count" };
  }
  if ([1, 3, 6].includes(data.length % 8)) {
    return { type: "damaged-frame", reason: "base32-length" };
  }
  const bytes = unbase32(data);
  if (bytes === undefined) {
    return { type: "damaged-frame", reason: "base32-pad-bits" };
  }
  return {
    type: "frame",
    frame: { kind, index: Number(index), count: Number(count), tag: t, data: bytes },
  };
}

/** How far a set has come (Q4 step 4). */
export interface Progress {
  kind: Kind;
  tag: string;
  count: number;
  have: number;
  /** The indices still missing, in increasing order. */
  missing: number[];
}

/** What a reader made of one scanned text (Q4). */
export type Scan =
  | { type: "not-a-frame" }
  | { type: "damaged-frame"; reason: FrameErrorReason }
  | { type: "added" | "repeat" | "conflict"; progress: Progress }
  | { type: "complete"; kind: Kind; tag: string; payload: Uint8Array }
  | { type: "set-damaged" | "too-large"; kind: Kind; tag: string };

interface Set {
  kind: Kind;
  count: number;
  tag: string;
  slices: (Uint8Array | undefined)[];
  aside: [number, Uint8Array][];
  bytes: number;
}

const same = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((v, i) => v === b[i]);

function progressOf(set: Set): Progress {
  const missing: number[] = [];
  set.slices.forEach((s, i) => {
    if (s === undefined) {
      missing.push(i + 1);
    }
  });
  return {
    kind: set.kind,
    tag: set.tag,
    count: set.count,
    have: set.count - missing.length,
    missing,
  };
}

/**
 * The set builder of Q4: one set per (kind, count, tag) seen, in memory
 * only. Frames may come in any order, more than once, mixed with other
 * sets. Nothing is stored anywhere else.
 */
export class Reader {
  #sets: Set[] = [];

  /**
   * Takes one scanned text. On `not-a-frame`, pass the original text to
   * address parsing (spec/discovery.md D1). A `complete` payload still
   * has to decode strictly as its kind (Q5), which is the caller's step.
   */
  async scan(text: string): Promise<Scan> {
    const parsed = parseFrame(text);
    if (parsed.type !== "frame") {
      return parsed;
    }
    const f = parsed.frame;
    let at = this.#sets.findIndex(
      (s) => s.kind === f.kind && s.count === f.count && s.tag === f.tag,
    );
    if (at < 0) {
      at = this.#sets.length;
      this.#sets.push({
        kind: f.kind,
        count: f.count,
        tag: f.tag,
        slices: new Array<Uint8Array | undefined>(f.count).fill(undefined),
        aside: [],
        bytes: 0,
      });
    }
    const set = this.#sets[at] as Set;
    const have = set.slices[f.index - 1];
    if (have !== undefined) {
      if (same(have, f.data)) {
        return { type: "repeat", progress: progressOf(set) };
      }
      set.aside.push([f.index, f.data]);
      return { type: "conflict", progress: progressOf(set) };
    }
    set.slices[f.index - 1] = f.data;
    set.bytes += f.data.length;
    if (set.bytes > MAX_PAYLOAD) {
      this.#sets.splice(at, 1);
      return { type: "too-large", kind: set.kind, tag: set.tag };
    }
    if (set.slices.includes(undefined)) {
      return { type: "added", progress: progressOf(set) };
    }
    this.#sets.splice(at, 1);
    const payload = new Uint8Array(set.bytes);
    let n = 0;
    for (const s of set.slices) {
      if (s !== undefined) {
        payload.set(s, n);
        n += s.length;
      }
    }
    if ((await tag(payload)) !== set.tag) {
      return { type: "set-damaged", kind: set.kind, tag: set.tag };
    }
    return { type: "complete", kind: set.kind, tag: set.tag, payload };
  }

  /** The progress of every set not complete yet, in the order they were first seen. */
  progress(): Progress[] {
    return this.#sets.map(progressOf);
  }
}
