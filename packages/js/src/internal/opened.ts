// SPDX-License-Identifier: Apache-2.0 OR MIT
// An opened message, read from the `open` layout of crates/nightside-wasm:
// shared by `open` (owner build) and the sender's reading of a reply
// (reply build).

import type { LayoutReader } from "./layout.js";

export interface OpenedPart {
  /** Manifest `kind`, by name. */
  kind: string;
  /** Manifest `name`, if the sender set one. */
  name?: string;
  /** Manifest `media`, if the sender set one. */
  media?: string;
  /** The verified plaintext. */
  bytes: Uint8Array;
}

export interface Opened {
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
  /** Manifest `type`. */
  type: string;
  /** Manifest `from`: the sender details, if the sender typed them. */
  from?: string;
  /** Manifest `body`: the number of the part shown as the body, if any. */
  body?: number;
  /** Parts 1 to N, in order. */
  parts: OpenedPart[];
}

/**
 * What the owner needs to answer a message later (spec/carriers/http.md
 * H35, "Owner"): public data, safe to keep with the message. Pass it to
 * `sealReply`.
 */
export interface ReplyTarget {
  /** The receipt id of the message (the header's `receipt`), 32 bytes. */
  readonly receiptId: Uint8Array;
  /** The receipt id as 52 characters of lowercase base32: the reply path's last segment. */
  readonly receiptIdText: string;
  /** The message's profile, which the reply repeats. */
  readonly profile: string;
  /** The reply key's suite, the reply's suite. */
  readonly suite: string;
  /** The one-time reply public key (the manifest's `reply`). */
  readonly replyKey: Uint8Array;
}

/**
 * Reads the opened layout. On failure, every part read so far is wiped
 * before the error is thrown.
 */
export function readOpened(r: LayoutReader): Opened {
  const parts: OpenedPart[] = [];
  try {
    const id = r.raw(32).slice();
    const type = r.text();
    const from = r.optText();
    const body = r.u32();
    const count = r.u32();
    for (let i = 0; i < count; i++) {
      const kind = r.text();
      const name = r.optText();
      const media = r.optText();
      const part: OpenedPart = { kind, bytes: r.bytes().slice() };
      if (name !== undefined) {
        part.name = name;
      }
      if (media !== undefined) {
        part.media = media;
      }
      parts.push(part);
    }
    const opened: Opened = { id, type, parts };
    if (from !== undefined) {
      opened.from = from;
    }
    if (body !== 0) {
      opened.body = body;
    }
    return opened;
  } catch (e) {
    wipeParts(parts);
    throw e;
  }
}

/** Zeroes the plaintext of every part. */
export function wipeParts(parts: ReadonlyArray<OpenedPart>): void {
  for (const part of parts) {
    part.bytes.fill(0);
  }
}

/** Reads the reply target layout: `u32 0`, or `u32 1` and the target. */
export function readTarget(r: LayoutReader): ReplyTarget | undefined {
  if (r.u32() === 0) {
    return undefined;
  }
  const receiptId = r.raw(32).slice();
  const receiptIdText = new TextDecoder().decode(r.raw(52));
  const profile = r.text();
  const suite = r.text();
  const replyKey = r.bytes().slice();
  return Object.freeze({ receiptId, receiptIdText, profile, suite, replyKey });
}
