// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender's receipt check (spec/carriers/http.md H32, H35): ask the drop
// about a message with nothing but its receipt phrase, and read the
// owner's reply. The request is built and the answer read in the sender
// WebAssembly build; a reply is verified and opened in the reply build,
// loaded only when the drop holds one.

import type { Drop } from "../internal/drop.js";
import { type AddressOptions, addressesOf } from "../internal/drop.js";
import { type CallOptions, checkResult, exchange, readRequest } from "../internal/http.js";
import { LayoutReader } from "../internal/layout.js";
import { type Opened, readOpened, wipeParts } from "../internal/opened.js";
import { phraseBytes, ReceiptPhrase } from "../internal/phrase.js";
import { parsePhrase } from "../internal/receipt.js";
import { replyWasm } from "../internal/reply-wasm.js";
import { senderWasm } from "../internal/sender-wasm.js";

/** Which addresses to ask: as `send` picks them, with the `to` the message was sent with. */
export interface CheckReceiptOptions extends CallOptions, AddressOptions {}

/** The owner's reply, verified and opened. */
export interface OpenedReply extends Opened {
  /** The reply's profile: the profile of the message it answers. */
  profile: string;
  /** The reply's suite. */
  suite: string;
}

/** What the drop says about a receipt (H32). */
export interface ReceiptCheck {
  /**
   * `held`: the drop has the message and the owner has not acknowledged
   * it. `acknowledged`: the owner has it. `unknown`: the drop knows no
   * such receipt (404): it may not keep receipts (a 0.3 drop answers so),
   * the receipt may have expired with the message, or it was never sent.
   */
  status: "unknown" | "held" | "acknowledged";
  /**
   * The owner's reply, when there is one: its signature verified against
   * the owner keys of the verified descriptor and the phrase's receipt id
   * (S19), then opened with the phrase's reply key (S18). A reply that does
   * not verify is discarded unopened; with one address, it rejects the call
   * with `reply-invalid`.
   */
  reply?: OpenedReply;
}

const STATUS = ["unknown", "held", "acknowledged"] as const;

/**
 * Checks a receipt at every address (H32, H35, H41; README), with the
 * phrase `seal` returned or the words as typed. The phrase never leaves
 * the page; the token is in the path.
 */
export async function checkReceipt(
  drop: Drop | Uint8Array,
  phrase: ReceiptPhrase | string,
  options: CheckReceiptOptions = {},
): Promise<ReceiptCheck> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const glue = await senderWasm();
  const own = phrase instanceof ReceiptPhrase ? undefined : await parsePhrase(phrase);
  const words = own ?? (phrase as ReceiptPhrase);
  try {
    const addresses = addressesOf(glue.describe, descriptor, options);
    const answers = await Promise.allSettled(
      addresses.map(async (address) => {
        const r = new LayoutReader(glue.receipt_request(descriptor, phraseBytes(words), address));
        const id = r.raw(32).slice();
        const request = readRequest(r);
        r.finish();
        const response = await exchange(request, options);
        const out = checkResult(
          glue.read_receipt(response.status, response.body),
          response,
          "receipt",
        );
        const status = out.u32();
        const reply = out.optBytes()?.slice();
        out.finish();
        return { id, status, reply };
      }),
    );
    let best = -1;
    let reply: OpenedReply | undefined;
    for (const a of answers) {
      if (a.status === "fulfilled") {
        best = Math.max(best, a.value.status);
        if (reply === undefined && a.value.reply !== undefined) {
          try {
            reply = await openReply(descriptor, a.value.id, a.value.reply, words);
          } catch (e) {
            if (addresses.length === 1) {
              throw e;
            }
          }
        }
      }
    }
    if (best < 0) {
      throw (answers[0] as PromiseRejectedResult).reason;
    }
    const status = STATUS[best];
    if (status === undefined) {
      throw new Error("malformed result from the WebAssembly module");
    }
    return reply === undefined ? { status } : { status, reply };
  } finally {
    own?.wipe();
  }
}

/** Verifies a reply, then opens it; nothing of a reply that fails is returned. */
async function openReply(
  descriptor: Uint8Array,
  id: Uint8Array,
  reply: Uint8Array,
  phrase: ReceiptPhrase,
): Promise<OpenedReply> {
  const glue = await replyWasm();
  const verified = glue.verify_reply(descriptor, id, reply);
  return openReplyEnvelope(phrase, verified.subarray(32));
}

/**
 * @internal Verifies a signed reply against two owner public keys and a
 * receipt id (S19), for the vectors and the conformance suite. Resolves
 * SHA-256 of its envelope and the envelope.
 */
export async function verifyReplyWithKeys(
  ed25519: Uint8Array,
  mlDsa87: Uint8Array,
  id: Uint8Array,
  reply: Uint8Array,
): Promise<{ sha256: Uint8Array; envelope: Uint8Array }> {
  const glue = await replyWasm();
  const out = glue.verify_reply_with(ed25519, mlDsa87, id, reply);
  return { sha256: out.slice(0, 32), envelope: out.slice(32) };
}

/**
 * @internal Opens a reply envelope with the phrase's reply key (S18). Call
 * it only with an envelope whose signature verified.
 */
export async function openReplyEnvelope(
  phrase: ReceiptPhrase,
  envelope: Uint8Array,
): Promise<OpenedReply> {
  const glue = await replyWasm();
  const out = glue.open_reply(phraseBytes(phrase), envelope);
  try {
    const r = new LayoutReader(out);
    const opened = readOpened(r);
    try {
      const profile = r.text();
      const suite = r.text();
      r.finish();
      return { ...opened, profile, suite };
    } catch (e) {
      wipeParts(opened.parts);
      throw e;
    }
  } finally {
    out.fill(0);
  }
}
