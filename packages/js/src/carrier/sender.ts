// SPDX-License-Identifier: Apache-2.0 OR MIT
// The HTTP carrier for senders: fetch a drop's descriptor, and send one
// sealed envelope to it (spec/carriers/http.md H5, H6). Every rule runs in
// the sender WebAssembly build.

import { type Drop, readDrop } from "../internal/drop.js";
import { type CallOptions, checkResult, exchange, readRequest } from "../internal/http.js";
import { LayoutReader } from "../internal/layout.js";
import { senderWasm } from "../internal/sender-wasm.js";

/** A 2xx body is ignored and an error body is 3 bytes: read no more than this. */
const SEND_RESPONSE_READ = 1024;

export interface DescriptorOptions extends CallOptions {
  /** The owner fingerprint you expect. If the descriptor's differs, it is refused. */
  fingerprint?: string;
}

/**
 * Fetches `/.well-known/nightside` on the origin of a carrier address or an
 * origin, and verifies both owner signatures (and the pinned fingerprint, if
 * given) before returning anything. The origin must be `https`, or `http`
 * with a `.onion` host.
 */
export async function getDescriptor(
  where: string | URL,
  options: DescriptorOptions = {},
): Promise<Drop> {
  const glue = await senderWasm();
  const url = glue.descriptor_url(String(where));
  const response = await exchange({ method: "GET", url, headers: [] }, options);
  const out = glue.read_descriptor(response.status, response.body, options.fingerprint);
  return readDrop(checkResult(out, response, "descriptor"), response.body);
}

export interface SendOptions extends CallOptions {
  /**
   * The carrier address to send to; it must be one the descriptor lists.
   * Default: the first `http` address. An `onion` address is used only when
   * given here.
   */
  address?: string;
}

export interface SendResult {
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
  /** The envelope id as 52 characters of lowercase base32. */
  idText: string;
}

/**
 * Sends one compact envelope to the drop (`POST {addr}/messages`). The
 * descriptor's signatures are verified again first, and an envelope over the
 * drop's compact cap is refused before anything is sent. Any 2xx means the
 * envelope is committed; its body is ignored. Another status rejects with a
 * CarrierError.
 */
export async function send(
  drop: Drop | Uint8Array,
  sealed: { envelope: Uint8Array } | Uint8Array,
  options: SendOptions = {},
): Promise<SendResult> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const envelope = sealed instanceof Uint8Array ? sealed : sealed.envelope;
  const glue = await senderWasm();
  const r = new LayoutReader(glue.send_request(descriptor, envelope, options.address));
  const id = r.raw(32).slice();
  const idText = r.text();
  const request = readRequest(r);
  r.finish();
  const response = await exchange({ ...request, body: envelope }, options, SEND_RESPONSE_READ);
  checkResult(glue.read_send(response.status, response.body), response, "send").finish();
  return { id, idText };
}
