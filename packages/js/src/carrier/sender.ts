// SPDX-License-Identifier: Apache-2.0 OR MIT
// The HTTP carrier for senders: fetch a drop's descriptor, and send one
// sealed envelope to it (spec/carriers/http.md H5, H6). Every rule runs in
// the sender WebAssembly build.

import { type Drop, readDrop } from "../internal/drop.js";
import { NightsideError } from "../internal/errors.js";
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
   * Default: the first `http` address, or the first `onion` address when
   * `to` is an onion address. Otherwise an `onion` address is used only
   * when given here.
   */
  address?: string;
  /**
   * The `to` the user gave: the drop URL `getDescriptor` was called with
   * (spec/carriers/onion.md, O4). When its host ends in `.onion`, the
   * envelope goes to the first address of the descriptor's first `onion`
   * carrier, never to an `http` address: with none listed, or with an
   * `address` that is not an `onion` address of the descriptor, the call
   * fails with `address-refused` before anything is sent. Any other `to`
   * changes nothing.
   */
  to?: string | URL;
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
 * drop's compact cap is refused before anything is sent. With an onion
 * `to`, only an onion address is used (`SendOptions.to`). Any 2xx means the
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
  const address = sendAddress(glue.describe, descriptor, options);
  const r = new LayoutReader(glue.send_request(descriptor, envelope, address));
  const id = r.raw(32).slice();
  const idText = r.text();
  const request = readRequest(r);
  r.finish();
  const response = await exchange({ ...request, body: envelope }, options, SEND_RESPONSE_READ);
  checkResult(glue.read_send(response.status, response.body), response, "send").finish();
  return { id, idText };
}

/**
 * The address option to pass to the module: `options.address`, or for an
 * onion `to` the onion address O4 picks. Shared with the upload client.
 */
export function sendAddress(
  describe: (descriptor: Uint8Array) => Uint8Array,
  descriptor: Uint8Array,
  options: Pick<SendOptions, "address" | "to">,
): string | undefined {
  return isOnion(options.to)
    ? onionAddress(describe(descriptor), descriptor, options.address)
    : options.address;
}

const refused = (message: string) => new NightsideError(message, "address-refused");

/** Whether `to` is given and its host ends in `.onion`. A `to` that is not a URL is refused. */
function isOnion(to: string | URL | undefined): boolean {
  if (to === undefined) {
    return false;
  }
  let host: string;
  try {
    host = (to instanceof URL ? to : new URL(to)).hostname;
  } catch {
    throw refused("the `to` given is not a URL; nothing sent");
  }
  return /\.onion\.?$/.test(host);
}

/**
 * The address for an onion `to` (spec/carriers/onion.md, O4): `address`
 * when it is an `onion` address of the descriptor, else, when none is
 * given, the descriptor's first `onion` address. The addresses are read
 * from the descriptor bytes the module verifies, never from a Drop object.
 */
function onionAddress(layout: Uint8Array, descriptor: Uint8Array, address?: string): string {
  const onion = readDrop(new LayoutReader(layout), descriptor).carriers.filter(
    (c) => c.kind === "onion",
  );
  if (address !== undefined) {
    if (onion.some((c) => c.address === address)) {
      return address;
    }
    throw refused(
      "the `to` given is an onion address, so the address given must be an onion address the descriptor lists; nothing sent",
    );
  }
  const first = onion[0];
  if (first === undefined) {
    throw refused(
      "the `to` given is an onion address and the descriptor lists no onion address; nothing sent, and http is not used instead",
    );
  }
  return first.address;
}
