// SPDX-License-Identifier: Apache-2.0 OR MIT
// The HTTP carrier for senders: fetch a drop's descriptor, and send one
// sealed envelope to every drop address (spec/carriers/http.md H5, H6, H36
// to H38). Every rule runs in the sender WebAssembly build.

import {
  type AddressOptions,
  type AddressOutcome,
  addressesOf,
  type Drop,
  dropAddresses,
  eachAddress,
  type Outcomes,
  readDrop,
  SendError,
} from "../internal/drop.js";
import { type CallOptions, checkResult, exchange, readRequest } from "../internal/http.js";
import { LayoutReader } from "../internal/layout.js";
import { senderWasm } from "../internal/sender-wasm.js";

export { type AddressOptions, type AddressOutcome, dropAddresses, type Outcomes, SendError };

/** A 2xx body is ignored and an error body is 3 bytes: read no more than this. */
const SEND_RESPONSE_READ = 1024;

export interface DescriptorOptions extends CallOptions {
  /** The owner fingerprint you expect. If the descriptor's differs, it is refused. */
  fingerprint?: string;
}

export interface SendOptions extends CallOptions, AddressOptions {
  /** How many addresses must commit for the send to succeed (H38). Default 1. */
  minDrops?: number;
}

/** An envelope id. */
export interface EnvelopeId {
  /** The envelope id, 32 bytes. */
  id: Uint8Array;
  /** The envelope id as 52 characters of lowercase base32. */
  idText: string;
}

export interface SendResult extends EnvelopeId, Outcomes {}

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

/** @internal Posts a compact envelope to one address (H6). */
export async function postEnvelope(
  descriptor: Uint8Array,
  envelope: Uint8Array,
  address: string,
  options: CallOptions,
): Promise<void> {
  const glue = await senderWasm();
  const r = new LayoutReader(glue.send_request(descriptor, envelope, address));
  r.raw(32);
  r.text();
  const request = readRequest(r);
  r.finish();
  const response = await exchange({ ...request, body: envelope }, options, SEND_RESPONSE_READ);
  checkResult(glue.read_send(response.status, response.body), response, "send").finish();
}

/**
 * Sends one compact envelope (`POST {addr}/messages`) to every address of
 * `dropAddresses` at once (H38); over an address's compact cap it fails
 * there with `over-compact-cap`, nothing sent. Resolves when `minDrops`
 * answered 2xx; else rejects with a SendError, or, with one address, with
 * its own error (a CarrierError for a status).
 */
export async function send(
  drop: Drop | Uint8Array,
  sealed: { envelope: Uint8Array } | Uint8Array,
  options: SendOptions = {},
): Promise<SendResult> {
  const descriptor = drop instanceof Uint8Array ? drop : drop.bytes;
  const envelope = sealed instanceof Uint8Array ? sealed : sealed.envelope;
  const glue = await senderWasm();
  const addresses = addressesOf(glue.describe, descriptor, options);
  return eachAddress<SendResult>(
    addresses,
    options.minDrops,
    (address) => postEnvelope(descriptor, envelope, address, options),
    await envelopeIdOf(envelope),
  );
}

/** @internal The id of a compact envelope. */
export async function envelopeIdOf(envelope: Uint8Array): Promise<EnvelopeId> {
  const r = new LayoutReader((await senderWasm()).envelope_pieces(envelope));
  return { id: r.raw(32).slice(), idText: new TextDecoder().decode(r.raw(52)) };
}
