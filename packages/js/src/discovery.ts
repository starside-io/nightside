// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/discovery: the addresses a person shares instead
// of a drop URL (spec/discovery.md): a key address `ns1:{fingerprint}@{host}`
// and a name address `{local}@{domain}`, resolved to a verified drop.
// Addresses, the `_nightside` TXT record and the DNS over HTTPS messages
// are read in the discovery WebAssembly build (nightside-discovery), and
// the descriptor is verified in the sender build; both load on the first
// call, never at import.

import { getDescriptor } from "./carrier/sender.js";
import { discoveryWasm } from "./internal/discovery-wasm.js";
import type { Drop } from "./internal/drop.js";
import { FingerprintMismatchError, NightsideError } from "./internal/errors.js";
import { type CallOptions, exchange } from "./internal/http.js";
import { LayoutReader } from "./internal/layout.js";

export { setDiscoveryWasm } from "./internal/discovery-wasm.js";
export type { Drop, DropCarrier, DropLimits } from "./internal/drop.js";
export { FingerprintMismatchError, NightsideError } from "./internal/errors.js";
export { type CallOptions, CarrierError } from "./internal/http.js";

/** A drop URL (spec/discovery.md D1): `https://` or `http://`, as given. */
export interface DropUrlAddress {
  readonly kind: "drop-url";
  /** The URL exactly as given. */
  readonly url: string;
}

/** A key address (D2): `ns1:{fingerprint}@{host}`. */
export interface KeyAddress {
  readonly kind: "key";
  /** The canonical form, all lowercase. */
  readonly address: string;
  /** The owner fingerprint the descriptor must have, 52 characters. */
  readonly fingerprint: string;
  /** The host, in A-label form. */
  readonly host: string;
  /** Where the descriptor is: `https://{host}/.well-known/nightside`, or `http://` for an onion host. */
  readonly descriptorUrl: string;
  /** Whether the host is an onion address. */
  readonly onion: boolean;
}

/** A name address (D3): `{local}@{domain}`, looked up in DNS. */
export interface NameAddress {
  readonly kind: "name";
  /** The canonical form, all lowercase. */
  readonly address: string;
  /** The TXT record looked up: `{local}._nightside.{domain}`. */
  readonly recordName: string;
}

/** One of the three forms of D1. */
export type Address = DropUrlAddress | KeyAddress | NameAddress;

/**
 * Tells the three address forms apart by their first characters and
 * parses the one it is (D1 to D4). Rejects with `address-invalid` (its
 * `reason` the rule, such as `NotAnAddress` or `ULabel`) for anything
 * else. Domains are taken in A-label form only (`xn--`): convert a name
 * with other characters with IDNA2008 first (D4). Nothing is trimmed.
 */
export async function parseAddress(text: string): Promise<Address> {
  const glue = await discoveryWasm();
  const r = new LayoutReader(glue.parse_address(text));
  const kind = r.u32();
  let address: Address;
  if (kind === 0) {
    address = { kind: "drop-url", url: r.text() };
  } else if (kind === 1) {
    const canonical = r.text();
    const fingerprint = new TextDecoder().decode(r.raw(52));
    const host = r.text();
    const descriptorUrl = r.text();
    const onion = r.u32() === 1;
    address = { kind: "key", address: canonical, fingerprint, host, descriptorUrl, onion };
  } else {
    const canonical = r.text();
    address = { kind: "name", address: canonical, recordName: r.text() };
  }
  r.finish();
  return Object.freeze(address);
}

export interface ResolveOptions extends CallOptions {
  /**
   * The DNS over HTTPS server that looks up a name address (RFC 8484): an
   * `https` URL such as `https://dns.example/dns-query`. The query goes to
   * it as a `POST` of `application/dns-message`, through `fetch`. There is
   * no default: without it, a name address is refused before any request
   * (`doh-required`, D5, decision 7). The server learns the name looked up
   * (`tips._nightside.example.com`), so it learns that someone is about to
   * write to that address; in a browser it is one more origin the page
   * contacts. Key addresses and drop URLs need none.
   */
  doh?: string | URL;
  /**
   * The owner fingerprint the person got elsewhere (printed, read aloud, a
   * separate site), 52 characters. It must equal the key address's, or the
   * record's `k` (checked before the descriptor is fetched), and the
   * descriptor's; otherwise the call rejects with a
   * FingerprintMismatchError that carries both values (D3 step 4, D6).
   */
  fingerprint?: string;
  /**
   * Use the record's onion address `o` (spec/carriers/onion.md, O4), as a
   * page in Tor Browser would. Default: the clearnet address `d`. Either
   * missing from the record is `record-invalid` (`NoAddressForRoute`).
   */
  onion?: boolean;
}

/** A drop reached from an address. */
export interface Resolved {
  /** The address, parsed. */
  readonly address: Address;
  /** The verified drop: both owner signatures checked, the fingerprint pinned. */
  readonly drop: Drop;
  /**
   * The URL the descriptor was fetched from: pass it as `to` to `send` and
   * the upload client, so an onion address keeps its message on an onion
   * address (O4).
   */
  readonly to: string;
  /**
   * For a name address, whether the DNS over HTTPS server said it validated
   * the answer with DNSSEC (the AD bit, D6). Shown to the person is better
   * than not: without DNSSEC the record is only as trustworthy as the DNS
   * provider and the path to the resolver. Absent for the other forms.
   */
  readonly authenticated?: boolean;
}

/** The largest DNS message (RFC 1035): read no more than this from the server. */
const DNS_MESSAGE_MAX = 65_535;

const CHECK_DESCRIPTOR = 0;
const CHECK_RECORD = 1;
const CHECK_PIN = 2;

/**
 * Runs a fingerprint check of nightside-discovery, and on a mismatch
 * rejects with both values.
 */
function checkFingerprint(
  glue: Awaited<ReturnType<typeof discoveryWasm>>,
  kind: number,
  expected: string,
  found: string,
  what: string,
): void {
  try {
    glue.check_fingerprint(kind, expected, found);
  } catch (e) {
    if (e instanceof NightsideError && e.code === "fingerprint-mismatch") {
      throw new FingerprintMismatchError(
        `${what} ${found} is not the expected fingerprint ${expected}; nothing sealed or sent`,
        expected,
        found,
        e.reason,
      );
    }
    throw e;
  }
}

/**
 * Turns a drop URL, a key address or a name address into a verified drop
 * (spec/discovery.md D1 to D6):
 *
 * - a drop URL: the descriptor on its origin (H5), as `getDescriptor`;
 * - a key address: the descriptor on its host, whose fingerprint must be
 *   the address's (D2);
 * - a name address: the `_nightside` TXT record looked up through
 *   `options.doh` (D5), then the descriptor it points to, whose
 *   fingerprint must be the record's `k` (D3). An answer the server
 *   reports as bogus (SERVFAIL) is refused (`lookup-failed`), and so is
 *   anything but exactly one `v=ns1` record (`record-invalid`).
 *
 * Both owner signatures are verified, and `options.fingerprint` checked,
 * before anything is returned. The record is never cached.
 */
export async function resolve(text: string, options: ResolveOptions = {}): Promise<Resolved> {
  const glue = await discoveryWasm();
  const address = await parseAddress(text);
  const pin = options.fingerprint;
  const call: CallOptions = {};
  if (options.fetch !== undefined) {
    call.fetch = options.fetch;
  }
  if (options.signal !== undefined) {
    call.signal = options.signal;
  }

  if (address.kind === "drop-url") {
    const drop = await getDescriptor(address.url, call);
    if (pin !== undefined) {
      checkFingerprint(glue, CHECK_DESCRIPTOR, pin, drop.fingerprint, "the descriptor fingerprint");
    }
    return Object.freeze({ address, drop, to: address.url });
  }

  if (address.kind === "key") {
    if (pin !== undefined) {
      // Both given and different: stop before any request (decision 6).
      checkFingerprint(glue, CHECK_PIN, pin, address.fingerprint, "the key address fingerprint");
    }
    const drop = await getDescriptor(address.descriptorUrl, call);
    checkFingerprint(
      glue,
      CHECK_DESCRIPTOR,
      address.fingerprint,
      drop.fingerprint,
      "the descriptor fingerprint",
    );
    return Object.freeze({ address, drop, to: address.descriptorUrl });
  }

  const doh = dohUrl(options.doh);
  const query = glue.dns_query(address.recordName);
  const response = await exchange(
    {
      method: "POST",
      url: doh,
      headers: [
        ["Content-Type", "application/dns-message"],
        ["Accept", "application/dns-message"],
      ],
      body: query,
    },
    call,
    DNS_MESSAGE_MAX + 1,
  ).catch((e) => {
    if (call.signal?.aborted) {
      throw e;
    }
    throw new NightsideError("the DNS over HTTPS server could not be reached", "lookup-failed", {
      cause: e,
    });
  });
  if (response.status !== 200) {
    throw new NightsideError(
      `the DNS over HTTPS server answered ${response.status}`,
      "lookup-failed",
    );
  }
  if (response.body.length > DNS_MESSAGE_MAX) {
    throw new NightsideError(
      "the DNS over HTTPS answer is longer than a DNS message",
      "lookup-failed",
    );
  }
  const found = new LayoutReader(
    glue.lookup(response.body, address.recordName, options.onion === true ? 2 : 0),
  );
  const authenticated = found.u32() === 1;
  const k = new TextDecoder().decode(found.raw(52));
  const url = found.text();
  found.finish();
  if (pin !== undefined) {
    // D3 step 4: before the descriptor is fetched.
    checkFingerprint(glue, CHECK_PIN, pin, k, "the DNS record's fingerprint");
  }
  const drop = await getDescriptor(url, call);
  checkFingerprint(glue, CHECK_RECORD, k, drop.fingerprint, "the descriptor fingerprint");
  return Object.freeze({ address, drop, to: url, authenticated });
}

/** The DoH server URL: given, and `https`. */
function dohUrl(doh: string | URL | undefined): string {
  if (doh === undefined) {
    throw new NightsideError(
      "a name address needs a DNS over HTTPS server (the doh option), and there is no default; nothing was looked up. Use a key address or a drop URL instead",
      "doh-required",
    );
  }
  let url: URL;
  try {
    url = new URL(String(doh));
  } catch {
    throw new NightsideError("the doh option is not a URL; nothing was looked up", "doh-required");
  }
  if (url.protocol !== "https:") {
    throw new NightsideError(
      "the doh option must be an https URL (RFC 8484); nothing was looked up",
      "doh-required",
    );
  }
  return url.href;
}
