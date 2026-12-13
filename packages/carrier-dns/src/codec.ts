// SPDX-License-Identifier: Apache-2.0 OR MIT
// The DNS messages of the DNS carrier (RFC 1035, RFC 6891, RFC 7766), the
// same rules as crates/nightside-discovery/src/dns.rs: the constants and
// the reader both sides share. The sender's side (a TXT query and its
// answer) is in lookup.ts and the name server's (a query read strictly and
// its answer written) in server.ts, so each entry point loads only its
// own. Every read is bounds-checked; a compression pointer must point
// strictly before every label read so far for its name, so a loop or a
// forward pointer is refused; names are at most 255 bytes.
//
// @starside-io/nightside/discovery reads and writes DNS messages inside its
// WebAssembly build, for the `_nightside` record only, and exports no
// codec, so this package has its own.

export const TYPE_TXT = 16;
export const TYPE_OPT = 41;
export const CLASS_IN = 1;
/** The UDP payload size a query advertises, and the most an answer over UDP is made. */
export const EDNS_PAYLOAD_SIZE = 1232;
export const NAME_MAX_WIRE = 255;

export const QR = 0x8000;
export const TC = 0x0200;
export const RD = 0x0100;

/** A DNS message that cannot be read. */
export class DnsMessageError extends Error {
  constructor(
    message: string,
    /** `truncated`, `malformed`, `pointer`, `tc`, `mismatch` or `rcode`. */
    readonly reason: string,
  ) {
    super(message);
    this.name = "DnsMessageError";
  }
}

export const fail = (reason: string, message = `DNS message ${reason}`): never => {
  throw new DnsMessageError(message, reason);
};

export function u16(msg: Uint8Array, pos: number): number {
  if (pos + 2 > msg.length) {
    fail("truncated");
  }
  return ((msg[pos] as number) << 8) | (msg[pos + 1] as number);
}

function u32(msg: Uint8Array, pos: number): number {
  return u16(msg, pos) * 0x10000 + u16(msg, pos + 2);
}

/** Reads a possibly compressed name; its labels as sent and the position after it. */
export function readName(msg: Uint8Array, start: number): [Uint8Array[], number] {
  const labels: Uint8Array[] = [];
  let pos = start;
  let lowest = start;
  let after: number | undefined;
  let wire = 1;
  for (;;) {
    if (pos >= msg.length) {
      fail("truncated");
    }
    const len = msg[pos] as number;
    const kind = len & 0xc0;
    if (kind === 0) {
      if (len === 0) {
        return [labels, after ?? pos + 1];
      }
      if (pos + 1 + len > msg.length) {
        fail("truncated");
      }
      wire += len + 1;
      if (wire > NAME_MAX_WIRE) {
        fail("malformed");
      }
      labels.push(msg.subarray(pos + 1, pos + 1 + len));
      pos += 1 + len;
    } else if (kind === 0xc0) {
      if (pos + 1 >= msg.length) {
        fail("truncated");
      }
      const target = ((len & 0x3f) << 8) | (msg[pos + 1] as number);
      if (target >= lowest) {
        fail("pointer");
      }
      after ??= pos + 2;
      lowest = target;
      pos = target;
    } else {
      fail("malformed");
    }
  }
}

/** Reads label bytes as text, one character per byte. */
export const ascii = new TextDecoder("latin1");
export const lower = (b: Uint8Array): string => ascii.decode(b).toLowerCase();

/** A resource record as read: its owner's labels, type, class, TTL and data, and where it ends. */
export interface Rr {
  name: Uint8Array[];
  type: number;
  klass: number;
  ttl: number;
  rdata: Uint8Array;
  end: number;
}

export function readRr(msg: Uint8Array, start: number): Rr {
  const [name, pos] = readName(msg, start);
  const type = u16(msg, pos);
  const klass = u16(msg, pos + 2);
  const ttl = u32(msg, pos + 4);
  const rdlen = u16(msg, pos + 8);
  const end = pos + 10 + rdlen;
  if (end > msg.length) {
    fail("truncated");
  }
  return { name, type, klass, ttl, rdata: msg.subarray(pos + 10, end), end };
}
