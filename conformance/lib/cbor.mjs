// SPDX-License-Identifier: Apache-2.0 OR MIT
// The smallest CBOR the suite needs, as test code: decoding a manifest from
// a sealed vector, an error body from a drop and the CLI's key file, and
// encoding a key file. Not a protocol codec: no floats, no tags, no
// indefinite lengths, and maps come back as Map with number or string keys.

export function decode(bytes) {
  let at = 0;
  const need = (n) => {
    if (at + n > bytes.length) {
      throw new Error("cbor: truncated");
    }
  };
  const arg = (info) => {
    if (info < 24) {
      return info;
    }
    const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (size === undefined) {
      throw new Error(`cbor: unsupported additional info ${info}`);
    }
    need(size);
    let n = 0n;
    for (let i = 0; i < size; i++) {
      n = (n << 8n) | BigInt(bytes[at++]);
    }
    return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
  };
  const item = () => {
    need(1);
    const head = bytes[at++];
    const major = head >> 5;
    const info = head & 31;
    if (major === 7) {
      const simple = { 20: false, 21: true, 22: null };
      if (!(info in simple)) {
        throw new Error(`cbor: unsupported simple value ${info}`);
      }
      return simple[info];
    }
    const n = arg(info);
    switch (major) {
      case 0:
        return n;
      case 1:
        return typeof n === "bigint" ? -1n - n : -1 - n;
      case 2:
      case 3: {
        need(n);
        const slice = bytes.subarray(at, at + n);
        at += n;
        return major === 2
          ? new Uint8Array(slice)
          : new TextDecoder("utf-8", { fatal: true }).decode(slice);
      }
      case 4:
        return Array.from({ length: n }, item);
      case 5: {
        const map = new Map();
        for (let i = 0; i < n; i++) {
          const key = item();
          map.set(key, item());
        }
        return map;
      }
      default:
        throw new Error(`cbor: unsupported major type ${major}`);
    }
  };
  const value = item();
  if (at !== bytes.length) {
    throw new Error("cbor: trailing bytes");
  }
  return value;
}

function head(major, n) {
  if (n < 24) {
    return [(major << 5) | n];
  }
  for (const [info, size] of [
    [24, 1],
    [25, 2],
    [26, 4],
  ]) {
    if (n < 2 ** (8 * size)) {
      const out = [(major << 5) | info];
      for (let i = size - 1; i >= 0; i--) {
        out.push(Math.floor(n / 2 ** (8 * i)) & 0xff);
      }
      return out;
    }
  }
  throw new Error("cbor: integer too large for this encoder");
}

/**
 * Deterministic encoding (RFC 8949 section 4.2.1) of integers, byte
 * strings, text, arrays and Maps: map keys sorted by their encoded bytes.
 */
export function encode(value) {
  const out = [];
  const put = (v) => {
    if (typeof v === "number") {
      out.push(...(v >= 0 ? head(0, v) : head(1, -1 - v)));
    } else if (v instanceof Uint8Array) {
      out.push(...head(2, v.length), ...v);
    } else if (typeof v === "string") {
      const b = new TextEncoder().encode(v);
      out.push(...head(3, b.length), ...b);
    } else if (Array.isArray(v)) {
      out.push(...head(4, v.length));
      v.forEach(put);
    } else if (v instanceof Map) {
      const entries = [...v].map(([k, x]) => [encode(k), x]);
      entries.sort(([a], [b]) => compare(a, b));
      out.push(...head(5, entries.length));
      for (const [k, x] of entries) {
        out.push(...k);
        put(x);
      }
    } else {
      throw new Error(`cbor: cannot encode ${typeof v}`);
    }
  };
  put(value);
  return new Uint8Array(out);
}

function compare(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}
