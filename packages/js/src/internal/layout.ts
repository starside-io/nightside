// SPDX-License-Identifier: Apache-2.0 OR MIT
// The byte layouts of crates/nightside-wasm (see its crate documentation).
// u32 and u64 are little-endian; bytes is a u32 length then the bytes; text
// is bytes holding UTF-8; opt is 0xffffffff for no value, else as bytes.

const ABSENT = 0xffff_ffff;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** Builds one layout buffer. Byte arrays are referenced, not copied, until `finish`. */
export class LayoutWriter {
  readonly #chunks: Uint8Array[] = [];
  #length = 0;

  u32(value: number): void {
    const chunk = new Uint8Array(4);
    new DataView(chunk.buffer).setUint32(0, value, true);
    this.#push(chunk);
  }

  /** A u64 field, from a non-negative integer. */
  u64(value: number | bigint): void {
    const chunk = new Uint8Array(8);
    new DataView(chunk.buffer).setBigUint64(0, BigInt(value), true);
    this.#push(chunk);
  }

  /** Bytes with no length prefix. */
  raw(value: Uint8Array): void {
    this.#push(value);
  }

  bytes(value: Uint8Array): void {
    if (value.length >= ABSENT) {
      throw new RangeError("a field is too large");
    }
    this.u32(value.length);
    this.#push(value);
  }

  text(value: string): void {
    this.bytes(encoder.encode(value));
  }

  optBytes(value: Uint8Array | undefined): void {
    if (value === undefined) {
      this.u32(ABSENT);
    } else {
      this.bytes(value);
    }
  }

  optText(value: string | undefined): void {
    this.optBytes(value === undefined ? undefined : encoder.encode(value));
  }

  /** The layout in one new buffer, which the caller owns and wipes. */
  finish(): Uint8Array {
    const out = new Uint8Array(this.#length);
    let offset = 0;
    for (const chunk of this.#chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    this.#chunks.length = 0;
    return out;
  }

  #push(chunk: Uint8Array): void {
    this.#chunks.push(chunk);
    this.#length += chunk.length;
  }
}

/** Reads a layout from the front. Byte fields are views into the input. */
export class LayoutReader {
  readonly #input: Uint8Array;
  readonly #view: DataView;
  #offset: number;

  constructor(input: Uint8Array, offset = 0) {
    this.#input = input;
    this.#view = new DataView(input.buffer, input.byteOffset, input.byteLength);
    this.#offset = offset;
  }

  raw(length: number): Uint8Array {
    if (this.#offset + length > this.#input.length) {
      throw new Error("malformed result from the WebAssembly module");
    }
    const out = this.#input.subarray(this.#offset, this.#offset + length);
    this.#offset += length;
    return out;
  }

  u32(): number {
    const at = this.#offset;
    this.raw(4);
    return this.#view.getUint32(at, true);
  }

  /** A u64 field, as a number (exact up to 2^53). */
  u64(): number {
    const at = this.#offset;
    this.raw(8);
    return Number(this.#view.getBigUint64(at, true));
  }

  bytes(): Uint8Array {
    return this.raw(this.u32());
  }

  optBytes(): Uint8Array | undefined {
    const length = this.u32();
    return length === ABSENT ? undefined : this.raw(length);
  }

  text(): string {
    return decoder.decode(this.bytes());
  }

  optText(): string | undefined {
    const length = this.u32();
    return length === ABSENT ? undefined : decoder.decode(this.raw(length));
  }

  list(): string[] {
    const count = this.u32();
    const out: string[] = [];
    for (let i = 0; i < count; i++) {
      out.push(this.text());
    }
    return out;
  }

  finish(): void {
    if (this.#offset !== this.#input.length) {
      throw new Error("malformed result from the WebAssembly module");
    }
  }
}
