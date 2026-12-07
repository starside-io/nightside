// SPDX-License-Identifier: Apache-2.0 OR MIT
// The byte layouts of crates/nightside-wasm (see its crate documentation),
// the part the drop handler uses. u32 and u64 are little-endian; bytes is a
// u32 length then the bytes; text is bytes holding UTF-8; opt is 0xffffffff
// for no value, else as bytes.

const ABSENT = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** Builds one layout buffer. */
export class LayoutWriter {
  readonly #chunks: Uint8Array[] = [];
  #length = 0;

  u32(value: number): void {
    const chunk = new Uint8Array(4);
    new DataView(chunk.buffer).setUint32(0, value, true);
    this.#push(chunk);
  }

  /** A u64 field; larger values are clamped to 2^64 - 1. */
  u64(value: number | bigint): void {
    const big = BigInt(value);
    const chunk = new Uint8Array(8);
    new DataView(chunk.buffer).setBigUint64(0, big > U64_MAX ? U64_MAX : big, true);
    this.#push(chunk);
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

  texts(values: readonly string[]): void {
    this.u32(values.length);
    for (const value of values) {
      this.text(value);
    }
  }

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
  #offset = 0;

  constructor(input: Uint8Array) {
    this.#input = input;
    this.#view = new DataView(input.buffer, input.byteOffset, input.byteLength);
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

  text(): string {
    return decoder.decode(this.bytes());
  }

  finish(): void {
    if (this.#offset !== this.#input.length) {
      throw new Error("malformed result from the WebAssembly module");
    }
  }
}
