// SPDX-License-Identifier: Apache-2.0 OR MIT
// The project's own QR symbol encoder (spec/carriers/qr.md, decision 8):
// one alphanumeric segment, versions 1 to 40, levels L, M, Q and H,
// Reed-Solomon over GF(256), the eight masks with the penalty scoring,
// format and version information (ISO/IEC 18004). Error correction
// coding, not cryptography. The same encoder as nightside-carriers'
// `qr::encode`: both give the identical matrix (test-vectors/v1/qr/).

import { MAX_FRAME_BYTES, MAX_FRAMING, QrError } from "./frame.js";

/** An error correction level. M is the writer's default; Q for print. */
export type Level = "L" | "M" | "Q" | "H";

/** A QR symbol: its module matrix, without the quiet zone. */
export interface QrSymbol {
  /** 1 to 40. */
  version: number;
  level: Level;
  /** The mask chosen by the penalty scoring, 0 to 7. */
  mask: number;
  /** Modules per side, `4 * version + 17`. */
  size: number;
  /** Every module, row by row from the top: 1 dark, 0 light. */
  modules: Uint8Array;
}

const ROW: Record<Level, number> = { L: 0, M: 1, Q: 2, H: 3 };
const FORMAT_BITS: Record<Level, number> = { L: 1, M: 0, Q: 3, H: 2 };

// Error correction codewords per block, and blocks, by level and version
// (table 9).
const ECC_PER_BLOCK = [
  [
    0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30,
    30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
  ],
  [
    0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
  ],
  [
    0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30,
    30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
  ],
  [
    0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30,
    30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
  ],
];
const BLOCKS = [
  [
    0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14,
    15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
  ],
  [
    0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25,
    26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
  ],
  [
    0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34,
    34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68,
  ],
  [
    0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37,
    40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81,
  ],
];

const ALPHANUMERIC = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

const tableAt = (table: number[][], level: Level, version: number) =>
  table[ROW[level]]?.[version] ?? 0;

function rawDataModules(version: number): number {
  let result = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const align = Math.floor(version / 7) + 2;
    result -= (25 * align - 10) * align - 55;
    if (version >= 7) {
      result -= 36;
    }
  }
  return result;
}

function dataCodewords(version: number, level: Level): number {
  return (
    Math.floor(rawDataModules(version) / 8) -
    tableAt(ECC_PER_BLOCK, level, version) * tableAt(BLOCKS, level, version)
  );
}

const countBits = (version: number) => (version <= 9 ? 9 : version <= 26 ? 11 : 13);

const segmentBits = (version: number, chars: number) =>
  4 + countBits(version) + 11 * Math.floor(chars / 2) + 6 * (chars % 2);

/** The most alphanumeric characters a symbol of `version` holds at `level` (table 7). */
export function alphanumericCapacity(version: number, level: Level): number {
  if (!Number.isInteger(version) || version < 1 || version > 40) {
    return 0;
  }
  const bits = dataCodewords(version, level) * 8 - 4 - countBits(version);
  const chars = Math.floor(bits / 11) * 2 + (bits % 11 >= 6 ? 1 : 0);
  return Math.min(chars, (1 << countBits(version)) - 1);
}

/**
 * The largest `F` for `level`: the payload bytes whose frame, with the
 * most framing, fits one version 40 symbol (Q3 step 1). 2,667 at L, 2,101
 * at M, 1,495 at Q, 1,140 at H.
 */
export function maxFrameBytes(level: Level): number {
  const chars = alphanumericCapacity(40, level) - MAX_FRAMING;
  return Math.min(Math.floor((chars * 5) / 8), MAX_FRAME_BYTES);
}

/** GF(256) multiplication modulo 0x11D. */
function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function rsDivisor(degree: number): Uint8Array {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMul(result[j] ?? 0, root);
      if (j + 1 < degree) {
        result[j] = (result[j] ?? 0) ^ (result[j + 1] ?? 0);
      }
    }
    root = gfMul(root, 0x02);
  }
  return result;
}

function rsRemainder(data: Uint8Array, divisor: Uint8Array): Uint8Array {
  const result = new Uint8Array(divisor.length);
  for (const b of data) {
    const factor = b ^ (result[0] ?? 0);
    result.copyWithin(0, 1);
    result[result.length - 1] = 0;
    for (let i = 0; i < result.length; i++) {
      result[i] = (result[i] ?? 0) ^ gfMul(divisor[i] ?? 0, factor);
    }
  }
  return result;
}

function dataStream(values: number[], version: number, level: Level): Uint8Array {
  const capacity = dataCodewords(version, level) * 8;
  const bits: number[] = [];
  const push = (value: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((value >>> i) & 1);
    }
  };
  push(0b0010, 4);
  push(values.length, countBits(version));
  for (let i = 0; i + 1 < values.length; i += 2) {
    push((values[i] ?? 0) * 45 + (values[i + 1] ?? 0), 11);
  }
  if (values.length % 2 === 1) {
    push(values[values.length - 1] ?? 0, 6);
  }
  const terminator = Math.min(capacity - bits.length, 4);
  for (let i = 0; i < terminator; i++) {
    bits.push(0);
  }
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }
  const out = new Uint8Array(capacity / 8);
  for (let i = 0; i < bits.length; i++) {
    out[i >>> 3] = (out[i >>> 3] ?? 0) | ((bits[i] ?? 0) << (7 - (i & 7)));
  }
  for (let i = bits.length / 8, pad = 0; i < out.length; i++, pad ^= 1) {
    out[i] = pad === 0 ? 0xec : 0x11;
  }
  return out;
}

function interleave(data: Uint8Array, version: number, level: Level): Uint8Array {
  const numBlocks = tableAt(BLOCKS, level, version);
  const eccLen = tableAt(ECC_PER_BLOCK, level, version);
  const raw = Math.floor(rawDataModules(version) / 8);
  const shortBlocks = numBlocks - (raw % numBlocks);
  const shortLen = Math.floor(raw / numBlocks);
  const divisor = rsDivisor(eccLen);
  const blocks: Uint8Array[] = [];
  let k = 0;
  for (let i = 0; i < numBlocks; i++) {
    const len = shortLen - eccLen + (i < shortBlocks ? 0 : 1);
    const dat = data.subarray(k, k + len);
    k += len;
    const ecc = rsRemainder(dat, divisor);
    const block = new Uint8Array(shortLen + 1);
    block.set(dat, 0);
    // A short block has a placeholder after its data, which is no codeword.
    block.set(ecc, shortLen + 1 - eccLen);
    blocks.push(block);
  }
  const result = new Uint8Array(raw);
  let n = 0;
  for (let i = 0; i <= shortLen; i++) {
    blocks.forEach((block, j) => {
      if (i !== shortLen - eccLen || j >= shortBlocks) {
        result[n++] = block[i] ?? 0;
      }
    });
  }
  return result;
}

function alignmentPositions(version: number): number[] {
  if (version === 1) {
    return [];
  }
  const count = Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + count * 3 + 5) / (count * 4 - 4)) * 2;
  const size = version * 4 + 17;
  const rest: number[] = [];
  for (let i = 1, pos = size - 7; i < count; i++, pos -= step) {
    rest.unshift(pos);
  }
  return [6, ...rest];
}

class Grid {
  readonly size: number;
  readonly modules: Uint8Array;
  readonly isFunction: Uint8Array;

  constructor(size: number) {
    this.size = size;
    this.modules = new Uint8Array(size * size);
    this.isFunction = new Uint8Array(size * size);
  }

  setFunction(x: number, y: number, dark: boolean) {
    this.modules[y * this.size + x] = dark ? 1 : 0;
    this.isFunction[y * this.size + x] = 1;
  }

  get(x: number, y: number): number {
    return this.modules[y * this.size + x] ?? 0;
  }

  finder(cx: number, cy: number) {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        const x = cx + dx;
        const y = cy + dy;
        if (x >= 0 && x < this.size && y >= 0 && y < this.size) {
          this.setFunction(x, y, dist !== 2 && dist !== 4);
        }
      }
    }
  }

  alignment(cx: number, cy: number) {
    for (let dy = -2; dy <= 2; dy++) {
      for (let dx = -2; dx <= 2; dx++) {
        this.setFunction(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }
  }

  format(level: Level, mask: number) {
    const data = (FORMAT_BITS[level] << 3) | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    const bits = ((data << 10) | rem) ^ 0x5412;
    const bit = (i: number) => ((bits >>> i) & 1) === 1;
    const size = this.size;
    for (let i = 0; i <= 5; i++) {
      this.setFunction(8, i, bit(i));
    }
    this.setFunction(8, 7, bit(6));
    this.setFunction(8, 8, bit(7));
    this.setFunction(7, 8, bit(8));
    for (let i = 9; i < 15; i++) {
      this.setFunction(14 - i, 8, bit(i));
    }
    for (let i = 0; i < 8; i++) {
      this.setFunction(size - 1 - i, 8, bit(i));
    }
    for (let i = 8; i < 15; i++) {
      this.setFunction(8, size - 15 + i, bit(i));
    }
    this.setFunction(8, size - 8, true);
  }

  versionInfo(version: number) {
    if (version < 7) {
      return;
    }
    let rem = version;
    for (let i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    }
    const bits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const a = this.size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      this.setFunction(a, b, dark);
      this.setFunction(b, a, dark);
    }
  }

  functionPatterns(version: number, level: Level) {
    const size = this.size;
    for (let i = 0; i < size; i++) {
      this.setFunction(6, i, i % 2 === 0);
      this.setFunction(i, 6, i % 2 === 0);
    }
    this.finder(3, 3);
    this.finder(size - 4, 3);
    this.finder(3, size - 4);
    const align = alignmentPositions(version);
    const last = align.length - 1;
    align.forEach((x, i) => {
      align.forEach((y, j) => {
        const corner = (i === 0 && (j === 0 || j === last)) || (i === last && j === 0);
        if (!corner) {
          this.alignment(x, y);
        }
      });
    });
    this.format(level, 0);
    this.versionInfo(version);
  }

  codewords(data: Uint8Array) {
    const size = this.size;
    const total = data.length * 8;
    let i = 0;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) {
        right = 5;
      }
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const upward = ((right + 1) & 2) === 0;
          const y = upward ? size - 1 - vert : vert;
          if (this.isFunction[y * size + x] === 0 && i < total) {
            this.modules[y * size + x] = ((data[i >>> 3] ?? 0) >>> (7 - (i & 7))) & 1;
            i++;
          }
        }
      }
    }
  }

  applyMask(mask: number) {
    const size = this.size;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        let flip: boolean;
        switch (mask) {
          case 0:
            flip = (x + y) % 2 === 0;
            break;
          case 1:
            flip = y % 2 === 0;
            break;
          case 2:
            flip = x % 3 === 0;
            break;
          case 3:
            flip = (x + y) % 3 === 0;
            break;
          case 4:
            flip = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
            break;
          case 5:
            flip = ((x * y) % 2) + ((x * y) % 3) === 0;
            break;
          case 6:
            flip = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
            break;
          default:
            flip = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
        }
        const at = y * size + x;
        if (flip && this.isFunction[at] === 0) {
          this.modules[at] = (this.modules[at] ?? 0) ^ 1;
        }
      }
    }
  }

  penalty(): number {
    const size = this.size;
    let result = 0;
    for (let line = 0; line < 2; line++) {
      for (let a = 0; a < size; a++) {
        const finder = new Finder(size);
        let color = 0;
        let run = 0;
        for (let b = 0; b < size; b++) {
          const dark = line === 0 ? this.get(b, a) : this.get(a, b);
          if (dark === color) {
            run++;
            if (run === 5) {
              result += 3;
            } else if (run > 5) {
              result += 1;
            }
          } else {
            finder.add(run);
            if (color === 0) {
              result += finder.count() * 40;
            }
            color = dark;
            run = 1;
          }
        }
        result += finder.terminate(color, run) * 40;
      }
    }
    for (let y = 0; y < size - 1; y++) {
      for (let x = 0; x < size - 1; x++) {
        const c = this.get(x, y);
        if (c === this.get(x + 1, y) && c === this.get(x, y + 1) && c === this.get(x + 1, y + 1)) {
          result += 3;
        }
      }
    }
    let dark = 0;
    for (const m of this.modules) {
      dark += m;
    }
    const total = size * size;
    const k = Math.max(Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1, 0);
    return result + k * 10;
  }
}

/** The run history behind the finder-like pattern penalty. */
class Finder {
  readonly size: number;
  readonly history = [0, 0, 0, 0, 0, 0, 0];

  constructor(size: number) {
    this.size = size;
  }

  add(run: number) {
    const r = this.history[0] === 0 ? run + this.size : run;
    this.history.pop();
    this.history.unshift(r);
  }

  count(): number {
    const [h0 = 0, n = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0] = this.history;
    const core = n > 0 && h2 === n && h3 === n * 3 && h4 === n && h5 === n;
    return (core && h0 >= n * 4 && h6 >= n ? 1 : 0) + (core && h6 >= n * 4 && h0 >= n ? 1 : 0);
  }

  terminate(color: number, run: number): number {
    let r = run;
    if (color === 1) {
      this.add(r);
      r = 0;
    }
    this.add(r + this.size);
    return this.count();
  }
}

/**
 * Encodes `text` as one alphanumeric segment in the smallest version that
 * holds it at `level` (never raised), with the mask of lowest penalty, the
 * lowest numbered on a tie. Throws a QrError: `not-alphanumeric` for a
 * character outside the alphanumeric set, `too-long` for a text no
 * version 40 symbol holds at `level`.
 */
export function encode(text: string, level: Level = "M"): QrSymbol {
  if (!(level in ROW)) {
    throw new TypeError("level must be L, M, Q or H");
  }
  const values: number[] = [];
  for (const c of text) {
    const v = ALPHANUMERIC.indexOf(c);
    if (v < 0) {
      throw new QrError(
        "not-alphanumeric",
        "the text has a character outside the QR alphanumeric set",
      );
    }
    values.push(v);
  }
  let version = 0;
  for (let v = 1; v <= 40; v++) {
    if (
      values.length < 1 << countBits(v) &&
      segmentBits(v, values.length) <= dataCodewords(v, level) * 8
    ) {
      version = v;
      break;
    }
  }
  if (version === 0) {
    throw new QrError(
      "too-long",
      "the text is longer than the largest QR code holds at this level",
    );
  }
  const codewords = interleave(dataStream(values, version, level), version, level);
  const size = version * 4 + 17;
  const grid = new Grid(size);
  grid.functionPatterns(version, level);
  grid.codewords(codewords);
  let best = 0;
  let bestScore = Number.POSITIVE_INFINITY;
  for (let mask = 0; mask < 8; mask++) {
    grid.applyMask(mask);
    grid.format(level, mask);
    const score = grid.penalty();
    if (score < bestScore) {
      bestScore = score;
      best = mask;
    }
    grid.applyMask(mask);
  }
  grid.applyMask(best);
  grid.format(level, best);
  return { version, level, mask: best, size, modules: grid.modules };
}
