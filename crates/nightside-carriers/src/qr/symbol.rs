// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The project's own QR symbol encoder (spec/carriers/qr.md, decision 8):
//! one alphanumeric segment, versions 1 to 40, error correction levels L,
//! M, Q and H, as ISO/IEC 18004 defines the symbol: the bit stream (7.4),
//! Reed-Solomon error correction over GF(256) with the polynomial 0x11D
//! (7.5), the function patterns, data placement (7.7), the eight masks
//! with the penalty scoring of 7.8.3, and the format and version
//! information (7.9, 7.10).
//!
//! The level is never raised and the version is the smallest that holds
//! the text, so the same text and level give the same symbol everywhere.
//! packages/carrier-qr has the same encoder in JavaScript; both must give
//! the identical matrix (test-vectors/v1/qr/).

use alloc::vec;
use alloc::vec::Vec;

use super::frame::{MAX_FRAME_BYTES, MAX_FRAMING};

/// The smallest version.
pub const MIN_VERSION: u8 = 1;
/// The largest version.
pub const MAX_VERSION: u8 = 40;

/// An error correction level (ISO/IEC 18004, 7.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// About 7% of codewords can be restored.
    L,
    /// About 15%: the writer's default (Q4, decision 5).
    M,
    /// About 25%: for print that may be folded or worn.
    Q,
    /// About 30%.
    H,
}

impl Level {
    /// Every level, L first.
    pub const ALL: [Self; 4] = [Self::L, Self::M, Self::Q, Self::H];

    /// The letter, `L`, `M`, `Q` or `H`.
    pub const fn letter(self) -> char {
        match self {
            Self::L => 'L',
            Self::M => 'M',
            Self::Q => 'Q',
            Self::H => 'H',
        }
    }

    /// The level of a letter, either case.
    pub fn from_letter(text: &str) -> Option<Self> {
        match text {
            "L" | "l" => Some(Self::L),
            "M" | "m" => Some(Self::M),
            "Q" | "q" => Some(Self::Q),
            "H" | "h" => Some(Self::H),
            _ => None,
        }
    }

    const fn row(self) -> usize {
        match self {
            Self::L => 0,
            Self::M => 1,
            Self::Q => 2,
            Self::H => 3,
        }
    }

    /// The two bits of the format information (table 12).
    const fn format_bits(self) -> u32 {
        match self {
            Self::L => 1,
            Self::M => 0,
            Self::Q => 3,
            Self::H => 2,
        }
    }
}

/// Error correction codewords per block, by level and version (table 9).
const ECC_PER_BLOCK: [[u8; 41]; 4] = [
    [
        0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28,
        30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28,
        28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    ],
    [
        0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30,
        30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
];

/// Error correction blocks, by level and version (table 9).
const BLOCKS: [[u8; 41]; 4] = [
    [
        0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13,
        14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
    ],
    [
        0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21,
        23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
    ],
    [
        0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29,
        34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68,
    ],
    [
        0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32,
        35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81,
    ],
];

/// The alphanumeric character set (table 5), in value order.
const ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Why a text cannot be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// A character is outside the alphanumeric set (`0` to `9`, `A` to
    /// `Z`, space, `$`, `%`, `*`, `+`, `-`, `.`, `/`, `:`).
    NotAlphanumeric,
    /// The text is longer than a version 40 symbol holds at this level.
    TooLong,
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotAlphanumeric => "the text has a character outside the QR alphanumeric set",
            Self::TooLong => "the text is longer than the largest QR code holds at this level",
        })
    }
}

/// A QR symbol: its module matrix, without the quiet zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    version: u8,
    level: Level,
    mask: u8,
    size: usize,
    modules: Vec<bool>,
}

impl Symbol {
    /// The version, 1 to 40.
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// The error correction level.
    pub const fn level(&self) -> Level {
        self.level
    }

    /// The mask pattern chosen by the penalty scoring, 0 to 7.
    pub const fn mask(&self) -> u8 {
        self.mask
    }

    /// The modules per side, `4 * version + 17`.
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Whether the module at column `x`, row `y` (from the top left) is
    /// dark. Outside the symbol is light.
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }

    /// Every module, row by row from the top, `true` for dark.
    pub fn modules(&self) -> &[bool] {
        &self.modules
    }
}

/// The modules left for data and error correction in a symbol of
/// `version`, after the function patterns and the format and version
/// information.
fn raw_data_modules(version: usize) -> usize {
    let mut result = (16 * version + 128) * version + 64;
    if version >= 2 {
        let align = version / 7 + 2;
        result -= (25 * align - 10) * align - 55;
        if version >= 7 {
            result -= 36;
        }
    }
    result
}

fn ecc_per_block(version: usize, level: Level) -> usize {
    usize::from(ECC_PER_BLOCK[level.row()][version])
}

fn blocks(version: usize, level: Level) -> usize {
    usize::from(BLOCKS[level.row()][version])
}

/// The data codewords of a symbol (table 7).
fn data_codewords(version: usize, level: Level) -> usize {
    raw_data_modules(version) / 8 - ecc_per_block(version, level) * blocks(version, level)
}

/// The bits of the character count indicator in alphanumeric mode
/// (table 3).
const fn count_bits(version: usize) -> usize {
    if version <= 9 {
        9
    } else if version <= 26 {
        11
    } else {
        13
    }
}

/// The bits one alphanumeric segment of `chars` characters takes.
const fn segment_bits(version: usize, chars: usize) -> usize {
    4 + count_bits(version) + 11 * (chars / 2) + 6 * (chars % 2)
}

/// The most alphanumeric characters a symbol of `version` holds at
/// `level` (table 7). 0 for a version outside 1 to 40.
pub fn alphanumeric_capacity(version: u8, level: Level) -> usize {
    let v = usize::from(version);
    if !(usize::from(MIN_VERSION)..=usize::from(MAX_VERSION)).contains(&v) {
        return 0;
    }
    let bits = data_codewords(v, level) * 8 - 4 - count_bits(v);
    let chars = bits / 11 * 2 + usize::from(bits % 11 >= 6);
    chars.min((1 << count_bits(v)) - 1)
}

/// The largest `F` for `level`: the payload bytes whose frame, with the
/// most framing of Q2 (28 characters), fits one version 40 symbol at that
/// level (Q3 step 1). 2,667 at L, 2,101 at M, 1,495 at Q, 1,140 at H.
pub fn max_frame_bytes(level: Level) -> usize {
    let chars = alphanumeric_capacity(MAX_VERSION, level) - MAX_FRAMING;
    (chars * 5 / 8).min(MAX_FRAME_BYTES)
}

/// Appends the low `len` bits of `value`, most significant first.
fn push_bits(bits: &mut Vec<bool>, value: u32, len: usize) {
    for i in (0..len).rev() {
        bits.push((value >> i) & 1 == 1);
    }
}

/// GF(256) multiplication modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u32 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        z ^= ((u32::from(y) >> i) & 1) * u32::from(x);
    }
    // z < 256 after the last reduction.
    z as u8
}

/// The generator polynomial of `degree` (Annex A), highest coefficient
/// first, without its leading 1.
fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut result = vec![0u8; degree];
    result[degree - 1] = 1;
    let mut root: u8 = 1;
    for _ in 0..degree {
        for j in 0..degree {
            result[j] = gf_mul(result[j], root);
            if j + 1 < degree {
                result[j] ^= result[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    result
}

/// The remainder of `data` divided by `divisor`: the error correction
/// codewords.
fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; divisor.len()];
    for &b in data {
        let factor = b ^ result[0];
        result.remove(0);
        result.push(0);
        for (r, &d) in result.iter_mut().zip(divisor) {
            *r ^= gf_mul(d, factor);
        }
    }
    result
}

/// The data codewords of `text` in a symbol of `version` and `level`:
/// mode, count, data, terminator, bit padding and pad codewords (7.4).
fn data_stream(values: &[u8], version: usize, level: Level) -> Vec<u8> {
    let capacity = data_codewords(version, level) * 8;
    let mut bits = Vec::with_capacity(capacity);
    push_bits(&mut bits, 0b0010, 4);
    push_bits(&mut bits, values.len() as u32, count_bits(version));
    for pair in values.chunks(2) {
        match pair {
            [a, b] => push_bits(&mut bits, u32::from(*a) * 45 + u32::from(*b), 11),
            [a] => push_bits(&mut bits, u32::from(*a), 6),
            _ => {}
        }
    }
    let terminator = (capacity - bits.len()).min(4);
    bits.resize(bits.len() + terminator, false);
    bits.resize(bits.len().div_ceil(8) * 8, false);
    let mut codewords: Vec<u8> = bits
        .chunks(8)
        .map(|byte| byte.iter().fold(0u8, |acc, &b| (acc << 1) | u8::from(b)))
        .collect();
    let mut pad = [0xEC, 0x11].into_iter().cycle();
    while codewords.len() < capacity / 8 {
        codewords.extend(pad.next());
    }
    codewords
}

/// Splits the data codewords into blocks, appends each block's error
/// correction codewords, and interleaves them (7.6).
fn interleave(data: &[u8], version: usize, level: Level) -> Vec<u8> {
    let num_blocks = blocks(version, level);
    let ecc_len = ecc_per_block(version, level);
    let raw = raw_data_modules(version) / 8;
    let short_blocks = num_blocks - raw % num_blocks;
    let short_len = raw / num_blocks;
    let divisor = rs_divisor(ecc_len);
    let mut all = Vec::with_capacity(num_blocks);
    let mut k = 0;
    for i in 0..num_blocks {
        let len = short_len - ecc_len + usize::from(i >= short_blocks);
        let mut block = data[k..k + len].to_vec();
        k += len;
        let ecc = rs_remainder(&block, &divisor);
        if i < short_blocks {
            block.push(0);
        }
        block.extend_from_slice(&ecc);
        all.push(block);
    }
    let mut result = Vec::with_capacity(raw);
    for i in 0..=short_len {
        for (j, block) in all.iter().enumerate() {
            // The placeholder of a short block is not a codeword.
            if i != short_len - ecc_len || j >= short_blocks {
                result.push(block[i]);
            }
        }
    }
    result
}

/// The centre positions of the alignment patterns, in both directions
/// (annex E).
fn alignment_positions(version: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let count = version / 7 + 2;
    let step = (version * 8 + count * 3 + 5) / (count * 4 - 4) * 2;
    let size = version * 4 + 17;
    let mut result = vec![6];
    let mut pos = size - 7;
    let mut rest = Vec::with_capacity(count - 1);
    for _ in 1..count {
        rest.push(pos);
        pos = pos.saturating_sub(step);
    }
    rest.reverse();
    result.extend(rest);
    result
}

/// A matrix being built: modules and which of them are function
/// modules.
struct Grid {
    size: usize,
    modules: Vec<bool>,
    function: Vec<bool>,
}

impl Grid {
    fn set_function(&mut self, x: usize, y: usize, dark: bool) {
        self.modules[y * self.size + x] = dark;
        self.function[y * self.size + x] = true;
    }

    fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    fn finder(&mut self, cx: usize, cy: usize) {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let dist = dx.abs().max(dy.abs());
                let (x, y) = (cx as i32 + dx, cy as i32 + dy);
                if (0..self.size as i32).contains(&x) && (0..self.size as i32).contains(&y) {
                    self.set_function(x as usize, y as usize, dist != 2 && dist != 4);
                }
            }
        }
    }

    fn alignment(&mut self, cx: usize, cy: usize) {
        for dy in -2i32..=2 {
            for dx in -2i32..=2 {
                let dist = dx.abs().max(dy.abs());
                self.set_function(
                    (cx as i32 + dx) as usize,
                    (cy as i32 + dy) as usize,
                    dist != 1,
                );
            }
        }
    }

    /// The format information: level and mask, BCH(15,5) coded and masked
    /// with 0x5412 (7.9), in both copies, and the dark module.
    fn format(&mut self, level: Level, mask: u8) {
        let data = (level.format_bits() << 3) | u32::from(mask);
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let bit = |i: usize| (bits >> i) & 1 == 1;
        let size = self.size;
        for i in 0..=5 {
            self.set_function(8, i, bit(i));
        }
        self.set_function(8, 7, bit(6));
        self.set_function(8, 8, bit(7));
        self.set_function(7, 8, bit(8));
        for i in 9..15 {
            self.set_function(14 - i, 8, bit(i));
        }
        for i in 0..8 {
            self.set_function(size - 1 - i, 8, bit(i));
        }
        for i in 8..15 {
            self.set_function(8, size - 15 + i, bit(i));
        }
        self.set_function(8, size - 8, true);
    }

    /// The version information, BCH(18,6) coded, for version 7 and up
    /// (7.10).
    fn version_info(&mut self, version: usize) {
        if version < 7 {
            return;
        }
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        let bits = ((version as u32) << 12) | rem;
        for i in 0..18 {
            let dark = (bits >> i) & 1 == 1;
            let a = self.size - 11 + i % 3;
            let b = i / 3;
            self.set_function(a, b, dark);
            self.set_function(b, a, dark);
        }
    }

    fn function_patterns(&mut self, version: usize, level: Level) {
        let size = self.size;
        for i in 0..size {
            self.set_function(6, i, i % 2 == 0);
            self.set_function(i, 6, i % 2 == 0);
        }
        self.finder(3, 3);
        self.finder(size - 4, 3);
        self.finder(3, size - 4);
        let align = alignment_positions(version);
        let last = align.len().saturating_sub(1);
        for (i, &x) in align.iter().enumerate() {
            for (j, &y) in align.iter().enumerate() {
                let corner = (i == 0 && (j == 0 || j == last)) || (i == last && j == 0);
                if !corner {
                    self.alignment(x, y);
                }
            }
        }
        // Reserved now, written again with the chosen mask.
        self.format(level, 0);
        self.version_info(version);
    }

    /// Places the codewords in the two-module columns, right to left,
    /// alternating up and down, skipping the timing column (7.7.3).
    fn codewords(&mut self, data: &[u8]) {
        let size = self.size;
        let total = data.len() * 8;
        let mut i = 0;
        let mut right = size - 1;
        loop {
            if right == 6 {
                right = 5;
            }
            for vert in 0..size {
                for j in 0..2 {
                    let x = right - j;
                    let upward = (right + 1) & 2 == 0;
                    let y = if upward { size - 1 - vert } else { vert };
                    if !self.function[y * size + x] && i < total {
                        self.modules[y * size + x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1;
                        i += 1;
                    }
                }
            }
            if right < 2 {
                break;
            }
            right -= 2;
        }
    }

    /// Flips every non-function module where mask `mask` says so (table
    /// 10). Applying it twice undoes it.
    fn apply_mask(&mut self, mask: u8) {
        let size = self.size;
        for y in 0..size {
            for x in 0..size {
                let flip = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if flip && !self.function[y * size + x] {
                    self.modules[y * size + x] ^= true;
                }
            }
        }
    }

    /// The penalty score of the matrix as it is (7.8.3): N1 = 3, N2 = 3,
    /// N3 = 40, N4 = 10.
    fn penalty(&self) -> usize {
        let size = self.size;
        let mut result = 0;
        for line in 0..2 {
            for a in 0..size {
                let mut finder = Finder::new(size);
                let mut color = false;
                let mut run = 0;
                for b in 0..size {
                    let dark = if line == 0 {
                        self.get(b, a)
                    } else {
                        self.get(a, b)
                    };
                    if dark == color {
                        run += 1;
                        if run == 5 {
                            result += 3;
                        } else if run > 5 {
                            result += 1;
                        }
                    } else {
                        finder.add(run);
                        if !color {
                            result += finder.count() * 40;
                        }
                        color = dark;
                        run = 1;
                    }
                }
                result += finder.terminate(color, run) * 40;
            }
        }
        for y in 0..size - 1 {
            for x in 0..size - 1 {
                let c = self.get(x, y);
                if c == self.get(x + 1, y) && c == self.get(x, y + 1) && c == self.get(x + 1, y + 1)
                {
                    result += 3;
                }
            }
        }
        let dark = self.modules.iter().filter(|&&m| m).count();
        let total = size * size;
        let k = (dark * 20).abs_diff(total * 10).div_ceil(total) - 1;
        result + k * 10
    }
}

/// The run history behind the finder-like pattern penalty (N3): a dark
/// 1:1:3:1:1 run with four light modules on one side, the outside of the
/// symbol counted as light.
struct Finder {
    size: usize,
    history: [usize; 7],
}

impl Finder {
    const fn new(size: usize) -> Self {
        Self {
            size,
            history: [0; 7],
        }
    }

    fn add(&mut self, mut run: usize) {
        if self.history[0] == 0 {
            run += self.size;
        }
        self.history.copy_within(0..6, 1);
        self.history[0] = run;
    }

    fn count(&self) -> usize {
        let h = &self.history;
        let n = h[1];
        let core = n > 0 && h[2] == n && h[3] == n * 3 && h[4] == n && h[5] == n;
        usize::from(core && h[0] >= n * 4 && h[6] >= n)
            + usize::from(core && h[6] >= n * 4 && h[0] >= n)
    }

    fn terminate(&mut self, color: bool, mut run: usize) -> usize {
        if color {
            self.add(run);
            run = 0;
        }
        run += self.size;
        self.add(run);
        self.count()
    }
}

/// Encodes `text` as one alphanumeric segment in the smallest version
/// that holds it at `level`, with the mask of lowest penalty (the lowest
/// numbered on a tie).
///
/// # Errors
///
/// [`EncodeError::NotAlphanumeric`] for a character outside the
/// alphanumeric set, [`EncodeError::TooLong`] for a text no version 40
/// symbol holds at `level`.
pub fn encode(text: &str, level: Level) -> Result<Symbol, EncodeError> {
    let values = text
        .bytes()
        .map(|c| {
            ALPHANUMERIC
                .iter()
                .position(|&a| a == c)
                .map(|v| v as u8)
                .ok_or(EncodeError::NotAlphanumeric)
        })
        .collect::<Result<Vec<u8>, _>>()?;
    let version = (usize::from(MIN_VERSION)..=usize::from(MAX_VERSION))
        .find(|&v| {
            values.len() < 1 << count_bits(v)
                && segment_bits(v, values.len()) <= data_codewords(v, level) * 8
        })
        .ok_or(EncodeError::TooLong)?;
    let data = data_stream(&values, version, level);
    let codewords = interleave(&data, version, level);
    let size = version * 4 + 17;
    let mut grid = Grid {
        size,
        modules: vec![false; size * size],
        function: vec![false; size * size],
    };
    grid.function_patterns(version, level);
    grid.codewords(&codewords);
    let mut best: Option<(usize, u8)> = None;
    for mask in 0..8u8 {
        grid.apply_mask(mask);
        grid.format(level, mask);
        let score = grid.penalty();
        if best.is_none_or(|(s, _)| score < s) {
            best = Some((score, mask));
        }
        grid.apply_mask(mask);
    }
    let mask = best.map_or(0, |(_, m)| m);
    grid.apply_mask(mask);
    grid.format(level, mask);
    Ok(Symbol {
        // At most 40.
        version: version as u8,
        level,
        mask,
        size,
        modules: grid.modules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table 7 of ISO/IEC 18004, alphanumeric column, for a few versions.
    #[test]
    fn capacities() {
        let table: [(u8, [usize; 4]); 5] = [
            (1, [25, 20, 16, 10]),
            (2, [47, 38, 29, 20]),
            (10, [395, 311, 221, 174]),
            (20, [1_249, 970, 702, 557]),
            (40, [4_296, 3_391, 2_420, 1_852]),
        ];
        for (version, caps) in table {
            for (level, cap) in Level::ALL.into_iter().zip(caps) {
                assert_eq!(
                    alphanumeric_capacity(version, level),
                    cap,
                    "{version}-{level:?}"
                );
            }
        }
        assert_eq!(alphanumeric_capacity(0, Level::L), 0);
        assert_eq!(alphanumeric_capacity(41, Level::L), 0);
    }

    #[test]
    fn frame_bytes_per_level() {
        assert_eq!(max_frame_bytes(Level::L), 2_667);
        assert_eq!(max_frame_bytes(Level::M), 2_101);
        assert_eq!(max_frame_bytes(Level::Q), 1_495);
        assert_eq!(max_frame_bytes(Level::H), 1_140);
    }

    /// Annex E.
    #[test]
    fn alignment_table() {
        assert_eq!(alignment_positions(1), Vec::<usize>::new());
        assert_eq!(alignment_positions(2), [6, 18]);
        assert_eq!(alignment_positions(7), [6, 22, 38]);
        assert_eq!(alignment_positions(15), [6, 26, 48, 70]);
        assert_eq!(alignment_positions(16), [6, 26, 50, 74]);
        assert_eq!(alignment_positions(32), [6, 34, 60, 86, 112, 138]);
        assert_eq!(alignment_positions(36), [6, 24, 50, 76, 102, 128, 154]);
        assert_eq!(alignment_positions(40), [6, 30, 58, 86, 114, 142, 170]);
    }

    /// The published worked example: "HELLO WORLD" at 1-Q, its data
    /// codewords and its error correction codewords.
    #[test]
    fn hello_world_codewords() {
        let values: Vec<u8> = b"HELLO WORLD"
            .iter()
            .map(|c| ALPHANUMERIC.iter().position(|a| a == c).unwrap() as u8)
            .collect();
        let data = data_stream(&values, 1, Level::Q);
        assert_eq!(
            data,
            [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236]
        );
        let all = interleave(&data, 1, Level::Q);
        assert_eq!(
            &all[13..],
            [168, 72, 22, 82, 217, 54, 156, 0, 46, 15, 180, 122, 16]
        );
    }

    /// Format information strings of the standard's table C.1 (level M
    /// and Q, mask 0 to 7 for M; a few others).
    #[test]
    fn format_strings() {
        let read = |level: Level, mask: u8| {
            let mut grid = Grid {
                size: 21,
                modules: vec![false; 441],
                function: vec![false; 441],
            };
            grid.format(level, mask);
            // Bits 14 down to 0 along the copy next to the top-left
            // finder's right side, then its bottom: read them back from the
            // second copy, bit i at (size - 1 - i, 8) for i < 8 and at
            // (8, size - 15 + i) for i >= 8.
            let mut bits = 0u32;
            for i in 0..15 {
                let dark = if i < 8 {
                    grid.get(20 - i, 8)
                } else {
                    grid.get(8, 21 - 15 + i)
                };
                bits |= u32::from(dark) << i;
            }
            bits
        };
        assert_eq!(read(Level::L, 0), 0b111011111000100);
        assert_eq!(read(Level::M, 0), 0b101010000010010);
        assert_eq!(read(Level::M, 5), 0b100000011001110);
        assert_eq!(read(Level::Q, 0), 0b011010101011111);
        assert_eq!(read(Level::H, 0), 0b001011010001001);
        assert_eq!(read(Level::H, 7), 0b000100000111011);
    }

    #[test]
    fn version_choice() {
        assert_eq!(encode("HELLO WORLD", Level::Q).unwrap().version(), 1);
        assert_eq!(encode(&"A".repeat(16), Level::Q).unwrap().version(), 1);
        assert_eq!(encode(&"A".repeat(17), Level::Q).unwrap().version(), 2);
        assert_eq!(encode(&"A".repeat(4_296), Level::L).unwrap().version(), 40);
        assert_eq!(
            encode(&"A".repeat(4_297), Level::L),
            Err(EncodeError::TooLong)
        );
        assert_eq!(
            encode(&"A".repeat(3_392), Level::M),
            Err(EncodeError::TooLong)
        );
        assert_eq!(encode("hello", Level::M), Err(EncodeError::NotAlphanumeric));
        assert_eq!(encode("", Level::M).unwrap().version(), 1);
    }
}
