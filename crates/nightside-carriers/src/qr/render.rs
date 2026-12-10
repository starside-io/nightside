// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A symbol as terminal text or as an SVG string, each with a quiet zone
//! of four modules (ISO/IEC 18004, 6.3.8). packages/carrier-qr writes the
//! same SVG string, byte for byte.

use alloc::format;
use alloc::string::String;

use super::symbol::Symbol;

/// The light margin around a symbol, in modules.
pub const QUIET_ZONE: usize = 4;

/// The symbol as lines of Unicode half blocks, two module rows per line,
/// quiet zone included, each line ending in `\n`.
///
/// Light modules are drawn (`█`, `▀`, `▄`) and dark ones left blank, so
/// the code reads on a terminal with a dark background, the way most
/// terminal QR printers draw it. On a light background, use the SVG.
pub fn to_terminal(symbol: &Symbol) -> String {
    let side = symbol.size() + 2 * QUIET_ZONE;
    // Inside the quiet zone and the symbol: light unless a dark module.
    // Past the bottom edge (an odd number of rows): blank.
    let light = |x: usize, y: usize| {
        y < side
            && !(x >= QUIET_ZONE
                && y >= QUIET_ZONE
                && symbol.is_dark(x - QUIET_ZONE, y - QUIET_ZONE))
    };
    let mut out = String::with_capacity((side + 1) * side.div_ceil(2) * 3);
    for y in (0..side).step_by(2) {
        for x in 0..side {
            out.push(match (light(x, y), light(x, y + 1)) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    out
}

/// The symbol as a standalone SVG document, quiet zone included, one unit
/// per module: a white square and one black path, each row's dark modules
/// joined into runs. Ends with `\n`.
pub fn to_svg(symbol: &Symbol) -> String {
    let size = symbol.size();
    let side = size + 2 * QUIET_ZONE;
    let mut path = String::new();
    for y in 0..size {
        let mut x = 0;
        while x < size {
            if !symbol.is_dark(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < size && symbol.is_dark(x, y) {
                x += 1;
            }
            let run = x - start;
            path.push_str(&format!(
                "M{} {}h{run}v1h-{run}z",
                start + QUIET_ZONE,
                y + QUIET_ZONE
            ));
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {side} {side}\" shape-rendering=\"crispEdges\">\
<rect width=\"{side}\" height=\"{side}\" fill=\"#fff\"/>\
<path d=\"{path}\" fill=\"#000\"/></svg>\n"
    )
}
