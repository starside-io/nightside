// SPDX-License-Identifier: Apache-2.0 OR MIT
// A symbol as an SVG string, byte for byte what nightside-carriers'
// `qr::to_svg` writes (test-vectors/v1/qr/svg/).

import type { QrSymbol } from "./symbol.js";

/** The light margin around a symbol, in modules. */
export const QUIET_ZONE = 4;

/**
 * The symbol as a standalone SVG document, quiet zone included, one unit
 * per module: a white square and one black path, each row's dark modules
 * joined into runs. Ends with a newline.
 */
export function toSvg(symbol: QrSymbol): string {
  const { size, modules } = symbol;
  const side = size + 2 * QUIET_ZONE;
  let path = "";
  for (let y = 0; y < size; y++) {
    let x = 0;
    while (x < size) {
      if (modules[y * size + x] !== 1) {
        x++;
        continue;
      }
      const start = x;
      while (x < size && modules[y * size + x] === 1) {
        x++;
      }
      const run = x - start;
      path += `M${start + QUIET_ZONE} ${y + QUIET_ZONE}h${run}v1h-${run}z`;
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${side} ${side}" shape-rendering="crispEdges">` +
    `<rect width="${side}" height="${side}" fill="#fff"/>` +
    `<path d="${path}" fill="#000"/></svg>\n`
  );
}
