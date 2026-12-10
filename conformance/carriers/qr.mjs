// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 13: the QR carrier (spec/carriers/qr.md), against
// test-vectors/v1/qr/. Not built yet: it registers no case.
//
// The interface is described in carriers/file.mjs.

export const check = { key: "qr", title: "13 QR carrier" };

export function loadVectors({ readJson }) {
  return readJson("qr/index.json");
}

export async function run(_ctx) {}
