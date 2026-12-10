// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 15: the folder carrier (spec/carriers/folder.md), against
// test-vectors/v1/folder/. Not built yet: it registers no case.
//
// The interface is described in carriers/file.mjs.

export const check = { key: "folder", title: "15 folder carrier" };

export function loadVectors({ readJson }) {
  return readJson("folder/index.json");
}

export async function run(_ctx) {}
