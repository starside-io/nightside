// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 14: the DNS carrier (spec/carriers/dns.md), against
// test-vectors/v1/dns/. Not built yet: it registers no case.
//
// The interface is described in carriers/file.mjs.

export const check = { key: "dns", title: "14 DNS carrier" };

export function loadVectors({ readJson }) {
  return readJson("dns/index.json");
}

export async function run(_ctx) {}
