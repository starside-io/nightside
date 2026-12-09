// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";

const entries = [
  "@starside-io/nightside",
  "@starside-io/nightside/seal",
  "@starside-io/nightside/open",
  "@starside-io/nightside/carrier",
  "@starside-io/nightside/discovery",
  "@starside-io/nightside/armor",
];

for (const specifier of entries) {
  test(`${specifier} resolves and imports`, async () => {
    const url = import.meta.resolve(specifier);
    assert.match(url, /\/dist\/[a-z]+\.js$/);
    const mod = await import(specifier);
    assert.equal(typeof mod, "object");
  });
}
