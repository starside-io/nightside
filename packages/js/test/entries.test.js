// SPDX-License-Identifier: Apache-2.0 OR MIT
import assert from "node:assert/strict";
import { test } from "node:test";

const entries = [
  "@starside-io/nightside",
  "@starside-io/nightside/seal",
  "@starside-io/nightside/open",
  "@starside-io/nightside/carrier",
];

for (const specifier of entries) {
  test(`${specifier} resolves and imports`, async () => {
    const url = import.meta.resolve(specifier);
    assert.match(url, /\/dist\/[a-z]+\.js$/);
    const mod = await import(specifier);
    assert.equal(typeof mod, "object");
  });
}

// Armor and discovery are not built yet: their subpaths must not resolve
// until they have code, so an empty module cannot be published again.
for (const specifier of ["@starside-io/nightside/armor", "@starside-io/nightside/discovery"]) {
  test(`${specifier} does not resolve`, async () => {
    assert.throws(() => import.meta.resolve(specifier), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
    await assert.rejects(import(specifier), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
  });
}
