// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside/discovery: every vector of test-vectors/v1/discovery
// through the discovery module, then `resolve` for each address form
// against an in-process DNS over HTTPS responder and drop: a fetch wrapper
// that answers from the vectors. Nothing here reaches a network.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  FingerprintMismatchError,
  NightsideError,
  parseAddress,
  resolve,
} from "@starside-io/nightside/discovery";
import { discoveryWasm } from "../dist/internal/discovery-wasm.js";
import { read, readJson, toHex, vectors } from "./helpers.js";

const index = readJson(`${vectors}/discovery/index.json`);
const minimal = read(`${vectors}/signed/minimal.cbor`);
const several = read(`${vectors}/signed/several-recipients.cbor`);
const K = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
const OTHER = "budaova4okvutfkkam6gfpeeuc6w2rlqr3jjzeydct2s4grpzgoa";
const NAME = index.query.name;
const DOH = "https://doh.example/dns-query";
const query = read(`${vectors}/${index.query.file}`);
const response = (name) => read(`${vectors}/${index.responses.find((r) => r.name === name).file}`);

/**
 * A fetch that answers DNS over HTTPS at DOH with `dns` (checking the query
 * is the vector's), and descriptors from `descriptors` by URL. Anything
 * else throws. Records every call.
 */
function world({ dns = response("ok-one-record"), descriptors = {} } = {}) {
  const calls = [];
  const f = async (url, init) => {
    const target = String(url);
    calls.push({ url: target, init });
    if (target === DOH) {
      assert.equal(init.method, "POST");
      const headers = new Headers(init.headers);
      assert.equal(headers.get("content-type"), "application/dns-message");
      assert.equal(headers.get("accept"), "application/dns-message");
      assert.equal(init.redirect, "error");
      assert.equal(init.credentials, "omit");
      assert.equal(init.referrerPolicy, "no-referrer");
      assert.deepEqual(new Uint8Array(init.body), query, "the query is the vector's");
      return typeof dns === "function"
        ? dns()
        : new Response(dns, {
            status: 200,
            headers: { "Content-Type": "application/dns-message" },
          });
    }
    const d = descriptors[target];
    if (d === undefined) {
      throw new TypeError(`no such host in the test: ${target}`);
    }
    return new Response(d, { status: 200, headers: { "Content-Type": "application/cbor" } });
  };
  f.calls = calls;
  return f;
}

const NET = "https://drop.example.net/.well-known/nightside";
const ONION = "http://exampleabcxyz.onion/.well-known/nightside";
const COM = "https://drop.example.com/.well-known/nightside";

// ---------------------------------------------------------------- vectors

test("discovery/addresses.json: every case parses to its form or is refused", async () => {
  const { cases } = readJson(`${vectors}/${index.addresses.file}`);
  for (const c of cases) {
    if (c.expect === "error") {
      await assert.rejects(
        parseAddress(c.input),
        (e) => e instanceof NightsideError && e.code === "address-invalid" && e.reason === c.error,
        c.name,
      );
      continue;
    }
    const a = await parseAddress(c.input);
    assert.ok(Object.isFrozen(a));
    if (c.expect === "drop-url") {
      assert.deepEqual(a, { kind: "drop-url", url: c.input }, c.name);
    } else if (c.expect === "key") {
      assert.deepEqual(
        a,
        {
          kind: "key",
          address: c.canonical,
          fingerprint: c.fingerprint,
          host: c.host,
          descriptorUrl: c.descriptor_url,
          onion: c.host.endsWith(".onion"),
        },
        c.name,
      );
    } else {
      assert.deepEqual(
        a,
        { kind: "name", address: c.canonical, recordName: c.record_name },
        c.name,
      );
    }
  }
});

/** The `select_record` layout of a vector's records. */
function recordsLayout(records) {
  const parts = [];
  const u32 = (n) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, true);
    parts.push(b);
  };
  u32(records.length);
  for (const r of records) {
    u32(r.length);
    for (const s of r) {
      const bytes = new TextEncoder().encode(s);
      u32(bytes.length);
      parts.push(bytes);
    }
  }
  return new Uint8Array(Buffer.concat(parts));
}

/** Reads `u32 length, bytes` or the absent marker at `at`. */
function opt(view, bytes, at) {
  const n = view.getUint32(at, true);
  if (n === 0xffff_ffff) {
    return [null, at + 4];
  }
  return [new TextDecoder().decode(bytes.subarray(at + 4, at + 4 + n)), at + 4 + n];
}

test("discovery/records.json: every case selects its record or is refused", async () => {
  const glue = await discoveryWasm();
  const { cases } = readJson(`${vectors}/${index.records.file}`);
  for (const c of cases) {
    if (c.expect === "error") {
      assert.throws(
        () => glue.select_record(recordsLayout(c.records)),
        (e) => e.code === "record-invalid" && e.reason === c.error,
        c.name,
      );
      continue;
    }
    const out = glue.select_record(recordsLayout(c.records));
    const view = new DataView(out.buffer, out.byteOffset);
    assert.equal(new TextDecoder().decode(out.subarray(0, 52)), c.k, c.name);
    const [d, at1] = opt(view, out, 52);
    const [, at2] = opt(view, out, at1);
    const [o, at3] = opt(view, out, at2);
    const [, at] = opt(view, out, at3);
    assert.equal(at, out.length);
    assert.equal(d, c.d_origin ?? null, c.name);
    assert.equal(o, c.o_origin ?? null, c.name);
  }
});

test("discovery: the DNS over HTTPS query is the vector, byte for byte", async () => {
  const glue = await discoveryWasm();
  assert.deepEqual(glue.dns_query(NAME), query);
});

test("discovery: every DNS response vector decodes to its result", async () => {
  const glue = await discoveryWasm();
  for (const c of index.responses) {
    const bytes = read(`${vectors}/${c.file}`);
    if (c.expect === "error") {
      assert.throws(
        () => glue.dns_answer(bytes, NAME),
        (e) => e.code === "lookup-failed" && e.reason === c.error,
        c.name,
      );
      continue;
    }
    const out = glue.dns_answer(bytes, NAME);
    const view = new DataView(out.buffer, out.byteOffset);
    assert.equal(view.getUint32(0, true) === 1, c.authenticated, c.name);
    let at = 4;
    const ttlLength = view.getUint32(at, true);
    if (c.ttl === null) {
      assert.equal(ttlLength, 0xffff_ffff, c.name);
      at += 4;
    } else {
      assert.equal(view.getUint32(at + 4, true), c.ttl, c.name);
      at += 8;
    }
    const records = [];
    const n = view.getUint32(at, true);
    at += 4;
    for (let i = 0; i < n; i++) {
      const k = view.getUint32(at, true);
      at += 4;
      const strings = [];
      for (let j = 0; j < k; j++) {
        const len = view.getUint32(at, true);
        strings.push(toHex(out.subarray(at + 4, at + 4 + len)));
        at += 4 + len;
      }
      records.push(strings);
    }
    assert.equal(at, out.length);
    assert.deepEqual(records, c.records_hex, c.name);
  }
});

// ---------------------------------------------------------------- resolve

test("resolve: a name address through DNS over HTTPS, pinned to the record's k", async () => {
  const f = world({ descriptors: { [NET]: minimal } });
  const r = await resolve("Tips@Example.COM", { doh: DOH, fetch: f });
  assert.equal(r.drop.fingerprint, K);
  assert.equal(r.to, NET);
  assert.equal(r.authenticated, false);
  assert.deepEqual(r.address, {
    kind: "name",
    address: "tips@example.com",
    recordName: NAME,
  });
  assert.deepEqual(
    f.calls.map((c) => c.url),
    [DOH, NET],
  );
  // The AD bit is reported; the onion address is used when asked for.
  const g = world({ dns: response("ok-authenticated"), descriptors: { [ONION]: minimal } });
  const onion = await resolve("tips@example.com", { doh: new URL(DOH), fetch: g, onion: true });
  assert.equal(onion.authenticated, true);
  assert.equal(onion.to, ONION);
  // A pin that agrees changes nothing.
  await resolve("tips@example.com", {
    doh: DOH,
    fetch: world({ descriptors: { [NET]: minimal } }),
    fingerprint: K,
  });
});

test("resolve: a key address, pinned to its fingerprint", async () => {
  const f = world({ descriptors: { [COM]: minimal } });
  const r = await resolve(`ns1:${K}@drop.example.com`, { fetch: f });
  assert.equal(r.drop.fingerprint, K);
  assert.equal(r.to, COM);
  assert.equal(r.address.kind, "key");
  assert.equal("authenticated" in r, false);
  assert.deepEqual(
    f.calls.map((c) => c.url),
    [COM],
  );
  // A drop URL is fetched as getDescriptor does.
  const u = await resolve("https://drop.example.com/v1", { fetch: f });
  assert.equal(u.drop.fingerprint, K);
  assert.equal(u.to, "https://drop.example.com/v1");
});

test("resolve: a wrong fingerprint and a mismatching pin reject with both fingerprints", async () => {
  // The descriptor is not the key address's owner.
  const keyAddress = `ns1:${OTHER}@drop.example.com`;
  await assert.rejects(
    resolve(keyAddress, { fetch: world({ descriptors: { [COM]: minimal } }) }),
    (e) =>
      e instanceof FingerprintMismatchError &&
      e instanceof NightsideError &&
      e.code === "fingerprint-mismatch" &&
      e.expected === OTHER &&
      e.found === K &&
      e.message.includes(OTHER) &&
      e.message.includes(K),
  );
  // The record's k is not the descriptor's.
  await assert.rejects(
    resolve("tips@example.com", { doh: DOH, fetch: world({ descriptors: { [NET]: several } }) }),
    (e) => e instanceof FingerprintMismatchError && e.expected === K && e.found === OTHER,
  );
  // A pin that differs from the record's k: stop after the lookup, fetch
  // nothing else, and show both (decision 6).
  const f = world({ descriptors: { [NET]: minimal } });
  await assert.rejects(
    resolve("tips@example.com", { doh: DOH, fetch: f, fingerprint: OTHER }),
    (e) =>
      e instanceof FingerprintMismatchError &&
      e.reason === "PinMismatch" &&
      e.expected === OTHER &&
      e.found === K,
  );
  assert.deepEqual(
    f.calls.map((c) => c.url),
    [DOH],
  );
  // A pin that differs from a key address: nothing is fetched at all.
  const g = world({ descriptors: { [COM]: minimal } });
  await assert.rejects(
    resolve(`ns1:${K}@drop.example.com`, { fetch: g, fingerprint: OTHER }),
    (e) => e instanceof FingerprintMismatchError && e.expected === OTHER && e.found === K,
  );
  assert.equal(g.calls.length, 0);
  // A pin on a drop URL.
  await assert.rejects(
    resolve("https://drop.example.com/v1", {
      fetch: world({ descriptors: { [COM]: minimal } }),
      fingerprint: OTHER,
    }),
    (e) => e instanceof FingerprintMismatchError && e.expected === OTHER && e.found === K,
  );
  await assert.rejects(resolve(`ns1:${K}@drop.example.com`, { fingerprint: "short" }), {
    code: "fingerprint-invalid",
  });
});

test("resolve: a name address without doh is refused before any request", async () => {
  const f = world();
  for (const doh of [undefined, "http://doh.example/dns-query", "not a url"]) {
    await assert.rejects(
      resolve("tips@example.com", { fetch: f, ...(doh === undefined ? {} : { doh }) }),
      (e) => e instanceof NightsideError && e.code === "doh-required",
    );
  }
  assert.equal(f.calls.length, 0);
});

test("resolve: bogus and SERVFAIL answers, errors and non-200 statuses are refused", async () => {
  for (const [name, reason] of [
    ["servfail", "ServFail"],
    ["refused", "Rcode(5)"],
    ["tc-set", "DnsTruncatedFlag"],
    ["id-not-zero", "DnsMismatch"],
  ]) {
    const f = world({ dns: response(name), descriptors: { [NET]: minimal } });
    await assert.rejects(resolve("tips@example.com", { doh: DOH, fetch: f }), {
      code: "lookup-failed",
      reason,
    });
    assert.equal(f.calls.length, 1, `${name}: no descriptor fetched`);
  }
  await assert.rejects(
    resolve("tips@example.com", {
      doh: DOH,
      fetch: world({ dns: () => new Response("no", { status: 502 }) }),
    }),
    (e) => e.code === "lookup-failed" && /502/.test(e.message),
  );
  await assert.rejects(
    resolve("tips@example.com", {
      doh: DOH,
      fetch: async () => {
        throw new TypeError("offline");
      },
    }),
    { code: "lookup-failed" },
  );
});

/** A DNS response to the vector's query with one TXT record per text. */
function dnsResponse(texts) {
  const out = [...query.subarray(0, query.length - 11)];
  out[2] = 0x81;
  out[3] = 0x80;
  out[6] = 0;
  out[7] = texts.length;
  out[10] = 0;
  out[11] = 0;
  for (const t of texts) {
    const bytes = [...new TextEncoder().encode(t)];
    const strings = [];
    for (let i = 0; i < bytes.length; i += 255) {
      const piece = bytes.slice(i, i + 255);
      strings.push(piece.length, ...piece);
    }
    out.push(0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0x0e, 0x10, strings.length >> 8, strings.length & 255);
    out.push(...strings);
  }
  return new Uint8Array(out);
}

test("resolve: zero records and two records do not resolve", async () => {
  const record = `v=ns1; k=${K}; d=https://drop.example.net/v1`;
  for (const [dns, reason] of [
    [response("nxdomain"), "NoRecord"],
    [response("ok-other-owner-ignored"), "NoRecord"],
    [dnsResponse([]), "NoRecord"],
    [dnsResponse(["v=spf1 -all"]), "NoRecord"],
    [dnsResponse([record, record]), "SeveralRecords"],
    [dnsResponse([`v=ns1; k=${K}; o=http://exampleabcxyz.onion/v1`]), "NoAddressForRoute"],
  ]) {
    const f = world({ dns, descriptors: { [NET]: minimal } });
    await assert.rejects(resolve("tips@example.com", { doh: DOH, fetch: f }), {
      code: "record-invalid",
      reason,
    });
    assert.equal(f.calls.length, 1);
  }
  // One record built the same way resolves, so the builder is sound.
  const ok = await resolve("tips@example.com", {
    doh: DOH,
    fetch: world({ dns: dnsResponse([record]), descriptors: { [NET]: minimal } }),
  });
  assert.equal(ok.drop.fingerprint, K);
});

test("resolve: an invalid address is refused before any request", async () => {
  const f = world();
  for (const text of ["example.com", "tips@bücher.example", `ns1:${K}@drop.example.com:8443`]) {
    await assert.rejects(resolve(text, { doh: DOH, fetch: f }), { code: "address-invalid" });
  }
  assert.equal(f.calls.length, 0);
});
