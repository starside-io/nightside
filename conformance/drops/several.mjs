// SPDX-License-Identifier: Apache-2.0 OR MIT
// Check 16: several drops, one inbox (spec/carriers/http.md, H36 to H43).
// The cases are the checks H43 numbers 1 to 11, for each client binding
// against three drops of each drop binding, over loopback only:
//
// - clients: rust, the `nightside` CLI (send, inbox, receipt, reply, run as
//   a binary with --insecure-plain-http-loopback); js, @starside-io/nightside
//   (send, sendMessage, createUploads, collect, checkReceipt, postReply),
//   imported by path from packages/js/dist, with a fetch that sends the
//   descriptor's https loopback addresses as plain http.
// - drops: each adapter's startDrop (target/debug/nightside-drop, and
//   packages/drop/dist/serve.js).
//
// Every address of a descriptor here is a door (lib/doors.mjs) in front of
// one real drop: a test double that forwards, logs every request, and can
// be down, hang, cut uploads or serve changed chunks under the true header.
// The descriptors are signed with the CLI from one owner key (the rust
// adapter's makeOwner). Copies left on a drop are read by an observer, the
// js library's one-address `inbox`, for every pair alike.
//
// There are no vectors: nothing on the wire is new in 0.6.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { decode } from "../lib/cbor.mjs";
import { startDoor, startRefusingSocks } from "../lib/doors.mjs";
import { makeTemp, run as runProgram } from "../lib/util.mjs";

export const check = { key: "several", title: "16 several drops" };

const PLAIN = "--insecure-plain-http-loopback";
const ONION = "http://exampleabcxyz.onion/v1";
const TEXT = "Meet at the north gate at nine.";
const pattern = (n, salt) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + salt) % 256);
const utf8 = (text) => new TextEncoder().encode(text);
const textOf = (bytes) => new TextDecoder().decode(bytes);
/** The drops listen on plain http; their addresses say https on loopback. */
const plainFetch = (url, init) => fetch(String(url).replace(/^https:/, "http:"), init);

/** A raw GET over loopback: `{ status, body }`. */
function get(port, path) {
  return new Promise((done, fail) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        method: "GET",
        path,
        headers: { Host: `127.0.0.1:${port}` },
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => done({ status: res.statusCode, body: Buffer.concat(chunks) }));
      },
    );
    req.on("error", fail);
    req.end();
  });
}

const sameSet = (what, got, want) => {
  const a = [...new Set(got)].sort();
  const b = [...new Set(want)].sort();
  if (a.join() !== b.join()) {
    throw new Error(`${what}: got [${a.join(", ")}], expected [${b.join(", ")}]`);
  }
};

function must(ok, what) {
  if (!ok) {
    throw new Error(what);
  }
}

export async function run(ctx) {
  const { adapters, maker, root, attempt, record, notApplicable, section } = ctx;
  section(check.title);
  const key = check.key;
  const rust = adapters.find((a) => a.name === "rust");
  const jsAdapter = adapters.find((a) => a.name === "js");
  // The clients are the rust CLI and the js library, by name; any binding
  // with startDrop is a drop binding, one loaded with --adapter included.
  const dropBindings = [];
  for (const a of adapters) {
    if (typeof a.startDrop === "function") {
      dropBindings.push(a);
    } else if (a !== rust && a !== jsAdapter) {
      notApplicable(key, [a.name], "several drops of this binding", { adapter: a, member: "startDrop" });
    }
  }
  const missing = ["rust", "js"].find((n) => !adapters.some((a) => a.name === n));
  if (missing !== undefined) {
    for (const a of dropBindings) {
      notApplicable(key, [a.name], "several drops (the CLI signs, the js library observes)", {
        suite: "needs-rust-and-js",
        missing,
      });
    }
    return;
  }
  if (maker === undefined) {
    record(key, adapters.map((a) => a.name), "owner keys", "fail", "no binding can make owner keys");
    return;
  }
  const cliPath = process.env.NIGHTSIDE_CLI ?? join(root, "target/debug/nightside");
  const js = await import(pathToFileURL(join(root, "packages/js/dist/index.js")).href);
  const receiptInternal = await import(
    pathToFileURL(join(root, "packages/js/dist/internal/receipt.js")).href
  );
  const scratch = makeTemp("several");
  let counter = 0;
  const fresh = (label) => {
    const dir = join(scratch, `${label}-${++counter}`);
    mkdirSync(dir, { recursive: true });
    return dir;
  };
  const owner = await maker.makeOwner("https://drop.example.test/v1");

  async function cli(args) {
    const out = await runProgram(cliPath, args);
    const result = { code: out.code, stdout: out.stdout.toString("utf8"), stderr: out.stderr };
    if (out.code !== 0 && out.code !== 1) {
      const e = new Error(`nightside ${args[0]} (exit ${out.code}): ${out.stderr.trim()}`);
      e.harness = true;
      throw e;
    }
    return result;
  }

  /**
   * Signs a descriptor with the owner key: one http carrier listing
   * `addrs`, then more carriers as `[kind, addrs, max]`.
   */
  async function sign(addrs, { more = [], max, compact = 262_144 } = {}) {
    const path = join(fresh("descriptor"), "descriptor.cbor");
    const carrier = (kind, list, cap) => [
      "--carrier",
      `${kind}=${list[0]}`,
      ...list.slice(1).flatMap((a) => ["--carrier-addr", a]),
      ...(cap === undefined ? [] : ["--carrier-max", String(cap)]),
    ];
    const out = await cli([
      "descriptor",
      "--key",
      owner.keyPath,
      "--out",
      path,
      ...(addrs.length > 0 ? carrier("http", addrs, max) : []),
      ...more.flatMap(([kind, list, cap]) => carrier(kind, list, cap)),
      "--limit-compact",
      String(compact),
      "--limit-message",
      "100000000",
      "--accept",
      "tip/v1",
      "--profile",
      "tip",
    ]);
    if (out.code !== 0) {
      throw Object.assign(new Error(`descriptor: ${out.stderr.trim()}`), { harness: true });
    }
    return { path, bytes: new Uint8Array(readFileSync(path)) };
  }

  /**
   * Three doors, a descriptor listing them, and one drop of `binding`
   * behind each (`behind[i]`: the index of the drop behind door i, or null
   * for none). `dropDescriptors[i]` overrides the descriptor drop i gets.
   */
  async function trio(binding, options = {}) {
    const n = options.doors ?? 3;
    const behind = options.behind ?? [0, 1, 2].slice(0, n);
    const doors = [];
    for (let i = 0; i < n; i++) {
      doors.push(await startDoor());
    }
    const addresses = doors.map((d) => d.address);
    const descriptor = await sign(addresses, options.sign);
    const drops = [];
    const dirs = [];
    const count = Math.max(-1, ...behind.filter((b) => b !== null)) + 1;
    const descriptorFor = (j) => options.dropDescriptors?.[j]?.path ?? descriptor.path;
    for (let j = 0; j < count; j++) {
      dirs.push(fresh(`drop-${binding.name}`));
      drops.push(
        await binding.startDrop(descriptorFor(j), {
          dir: dirs[j],
          receipts: options.receipts?.[j] ?? true,
        }),
      );
    }
    const route = () => {
      doors.forEach((door, i) => {
        door.target = behind[i] === null ? null : (drops[behind[i]]?.port ?? null);
      });
    };
    route();
    const d = await js.readDescriptor(descriptor.bytes);
    const t = {
      doors,
      addresses,
      descriptor,
      d,
      dirs,
      state: fresh("state"),
      out: fresh("inbox"),
      // The js client's record of ids taken (H39), kept across runs.
      taken: new Map(),
      /** Stops drop j and its door: the address refuses connections. */
      async stop(j) {
        await doors[j].down();
        await drops[j].stop();
        drops[j] = undefined;
      },
      /** Starts drop j again on its own store, and its door. */
      async start(j) {
        drops[j] = await binding.startDrop(descriptorFor(j), {
          dir: dirs[j],
          receipts: options.receipts?.[j] ?? true,
        });
        route();
        await doors[j].up();
      },
      async close() {
        await Promise.all(doors.map((door) => door.stop()));
        await Promise.all(drops.filter(Boolean).map((x) => x.stop()));
      },
      /** The ids the drop at address i lists, read with the owner keys (observer). */
      async listed(i) {
        const page = await js.inbox(d, owner.signing, {
          address: addresses[i],
          all: true,
          fetch: plainFetch,
        });
        return page.entries.map((e) => e.idText);
      },
      marks: () => doors.map((door) => door.log.length),
    };
    return t;
  }

  /** The text file and the extra files of a message, as files for the CLI. */
  function messageFiles(text, files = []) {
    const dir = fresh("message");
    const textPath = join(dir, "message.txt");
    writeFileSync(textPath, text);
    const paths = files.map((f) => {
      const p = join(dir, f.name);
      writeFileSync(p, f.bytes);
      return p;
    });
    return { textPath, paths };
  }

  // ------------------------------------------------------------ clients
  //
  // Each client gives the same shapes:
  // send -> { ok, id, committed, tried, failed: { address: reason },
  //           stays: [addresses], phrase, error }
  // collect -> { ok, stored: [ids], texts: Map id -> text, failed: [ids],
  //              unreachable: [addresses], raw }

  const parseSend = (t, out) => {
    const counts = out.stderr.match(/(\d+) of (\d+) addresses committed/);
    const failed = {};
    for (const a of t.addresses) {
      const line = out.stderr.split("\n").find((l) => l.startsWith(`nightside: ${a}: `));
      if (line !== undefined) {
        failed[a] = line.slice(`nightside: ${a}: `.length);
      }
    }
    const id = out.stdout.trim().split("\n").at(-1) ?? "";
    const stays =
      out.stderr.match(/the message stays at (.+) until the owner/)?.[1].split(", ") ?? [];
    return {
      ok: out.code === 0,
      id: /^[a-z2-7]{52}$/.test(id) ? id : undefined,
      committed: counts ? Number(counts[1]) : undefined,
      tried: counts ? Number(counts[2]) : undefined,
      failed,
      stays,
      phrase: out.stderr.match(/^nightside: {5}([a-z -]+)$/m)?.[1],
      error: out.code === 0 ? undefined : out.stderr.trim().split("\n").at(-1),
      raw: out,
    };
  };

  const rustClient = {
    name: "rust",
    async send(t, { text = TEXT, files = [], min, timeout, descriptorPath } = {}) {
      const m = messageFiles(text, files);
      const out = await cli([
        "send",
        "--to",
        descriptorPath ?? t.descriptor.path,
        "--fingerprint",
        owner.fingerprint,
        "--message",
        m.textPath,
        ...m.paths.flatMap((p) => ["--file", p]),
        "--state-dir",
        t.state,
        ...(min === undefined ? [] : ["--min-drops", String(min)]),
        PLAIN,
      ]);
      void timeout;
      return parseSend(t, out);
    },
    async collect(t) {
      const out = await cli([
        "inbox",
        "--at",
        t.descriptor.path,
        "--key",
        owner.keyPath,
        "--out-dir",
        t.out,
        PLAIN,
      ]);
      const stored = [...out.stdout.matchAll(/^\/ message ([a-z2-7]{52}):/gm)].map((m) => m[1]);
      const texts = new Map(
        stored.map((id) => [id, textOf(readFileSync(join(t.out, id, "part-1")))]),
      );
      const failed = [
        ...new Set(
          [...out.stderr.matchAll(/message ([a-z2-7]{52})[^\n]*(?:fail|not open|discard)/gi)].map(
            (m) => m[1],
          ),
        ),
      ].filter((id) => !stored.includes(id));
      const unreachable = t.addresses.filter((a) =>
        out.stderr.includes(`nightside: ${a}: cannot reach`),
      );
      return { ok: out.code === 0, stored, texts, failed, unreachable, raw: out };
    },
    async receipt(t, phrase) {
      const out = await cli(["receipt", "--at", t.descriptor.path, PLAIN, ...phrase.split(" ")]);
      if (out.code !== 0) {
        throw new Error(`receipt: ${out.stderr.trim()}`);
      }
      const status = out.stdout.match(/^status: (.+)$/m)?.[1];
      return {
        status: { "nothing known": "unknown" }[status] ?? status,
        reply: out.stdout.includes("reply: none") ? undefined : out.stdout,
      };
    },
    async reply(t, id, text) {
      const m = messageFiles(text);
      const out = await cli([
        "reply",
        "--at",
        t.descriptor.path,
        "--to-message",
        join(t.out, id),
        "--key",
        owner.keyPath,
        "--message",
        m.textPath,
        PLAIN,
      ]);
      if (out.code !== 0) {
        throw new Error(`reply: ${out.stderr.trim()}`);
      }
      return out;
    },
  };

  const sendResult = (t, r, sealed) => {
    const failed = {};
    for (const o of r.addresses) {
      if (o.outcome !== "committed") {
        failed[o.address] = `${o.outcome}: ${o.error?.message ?? o.error}`;
      }
    }
    return {
      ok: true,
      id: r.idText,
      committed: r.committed,
      tried: r.tried,
      failed,
      outcomes: r.addresses,
      stays: r.addresses.filter((o) => o.outcome === "committed").map((o) => o.address),
      phrase: r.committed > 0 ? sealed.receipt?.words() : undefined,
    };
  };

  const jsClient = {
    name: "js",
    async seal(t, { text = TEXT, files = [] } = {}) {
      return js.seal(t.d, { message: text, files, fingerprint: owner.fingerprint });
    },
    async send(t, { text = TEXT, files = [], min, timeout, descriptorPath } = {}) {
      const d =
        descriptorPath === undefined ? t.d : await js.readDescriptor(readFileSync(descriptorPath));
      const sealed = await js.seal(d, { message: text, files, fingerprint: owner.fingerprint });
      try {
        const r = await js.send(d, sealed, {
          fetch: plainFetch,
          ...(min === undefined ? {} : { minDrops: min }),
          ...(timeout === undefined ? {} : { timeout }),
        });
        return sendResult(t, r, sealed);
      } catch (e) {
        if (e instanceof js.SendError) {
          return {
            ...sendResult(t, e.result, sealed),
            ok: false,
            error: e,
          };
        }
        throw e;
      }
    },
    async collect(t, options = {}) {
      const texts = new Map();
      t.replyTargets ??= new Map();
      const taken = {
        has: (id) => t.taken.has(id),
        add: (id, hour) => t.taken.set(id, hour),
      };
      const r = await js.collect(
        t.d,
        owner.signing,
        owner.keys,
        (message, id) => {
          texts.set(id, textOf(message.parts[0].bytes));
          if (message.canReply) {
            t.replyTargets.set(id, message.replyTarget);
          }
        },
        { fetch: plainFetch, taken, ...options },
      );
      const unreachable = r.errors
        .filter((e) => !(e.error instanceof js.NightsideError))
        .map((e) => e.address);
      return {
        ok: r.failed.length === 0,
        stored: r.stored,
        texts,
        failed: r.failed,
        unreachable: [...new Set(unreachable)],
        raw: r,
      };
    },
    async receipt(t, phrase) {
      const r = await js.checkReceipt(t.d, phrase, { fetch: plainFetch });
      return {
        status: r.status,
        reply: r.reply === undefined ? undefined : textOf(r.reply.parts[0].bytes),
      };
    },
    async reply(t, id, text) {
      const sealed = await js.sealReply(t.d, owner.signing, t.replyTargets.get(id), {
        message: text,
      });
      return js.postReply(t.d, owner.signing, sealed, { fetch: plainFetch });
    },
  };

  const clients = [rustClient, jsClient];

  /** Runs `body` on a fresh trio and always closes it. */
  const withTrio = async (binding, options, body) => {
    const t = await trio(binding, options);
    try {
      return await body(t);
    } finally {
      await t.close();
    }
  };

  /** The envelope id as 32 bytes, from its base32 text. */
  const idBytes = (text) => {
    const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    const out = [];
    let bits = 0;
    let value = 0;
    for (const c of text) {
      value = ((value << 5) | alphabet.indexOf(c)) & 0xfff;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    return Buffer.from(out);
  };

  // ------------------------------------------------------------ the checks

  /** 2: a dead address and a slow one; the CLI waits out its own 120 s timeout. */
  const checkTwo = (client, binding, who) =>
    attempt(key, who, "2. a dead and a slow address do not stop the third; 1 of 3", () =>
      withTrio(binding, {}, async (t) => {
        await t.doors[0].down();
        t.doors[1].mode = "hang";
        const started = Date.now();
        const r = await client.send(t, { timeout: 3_000 });
        must(r.ok, `the send failed: ${r.error}`);
        must(r.committed === 1 && r.tried === 3, `${r.committed} of ${r.tried} committed`);
        must(
          t.addresses[0] in r.failed && t.addresses[1] in r.failed,
          "the dead or the slow address is not reported",
        );
        must(t.doors[1].log.length > 0, "the slow address was never tried");
        const listed = await t.listed(2);
        must(listed.includes(r.id), "the live drop does not list the message");
        return `${Math.round((Date.now() - started) / 1000)} s; slow address: ${r.failed[t.addresses[1]].slice(0, 80)}`;
      }),
    );

  for (const client of clients) {
    for (const binding of dropBindings) {
      const who = [client.name, binding.name];
      const step = (name, fn) => attempt(key, who, name, fn);
      // The CLI's per call timeout is 120 s (crates/nightside-cli/README.md,
      // "The HTTP client"), so its slow address case runs alongside the rest.
      const slow = client.name === "rust" ? checkTwo(client, binding, who) : undefined;

      await step("1. one envelope id at every address; the report names each failure", () =>
        withTrio(binding, {}, async (t) => {
          const all = await client.send(t);
          must(all.ok, `send failed: ${all.error}`);
          must(
            all.committed === 3 && all.tried === 3,
            `${all.committed} of ${all.tried} committed`,
          );
          for (let i = 0; i < 3; i++) {
            must((await t.listed(i)).includes(all.id), `${t.addresses[i]} does not list ${all.id}`);
          }
          await t.doors[1].down();
          const two = await client.send(t);
          must(
            two.ok && two.committed === 2 && two.tried === 3,
            `${two.committed} of ${two.tried}`,
          );
          sameSet("addresses reported", Object.keys(two.failed), [t.addresses[1]]);
          must(two.failed[t.addresses[1]].length > 0, "no reason given");
          return `3 of 3, then 2 of 3 with "${two.failed[t.addresses[1]].slice(0, 70)}"`;
        }),
      );

      if (slow === undefined) {
        await checkTwo(client, binding, who);
      }

      await step("3. fewer than min committed: fails, names where it is, shows the phrase", () =>
        withTrio(binding, {}, async (t) => {
          await t.doors[1].down();
          await t.doors[2].down();
          const r = await client.send(t, { min: 2 });
          must(!r.ok, "the send succeeded with 1 of 3 and min 2");
          must(r.committed === 1, `${r.committed} committed`);
          sameSet("addresses named as holding the copy", r.stays, [t.addresses[0]]);
          must(r.phrase?.split(" ").length === 10, "no receipt phrase shown");
          must((await t.listed(0)).includes(r.id), "the one drop does not hold the copy");
          return client.name === "js"
            ? "SendError min-drops with the report; the library leaves showing sealed.receipt to the caller, and committed > 0 says to"
            : "exit 1, the last line names the address, the words on standard error";
        }),
      );

      await step("3. min larger than the number of addresses: sent to all, then fails", () =>
        withTrio(binding, {}, async (t) => {
          const r = await client.send(t, { min: 4 });
          must(!r.ok, "the send succeeded with min 4 and 3 addresses");
          must(r.committed === 3 && r.tried === 3, `${r.committed} of ${r.tried}`);
          for (let i = 0; i < 3; i++) {
            must((await t.listed(i)).includes(r.id), `${t.addresses[i]} does not list it`);
          }
          return "3 of 3 committed, failed for want of 4";
        }),
      );

      await step("4. a 413 at one drop, an address the message exceeds is not tried", async () => {
        // The sender's descriptor: addresses 0 and 1 with no max, address 2
        // in a second carrier with max 2,000. Drop 0 holds a descriptor
        // whose carrier max is 4,096 (one drop with a smaller max, H42),
        // drop 1 the plain one; nothing stands behind address 2.
        const doors = [await startDoor(), await startDoor(), await startDoor()];
        const addresses = doors.map((d) => d.address);
        try {
          const sender = await sign(addresses.slice(0, 2), {
            more: [["http", [addresses[2]], 2000]],
          });
          const small = await sign(addresses, { max: 4096 });
          const plain = await sign(addresses);
          return await withTrio(
            binding,
            { doors: 2, dropDescriptors: [small, plain] },
            async (t) => {
              doors[0].target = t.doors[0].target;
              doors[1].target = t.doors[1].target;
              t.addresses = addresses;
              const r = await client.send(t, {
                descriptorPath: sender.path,
                files: [{ name: "notes.bin", bytes: pattern(10_000, 3) }],
              });
              must(r.ok, `the send failed: ${r.error}`);
              must(r.committed === 1 && r.tried === 3, `${r.committed} of ${r.tried}`);
              sameSet("addresses reported", Object.keys(r.failed), [addresses[0], addresses[2]]);
              must(
                /413|too-large|too large/.test(r.failed[addresses[0]]),
                `address 0: ${r.failed[addresses[0]]}`,
              );
              must(
                /too large|cap/i.test(r.failed[addresses[2]]),
                `address 2: ${r.failed[addresses[2]]}`,
              );
              must(
                doors[2].connections === 0,
                `address 2 got ${doors[2].connections} connection(s)`,
              );
              must(
                doors[0].log.some((e) => e.status === 413),
                "drop 0 did not answer 413",
              );
              return `413 at the smaller drop, ${addresses[2].replace(/.*:/, ":")} never contacted`;
            },
          );
        } finally {
          await Promise.all(doors.map((d) => d.stop()));
        }
      });

      // What the resume of case 5 sent to the interrupted address, for the
      // case after it.
      let resume;
      await step("5. over C: an upload to each address; an interrupted one resumes alone", () =>
        withTrio(binding, {}, async (t) => {
          const big = [{ name: "big.bin", bytes: pattern(2_500_000, 11) }];
          // Every address gets its own complete upload.
          const marks = t.marks();
          let id;
          if (client.name === "rust") {
            const r = await client.send(t, { files: big });
            must(r.ok && r.committed === 3, `first send: ${r.committed} of ${r.tried}: ${r.error}`);
            id = r.id;
          } else {
            const sealed = await jsClient.seal(t, { files: big });
            const r = await js.sendMessage(t.d, sealed, { fetch: plainFetch });
            must(
              r.committed === 3 && r.addresses.every((o) => o.mode === "upload"),
              "not uploaded to all three",
            );
            id = r.idText;
          }
          let chunks;
          t.doors.forEach((door, i) => {
            const log = door.since(marks[i]);
            const puts = log.filter((e) => e.method === "PUT").length;
            must(
              log.some((e) => e.method === "POST" && e.path === "/v1/uploads"),
              `no upload opened at ${i}`,
            );
            must(
              log.some((e) => e.path === `/v1/uploads/${id}/commit` && e.status === 204),
              `no commit at ${i}`,
            );
            chunks ??= puts;
            must(puts === chunks && puts > 1, `address ${i}: ${puts} chunks, expected ${chunks}`);
          });
          // An interrupted upload to address 1 resumes, and only there.
          const cutMark = t.doors[1].log.length;
          t.doors[1].reset("cut");
          t.doors[1].allow = 1;
          let resumeMarks;
          let second;
          if (client.name === "rust") {
            const r = await client.send(t, { files: big });
            must(
              r.ok && r.committed === 2,
              `interrupted send: ${r.committed} of ${r.tried}: ${r.error}`,
            );
            must(t.addresses[1] in r.failed, "the interrupted address is not reported");
            second = r.id;
            t.doors[1].reset("pass");
            resumeMarks = t.marks();
            const resumed = await cli(["send", "--resume", second, "--state-dir", t.state, PLAIN]);
            must(resumed.code === 0, `--resume: ${resumed.stderr.trim()}`);
          } else {
            const sealed = await jsClient.seal(t, { files: big });
            const uploads = await js.createUploads(t.d, sealed.envelope, {
              fetch: plainFetch,
              retries: 0,
            });
            const first = await Promise.allSettled(uploads.map((u) => u.send()));
            must(
              first[0].status === "fulfilled" &&
                first[1].status === "rejected" &&
                first[2].status === "fulfilled",
              `first round: ${first.map((f) => f.status).join(", ")}`,
            );
            second = uploads[0].idText;
            t.doors[1].reset("pass");
            resumeMarks = t.marks();
            await uploads[1].send();
            for (const u of uploads) {
              u.close();
            }
          }
          for (const i of [0, 2]) {
            must(
              t.doors[i].since(resumeMarks[i]).length === 0,
              `the resume sent requests to address ${i}`,
            );
          }
          const puts = (log) => log.filter((e) => e.method === "PUT");
          const held = new Set(
            puts(t.doors[1].log.slice(cutMark, resumeMarks[1]))
              .filter((e) => e.status === 204)
              .map((e) => e.path),
          );
          const sent = puts(t.doors[1].since(resumeMarks[1])).map((e) => e.path);
          resume = { chunks, held: held.size, sent };
          for (let i = 0; i < 3; i++) {
            must(
              (await t.listed(i)).includes(second),
              `${t.addresses[i]} does not list the resumed message`,
            );
          }
          return `${chunks} chunks per address, ${held.size} held before the resume; it sent ${sent.length} chunk requests, to address 1 only`;
        }),
      );

      await step("5. the resumed upload sends each chunk the drop is missing once", () => {
        must(resume !== undefined, "the upload case above did not get this far");
        const twice = resume.sent.filter((p, i) => resume.sent.indexOf(p) !== i);
        const missing = resume.chunks - resume.held;
        must(
          twice.length === 0 && resume.sent.length === missing,
          `${resume.sent.length} chunk requests for ${missing} missing chunks` +
            (twice.length > 0 ? `, ${twice.length} of them a chunk sent twice` : ""),
        );
        return `${missing} missing, ${resume.sent.length} sent`;
      });

      await step("6. two addresses of one drop: two committed, one copy stored", () =>
        withTrio(binding, { doors: 2, behind: [0, 0] }, async (t) => {
          const r = await client.send(t);
          must(r.ok && r.committed === 2 && r.tried === 2, `${r.committed} of ${r.tried}`);
          const entries = binding.storeEntries(t.dirs[0]);
          const id = idBytes(r.id);
          const keyed = (prefix) =>
            entries.filter(
              (e) =>
                Buffer.from(e.key).subarray(0, 2).toString() === prefix &&
                Buffer.from(e.key).includes(id),
            ).length;
          must(
            keyed("m/") === 1 && keyed("i/") === 1,
            `store: ${keyed("m/")} message and ${keyed("i/")} index entries`,
          );
          must((await t.listed(0)).filter((x) => x === r.id).length === 1, "listed more than once");
          return "2 of 2 addresses committed; the drop holds one message and one index entry";
        }),
      );

      await step("7. collect: one copy, acknowledged everywhere; two drops down; back again", () =>
        withTrio(binding, {}, async (t) => {
          const first = await client.send(t);
          must(first.ok && first.committed === 3, "first send");
          let marks = t.marks();
          const run1 = await client.collect(t);
          must(run1.ok, `collect failed: ${run1.raw.stderr ?? JSON.stringify(run1.raw.errors)}`);
          sameSet("stored", run1.stored, [first.id]);
          must(run1.texts.get(first.id) === TEXT, "the text differs");
          const fetches = t.doors.flatMap((door, i) =>
            door
              .since(marks[i])
              .filter((e) => e.method === "GET" && e.path.startsWith("/v1/messages/")),
          );
          must(fetches.length === 1, `${fetches.length} fetches for one message`);
          for (let i = 0; i < 3; i++) {
            must(
              !(await t.listed(i)).includes(first.id),
              `${t.addresses[i]} still lists it after the ack`,
            );
          }
          const second = await client.send(t);
          must(second.ok && second.committed === 3, "second send");
          await t.stop(1);
          await t.stop(2);
          const run2 = await client.collect(t);
          sameSet("stored with two drops down", run2.stored, [second.id]);
          sameSet("reported unreachable", run2.unreachable, [t.addresses[1], t.addresses[2]]);
          must(!(await t.listed(0)).includes(second.id), "drop 0 still lists it");
          await t.start(1);
          await t.start(2);
          marks = t.marks();
          const run3 = await client.collect(t);
          must(run3.ok, "third run failed");
          must(run3.stored.length === 0, `delivered again: ${run3.stored.join(", ")}`);
          for (const i of [1, 2]) {
            const log = t.doors[i].since(marks[i]);
            must(
              !log.some((e) => e.path.startsWith(`/v1/messages/${second.id}`)),
              `fetched again at ${i}`,
            );
            must(
              log.some(
                (e) => e.method === "POST" && e.path === "/v1/inbox/ack" && e.status === 204,
              ),
              `no ack at ${i}`,
            );
            must(!(await t.listed(i)).includes(second.id), `${t.addresses[i]} still lists it`);
          }
          return "stored once, read from the one drop left, then acknowledged at the two that came back";
        }),
      );

      await step(
        "8. changed chunks on one drop: another copy is stored, every copy acknowledged",
        () =>
          withTrio(binding, {}, async (t) => {
            const sent = await client.send(t);
            must(sent.ok && sent.committed === 3, "send");
            t.doors[0].mode = "tamper";
            const r = await client.collect(t);
            must(
              t.doors[0].tampered > 0,
              "the client never fetched the changed copy, so this case did not happen",
            );
            sameSet("stored", r.stored, [sent.id]);
            must(r.texts.get(sent.id) === TEXT, "the text differs");
            for (let i = 0; i < 3; i++) {
              must(!(await t.listed(i)).includes(sent.id), `${t.addresses[i]} still lists it`);
            }
            return "the changed copy was discarded, another opened, all three acknowledged";
          }),
      );

      await step(
        "9. only the lying drop reachable: nothing delivered or acknowledged; then once",
        () =>
          withTrio(binding, {}, async (t) => {
            const sent = await client.send(t);
            must(sent.ok && sent.committed === 3, "send");
            t.doors[0].mode = "tamper";
            await t.stop(1);
            await t.stop(2);
            const marks = t.marks();
            const run1 = await client.collect(t);
            must(t.doors[0].tampered > 0, "the changed copy was never fetched");
            must(!run1.ok, "the run reported success");
            must(run1.stored.length === 0, "delivered from a changed copy");
            must(
              !t.doors[0].since(marks[0]).some((e) => e.path === "/v1/inbox/ack"),
              "acknowledged at the lying drop",
            );
            must((await t.listed(0)).includes(sent.id), "the lying drop no longer lists it");
            await t.start(1);
            await t.start(2);
            const run2 = await client.collect(t);
            sameSet("stored in the second run", run2.stored, [sent.id]);
            must(run2.texts.get(sent.id) === TEXT, "the text differs");
            for (let i = 0; i < 3; i++) {
              must(!(await t.listed(i)).includes(sent.id), `${t.addresses[i]} still lists it`);
            }
            const run3 = await client.collect(t);
            must(run3.stored.length === 0, "delivered twice");
            return "failed and unacknowledged alone; delivered once and acknowledged at all three once an honest drop answered";
          }),
      );

      await step(
        "10. receipts: held, acknowledged at any drop; one reply read back from each",
        () =>
          withTrio(binding, { receipts: [true, true, false] }, async (t) => {
            const sent = await client.send(t);
            must(
              sent.ok && sent.committed === 3 && sent.phrase !== undefined,
              "send with a receipt",
            );
            const held = await client.receipt(t, sent.phrase);
            must(held.status === "held", `status ${held.status}, expected held`);
            await t.doors[1].down();
            await t.doors[2].down();
            const read = await client.collect(t);
            sameSet("stored", read.stored, [sent.id]);
            await t.doors[1].up();
            await t.doors[2].up();
            const acked = await client.receipt(t, sent.phrase);
            must(
              acked.status === "acknowledged",
              `status ${acked.status} after an ack at one drop`,
            );
            const answer = "Received. Thank you.";
            await client.reply(t, sent.id, answer);
            const token = (
              await receiptInternal.deriveReceipt(
                receiptInternal.canonicalPhrase(utf8(sent.phrase)),
              )
            ).tokenText;
            const answers = await Promise.all(
              t.doors.map((door) => get(door.port, `/v1/receipts/${token}`)),
            );
            must(
              answers[0].status === 200 && answers[1].status === 200,
              `status ${answers[0].status}, ${answers[1].status}`,
            );
            must(
              answers[2].status === 404,
              `the drop without receipts answered ${answers[2].status}`,
            );
            // The status may differ (the owner acknowledged at drop 0 only);
            // the reply, key 2 of the receipt state {1: status, 2: reply},
            // must not. Both status values take one byte.
            const replies = answers.slice(0, 2).map((a) => {
              const state = decode(new Uint8Array(a.body));
              must(state.size === 2 && state.has(2), "a drop has no reply");
              return a.body.subarray(4);
            });
            must(
              Buffer.compare(replies[0], replies[1]) === 0,
              "the two drops hold different replies",
            );
            const found = await client.receipt(t, sent.phrase);
            must(
              found.status === "acknowledged" && found.reply?.includes(answer),
              "the reply is not found",
            );
            return "one reply, the same bytes at both drops with receipts, 404 at the third";
          }),
      );

      await step(
        "11. route: only onion and no proxy fails before any request; onion asked, no http",
        async () => {
          const onionOnly = await sign([], { more: [["onion", [ONION]]] });
          const doors = [await startDoor(), await startDoor(), await startDoor()];
          const socks = client.name === "rust" ? await startRefusingSocks() : undefined;
          try {
            const both = await sign(
              doors.map((d) => d.address),
              { more: [["onion", [ONION]]] },
            );
            if (client.name === "rust") {
              const m = messageFiles(TEXT);
              const a = await cli([
                "send",
                "--to",
                onionOnly.path,
                "--fingerprint",
                owner.fingerprint,
                "--message",
                m.textPath,
              ]);
              must(
                a.code === 1 &&
                  a.stderr.includes("--tor-proxy") &&
                  a.stderr.includes("nothing was sent"),
                `no proxy: ${a.stderr.trim()}`,
              );
              const b = await cli([
                "send",
                "--to",
                both.path,
                "--fingerprint",
                owner.fingerprint,
                "--message",
                m.textPath,
                "--via",
                "onion",
                "--tor-proxy",
                `socks5h://127.0.0.1:${socks.port}`,
              ]);
              must(b.code === 1, "the send through a refusing proxy succeeded");
              must(
                socks.hosts.length > 0 && socks.hosts.every((h) => h.endsWith(".onion")),
                `proxy asked for ${socks.hosts.join(", ")}`,
              );
            } else {
              const calls = [];
              const recorder = async (url) => {
                calls.push(String(url));
                throw new TypeError("unreachable in this check");
              };
              const d1 = await js.readDescriptor(onionOnly.bytes);
              const s1 = await js.seal(d1, { message: TEXT, fingerprint: owner.fingerprint });
              let code;
              try {
                await js.send(d1, s1, { fetch: recorder });
              } catch (e) {
                code = e.code;
              }
              must(
                code === "address-refused" && calls.length === 0,
                `no http address: ${code}, ${calls.length} request(s)`,
              );
              const d2 = await js.readDescriptor(both.bytes);
              const s2 = await js.seal(d2, { message: TEXT, fingerprint: owner.fingerprint });
              await js.send(d2, s2, { fetch: recorder, to: `${ONION}/contact` }).catch(() => {});
              must(
                calls.length > 0 && calls.every((u) => new URL(u).hostname.endsWith(".onion")),
                `requests: ${calls.join(", ")}`,
              );
            }
            must(
              doors.every((d) => d.connections === 0),
              "an http address was contacted",
            );
            return client.name === "rust"
              ? "no proxy: refused, nothing sent; --via onion: only the onion host asked of the proxy"
              : "no http address: address-refused before any fetch; an onion `to`: only onion addresses fetched";
          } finally {
            await Promise.all(doors.map((d) => d.stop()));
            await socks?.stop();
          }
        },
      );

      await slow;
    }
  }
}
