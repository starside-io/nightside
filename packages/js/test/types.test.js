// SPDX-License-Identifier: Apache-2.0 OR MIT
// The published declarations type-check for a strict consumer that does
// not skip library checks: a throwaway project imports every entry point
// with types in package.json "exports" (resolved to dist through a link to
// this package) and the workspace's own tsc checks it. Run after the build.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const pkgDir = fileURLToPath(new URL("../", import.meta.url));
const tsc = fileURLToPath(new URL("../../../node_modules/typescript/bin/tsc", import.meta.url));
const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
const entries = Object.entries(pkg.exports)
  .filter(([, target]) => typeof target === "object" && target.types !== undefined)
  .map(([path]) => `${pkg.name}${path.slice(1)}`);

test(`${pkg.name}: every typed entry point checks with strict and skipLibCheck false`, () => {
  assert.ok(entries.length > 0);
  const dir = mkdtempSync(join(tmpdir(), "nightside-types-"));
  try {
    const scope = join(dir, "node_modules", pkg.name.split("/")[0]);
    mkdirSync(scope, { recursive: true });
    symlinkSync(pkgDir, join(dir, "node_modules", pkg.name), "dir");
    const imports = entries.map((e, i) => `import * as e${i} from "${e}";`).join("\n");
    const all = entries.map((_, i) => `e${i}`).join(", ");
    // SendOptions takes the user's `to` (spec/carriers/onion.md, O4) as a string or a URL.
    const sendOptions = [
      'import type { SendOptions } from "@starside-io/nightside/carrier";',
      'export const onion: SendOptions = { to: "http://exampleabcxyz.onion/v1" };',
      'export const both: SendOptions = { to: new URL("https://drop.example.com"), address: "x" };',
    ].join("\n");
    // Every export for large messages, used as a strict caller would.
    const large = `
import {
  createUpload, sealStream, sendMessage, SealStream, Upload,
  type SealedChunk, type SendAnyOptions, type SendAnyResult, type SizedStream,
  type StreamSealOptions, type UploadProgress,
} from "@starside-io/nightside/upload";
import {
  fetchChunk, fetchHead, openHead, readMessage, OpenedHead, PartReader,
  type AcceptedPart, type ChunkSource, type PartInfo, type Provisional,
} from "@starside-io/nightside/open";
import { fetchChunk as fc2, fetchHead as fh2 } from "@starside-io/nightside/carrier";
declare const drop: Uint8Array;
declare const owner: { ed25519Seed: Uint8Array; mlDsa87Seed: Uint8Array };
declare const file: File;
export async function large(): Promise<number> {
  const sized: SizedStream = { size: 3, stream: new Blob(["abc"]).stream() };
  const options: StreamSealOptions = { message: "hi", files: [file, sized, { bytes: new Uint8Array(1) }] };
  const s: SealStream = await sealStream(drop, options);
  const c: SealedChunk | undefined = await s.next();
  const part0: Uint8Array = await s.finish();
  const envelope: Uint8Array = await s.toEnvelope();
  s.close();
  const sendOptions: SendAnyOptions = {
    mode: "upload",
    concurrency: 2,
    retries: 3,
    onProgress: (p: UploadProgress) => p.sentBytes / p.totalBytes,
    signal: new AbortController().signal,
  };
  const r: SendAnyResult = await sendMessage(drop, s, sendOptions);
  const mode: "compact" | "upload" = r.mode;
  const u: Upload = await createUpload(drop, { envelope }, { to: "https://drop.example.com" });
  await u.send({ signal: AbortSignal.timeout(1000) });
  const n: number = u.progress.sentChunks;
  u.close();
  const head: Uint8Array = await fetchHead(drop, owner, r.idText);
  const chunk: Uint8Array = await fetchChunk(drop, owner, head, 1, 0);
  const source: ChunkSource = async (part, index) => (part + index > 0 ? chunk : head);
  const keys = [{ kid: new Uint8Array(2), suite: "xwing", privateKey: new Uint8Array(32) }];
  const m: OpenedHead = await openHead(head, keys, source);
  const info: PartInfo | undefined = m.parts[0];
  const reader: PartReader = await m.readPart(1);
  for await (const p of reader.chunks()) {
    const provisional: Provisional = p;
    const bytes: Uint8Array = provisional.provisionalBytes;
    // @ts-expect-error provisional bytes are read through provisionalBytes only
    provisional.bytes;
    void bytes;
  }
  const accepted: AcceptedPart = await reader.finish();
  const secret: Uint8Array | undefined = accepted.secret;
  const stream: ReadableStream<Uint8Array> = (await m.readPart(2)).stream();
  const remote: OpenedHead = await readMessage(drop, owner, r.id, keys, { retries: 2 });
  void [c, part0, mode, n, info, secret, stream, remote, fc2, fh2];
  return accepted.size;
}
`;
    // Every export of receipts, replies and discovery, as a strict caller.
    const receipts = `
import {
  parsePhrase, seal, type ReceiptPhrase, type SealOptions, type Sealed,
} from "@starside-io/nightside/seal";
import {
  checkReceipt, postReply, setReplyWasm,
  type CheckReceiptOptions, type OpenedReply, type ReceiptCheck, type ReplyToPost,
} from "@starside-io/nightside/carrier";
import { checkReceipt as cr2 } from "@starside-io/nightside";
import {
  open, openHead as oh2, postReply as pr2, sealReply,
  type Opened, type ReplyOptions, type ReplyTarget, type SealedReply,
} from "@starside-io/nightside/open";
import { sealStream as ss2 } from "@starside-io/nightside/upload";
import {
  FingerprintMismatchError, NightsideError as NE, parseAddress, resolve, setDiscoveryWasm,
  type Address, type DropUrlAddress, type KeyAddress, type NameAddress,
  type ResolveOptions, type Resolved,
} from "@starside-io/nightside/discovery";
declare const d: Uint8Array;
declare const ownerKey: { ed25519Seed: Uint8Array; mlDsa87Seed: Uint8Array };
export async function receipts(): Promise<string> {
  const options: SealOptions = { message: "hi", receipt: false };
  const sealed: Sealed = await seal(d, { ...options, receipt: true });
  const phrase: ReceiptPhrase | undefined = sealed.receipt;
  const words: string = phrase === undefined ? "" : phrase.words();
  phrase?.wipe();
  const shown: string = String(phrase) + JSON.stringify(phrase);
  const typed: ReceiptPhrase = await parsePhrase(words);
  // @ts-expect-error phrases come from seal and parsePhrase only
  const forged: ReceiptPhrase = { words: () => "x" };
  const checkOptions: CheckReceiptOptions = { address: "x", to: new URL("https://a.example") };
  const check: ReceiptCheck = await checkReceipt(d, typed, checkOptions);
  const status: "unknown" | "held" | "acknowledged" = check.status;
  const reply: OpenedReply | undefined = (await cr2(d, "ten words")).reply;
  const replyText: Uint8Array | undefined = reply?.parts[0]?.bytes;
  const opened: Opened = await open(d, [{ kid: d, suite: "xwing", privateKey: d }]);
  const can: boolean = opened.canReply;
  const target: ReplyTarget | undefined = opened.replyTarget ?? (await oh2(d, [])).replyTarget;
  if (target !== undefined) {
    const kept: ReplyTarget = { ...target };
    const replyOptions: ReplyOptions = { message: "ok", files: [{ bytes: d }], from: "desk" };
    const r: SealedReply = await sealReply(d, ownerKey, kept, replyOptions);
    const toPost: ReplyToPost = r;
    await postReply(d, ownerKey, toPost, { address: "x" });
    await pr2(d, ownerKey, r);
  }
  const streamed = await ss2(d, { message: "x", receipt: true });
  const streamedPhrase: ReceiptPhrase | undefined = streamed.receipt;
  setReplyWasm(async () => new Uint8Array(0));
  setDiscoveryWasm(async () => new Uint8Array(0));
  const a: Address = await parseAddress("tips@example.com");
  if (a.kind === "key") {
    const k: KeyAddress = a;
    void [k.fingerprint, k.host, k.descriptorUrl, k.onion];
  } else if (a.kind === "name") {
    const n: NameAddress = a;
    void n.recordName;
  } else {
    const u: DropUrlAddress = a;
    void u.url;
  }
  const resolveOptions: ResolveOptions = {
    doh: new URL("https://doh.example/dns-query"),
    fingerprint: "x",
    onion: false,
    fetch,
  };
  const resolved: Resolved = await resolve("tips@example.com", resolveOptions);
  const auth: boolean | undefined = resolved.authenticated;
  try {
    await resolve(resolved.to);
  } catch (e) {
    if (e instanceof FingerprintMismatchError) {
      const both: [string, string] = [e.expected, e.found];
      const ne: NE = e;
      void [both, ne.reason, ne.code];
    }
  }
  void [shown, forged, status, replyText, can, streamedPhrase, auth];
  return resolved.drop.fingerprint;
}
`;
    writeFileSync(
      join(dir, "check.ts"),
      `${imports}\n${sendOptions}\n${large}\n${receipts}\nexport const all = [${all}];\n`,
    );
    const compilerOptions = {
      strict: true,
      skipLibCheck: false,
      module: "nodenext",
      moduleResolution: "nodenext",
      target: "es2022",
      lib: ["es2022", "dom"],
      types: [],
      noEmit: true,
    };
    writeFileSync(
      join(dir, "tsconfig.json"),
      JSON.stringify({ compilerOptions, files: ["check.ts"] }),
    );
    const result = spawnSync(process.execPath, [tsc, "-p", dir], { encoding: "utf8" });
    assert.equal(
      result.status,
      0,
      `tsc failed for ${entries.join(", ")}:\n${result.stdout}${result.stderr}`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
