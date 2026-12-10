// SPDX-License-Identifier: Apache-2.0 OR MIT
// The module sets a stable `code` on every Error it throws
// (crates/nightside-wasm, error.rs); this carries it to an exported class.

/**
 * A call failed inside the WebAssembly module. `code` is stable and meant
 * for branching (the codes are listed in the README); `message` is for
 * people and may change.
 */
export class NightsideError extends Error {
  readonly code: string;
  /**
   * The name of the nightside-core or nightside-discovery error behind this
   * one, when there is one (`InvalidPhrase`, `SignatureInvalid`,
   * `ReplyShape`, `ServFail`, `Rcode(5)`, `PinMismatch`): the exact rule
   * that failed. Like `code`, it never holds a secret.
   */
  readonly reason: string | undefined;

  constructor(message: string, code: string, options?: { cause?: unknown; reason?: string }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = "NightsideError";
    this.code = code;
    this.reason = options?.reason;
  }
}

/**
 * The owner fingerprint is not the one pinned (spec/discovery.md D2, D3
 * and D6, decision 6): `code` is `fingerprint-mismatch`, and both values
 * are here so a page can show them. One of the two sources is wrong or
 * hostile, and the library cannot tell which: nothing was sealed or sent.
 */
export class FingerprintMismatchError extends NightsideError {
  /** The fingerprint that was pinned: by the address, the DNS record's `k`, or the caller. */
  readonly expected: string;
  /** The fingerprint found: the verified descriptor's, or the record's `k` against a caller's pin. */
  readonly found: string;

  constructor(message: string, expected: string, found: string, reason?: string) {
    super(message, "fingerprint-mismatch", reason === undefined ? undefined : { reason });
    this.name = "FingerprintMismatchError";
    this.expected = expected;
    this.found = found;
  }
}

function fromWasm(e: unknown): NightsideError {
  const code = (e as { code?: unknown } | null)?.code;
  if (e instanceof Error && typeof code === "string") {
    const reason = (e as { reason?: unknown }).reason;
    return new NightsideError(e.message, code, typeof reason === "string" ? { reason } : undefined);
  }
  // A trap or a bad argument: no code from the module.
  return new NightsideError(e instanceof Error ? e.message : String(e), "internal", { cause: e });
}

/** The glue with every function wrapped to throw only NightsideErrors. */
export function coded<T extends object>(glue: T): T {
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(glue)) {
    out[name] =
      typeof value === "function"
        ? (...args: unknown[]) => {
            try {
              return value(...args);
            } catch (e) {
              throw fromWasm(e);
            }
          }
        : value;
  }
  return out as T;
}
