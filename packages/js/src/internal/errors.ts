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

  constructor(message: string, code: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "NightsideError";
    this.code = code;
  }
}

function fromWasm(e: unknown): NightsideError {
  const code = (e as { code?: unknown } | null)?.code;
  if (e instanceof Error && typeof code === "string") {
    return new NightsideError(e.message, code);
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
