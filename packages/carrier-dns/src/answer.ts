// SPDX-License-Identifier: Apache-2.0 OR MIT
// The answers of spec/carriers/dns.md, N5: one TXT string, `more`, `done`
// or the name of an H4 error code.

/** The H4 error code names, in wire order. */
export const ERROR_CODES = [
  "malformed",
  "too-large",
  "media-type",
  "suite",
  "profile",
  "recipient",
  "layout",
  "sealed",
  "auth",
  "not-found",
  "method",
  "busy",
  "full",
  "conflict",
  "incomplete",
] as const;

/** An H4 error code name. */
export type ErrorCode = (typeof ERROR_CODES)[number];

/** The answer to a frame: `more`, `done`, or an H4 error code name. */
export type Answer = "more" | "done" | ErrorCode;

/** Reads a TXT string; `undefined` unless it is exactly an answer of N5. */
export function parseAnswer(text: string): Answer | undefined {
  if (text === "more" || text === "done") {
    return text;
  }
  return (ERROR_CODES as readonly string[]).includes(text) ? (text as ErrorCode) : undefined;
}

/** `busy` and `full`: the sender waits at least 60 seconds and sends the frame again. */
export function isWait(answer: Answer): boolean {
  return answer === "busy" || answer === "full";
}

/** The answer for a commit result: `done` for a 2xx status, else its code. */
export function answerOfCommit(result: { status: number; code?: string }): Answer {
  if (result.status >= 200 && result.status < 300) {
    return "done";
  }
  return parseAnswer(result.code ?? "") ?? "malformed";
}
