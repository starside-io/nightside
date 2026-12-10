// SPDX-License-Identifier: Apache-2.0 OR MIT
// The sender loop of spec/carriers/dns.md, N3 and N5, as a state machine
// with no I/O and no clock of its own, the same rules as
// crates/nightside-carriers/src/dns/sender.rs:
//
// - at most `window` frames (1 to 4) in flight;
// - a frame with no answer 10 seconds after it was sent is sent again, up
//   to 5 times, then the sender gives up;
// - `done` for any frame: sent; another error code but `busy` and `full`:
//   stop and report it;
// - `busy` or `full`: the same frame again no sooner than 60 seconds later,
//   at most 5 times for one frame;
// - every frame answered, none `done` and none an error: frame 1 again; on
//   `more`, every frame once more, then give up.

import { type Answer, isWait } from "./answer.js";

export const RESEND_AFTER_MS = 10_000;
export const MAX_RESENDS = 5;
export const BUSY_WAIT_MS = 60_000;
export const WINDOW_MAX = 4;

/** How the loop ended. */
export type Outcome =
  | { readonly kind: "sent" }
  | { readonly kind: "refused"; readonly code: Answer }
  | { readonly kind: "no-answer"; readonly index: number }
  | { readonly kind: "lost" };

/** What the caller does next. */
export type Step =
  | { readonly kind: "send"; readonly index: number }
  | { readonly kind: "wait"; readonly until: number }
  | { readonly kind: "finished"; readonly outcome: Outcome };

type State =
  | { readonly s: "ready"; readonly at: number }
  | { readonly s: "in-flight"; readonly at: number }
  | { readonly s: "held" }
  | { readonly s: "idle" };

/** The sender loop for one envelope of `count` frames. Times are milliseconds on any monotonic clock. */
export class Sender {
  readonly #window: number;
  readonly #states: State[];
  readonly #sends: number[];
  readonly #waits: number[];
  #round: "first" | "probe" | "last" = "first";
  #outcome: Outcome | undefined;

  constructor(count: number, window = 1) {
    this.#window = Math.min(Math.max(Math.trunc(window), 1), WINDOW_MAX);
    this.#states = Array.from({ length: count }, () => ({ s: "ready", at: 0 }) as State);
    this.#sends = Array(count).fill(0);
    this.#waits = Array(count).fill(0);
    if (count === 0) {
      this.#outcome = { kind: "lost" };
    }
  }

  get outcome(): Outcome | undefined {
    return this.#outcome;
  }

  /** What to do at `now`. */
  next(now: number): Step {
    if (this.#outcome !== undefined) {
      return { kind: "finished", outcome: this.#outcome };
    }
    for (let i = 0; i < this.#states.length; i++) {
      const st = this.#states[i] as State;
      if (st.s === "in-flight" && now >= st.at + RESEND_AFTER_MS) {
        if ((this.#sends[i] as number) > MAX_RESENDS) {
          this.#outcome = { kind: "no-answer", index: i + 1 };
          return { kind: "finished", outcome: this.#outcome };
        }
        this.#states[i] = { s: "ready", at: now };
      }
    }
    const inFlight = this.#states.filter((s) => s.s === "in-flight").length;
    if (inFlight < this.#window) {
      const i = this.#states.findIndex((s) => s.s === "ready" && s.at <= now);
      if (i >= 0) {
        this.#states[i] = { s: "in-flight", at: now };
        this.#sends[i] = (this.#sends[i] as number) + 1;
        return { kind: "send", index: i + 1 };
      }
    }
    if (this.#states.every((s): boolean => s.s === "held" || s.s === "idle")) {
      if (this.#round === "last") {
        this.#outcome = { kind: "lost" };
        return { kind: "finished", outcome: this.#outcome };
      }
      const only = this.#round === "first" ? 0 : undefined;
      this.#round = this.#round === "first" ? "probe" : "last";
      for (let i = 0; i < this.#states.length; i++) {
        this.#states[i] =
          only === undefined || only === i ? { s: "ready", at: now } : { s: "idle" };
        this.#sends[i] = 0;
      }
      return this.next(now);
    }
    let until = Number.POSITIVE_INFINITY;
    for (const st of this.#states) {
      if (st.s === "in-flight") {
        until = Math.min(until, st.at + RESEND_AFTER_MS);
      } else if (st.s === "ready" && inFlight < this.#window) {
        until = Math.min(until, st.at);
      }
    }
    return { kind: "wait", until: Math.max(Number.isFinite(until) ? until : now, now) };
  }

  /** Reports the answer to frame `index` (1 to count), received at `now`. */
  answered(index: number, answer: Answer, now: number): void {
    const i = index - 1;
    const st = this.#states[i];
    if (this.#outcome !== undefined || st === undefined) {
      return;
    }
    if (answer === "done") {
      this.#outcome = { kind: "sent" };
    } else if (isWait(answer)) {
      if (st.s !== "in-flight") {
        return;
      }
      this.#waits[i] = (this.#waits[i] as number) + 1;
      if ((this.#waits[i] as number) > MAX_RESENDS) {
        this.#outcome = { kind: "refused", code: answer };
      } else {
        this.#states[i] = { s: "ready", at: now + BUSY_WAIT_MS };
        this.#sends[i] = 0;
      }
    } else if (answer !== "more") {
      this.#outcome = { kind: "refused", code: answer };
    } else if (st.s === "in-flight") {
      this.#states[i] = { s: "held" };
    }
  }
}
