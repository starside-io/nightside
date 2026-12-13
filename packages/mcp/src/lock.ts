// SPDX-License-Identifier: Apache-2.0 OR MIT
// A queue of one: each holder runs once every earlier one is done.

/** One holder at a time, in the order asked (P15, rule 10). */
export class Lock {
  #tail: Promise<void> = Promise.resolve();

  /** Runs `work` once every earlier holder is done. */
  run<T>(work: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(work);
    this.#tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}
