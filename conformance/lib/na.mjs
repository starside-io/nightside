// SPDX-License-Identifier: Apache-2.0 OR MIT
// "Not applicable": the only reasons a case may have for not running, and
// the rule that checks each one (README.md, "Not applicable").
//
// A case is not applicable for one of two kinds of reason:
//
// - The adapter's: a member the case needs is a reason string instead of
//   an operation (README.md, "Adapters"). The string is the reason. A
//   member that is missing, empty or of another type declares nothing.
// - The suite's: a reason in SUITE_REASONS below, true of the case itself
//   whatever the binding (a vector no drop can start with), or of how the
//   suite is written (glue for a carrier written per binding by name).
//
// `problem(why, options)` says what is wrong with a not applicable case,
// or returns undefined when its reason stands. The runner records a case
// with a problem as a failure, never as not applicable.

/** The suite's own reasons, by key. Each says why, not just what. */
export const SUITE_REASONS = {
  "descriptor-refused":
    "a drop refuses to start with this vector's descriptor (its index says so), so no request can reach one",
  "glue-by-name":
    "this check's glue is written per binding, by name (rust, js), in its case file under conformance/; " +
    "a binding loaded with --adapter has none, so its operations cannot drive this carrier",
  "needs-rust-and-js":
    "this case runs the rust and the js binding against each other (the CLI signs, the js library " +
    "observes, or one sends and the other serves), and --only left one of them out",
  "qr-rule-payload":
    "the payload of this writer vector is defined by rule, not by a file, and `nightside qr` takes a " +
    "message or descriptor file only (crates/nightside-carriers tests cover the rule payloads)",
};

/**
 * What is wrong with a not applicable case, or undefined.
 *
 * `why` is `{ adapter, member }` for an adapter's reason (member may be a
 * dotted path, `receipts.seal`), or `{ suite, adapter?, need?, missing? }`
 * for a suite reason: `need` names what the binding would need (a member
 * or a glue name such as `glue:file`), and `missing` names a binding left
 * out of the run (by --only) or not built.
 */
export function problem(why, { requireBinaries, unbuilt }) {
  if (why === undefined || why === null) {
    return "no reason given";
  }
  const supports = (adapter, name) =>
    Array.isArray(adapter?.supports) && adapter.supports.includes(name);
  if (why.member !== undefined) {
    const value = valueAt(why.adapter, why.member);
    if (typeof value !== "string" || value.trim() === "") {
      return (
        `the ${why.adapter?.name} adapter declares no reason: \`${why.member}\` is ` +
        `${value === undefined ? "missing" : `a ${typeof value}`}, not an operation or a reason string`
      );
    }
    if (supports(why.adapter, why.member)) {
      return `the ${why.adapter.name} adapter declares it supports \`${why.member}\`, but gives the reason "${value}"`;
    }
    return undefined;
  }
  if (typeof why.suite !== "string" || SUITE_REASONS[why.suite] === undefined) {
    return `"${why.suite}" is not a declared reason of the suite`;
  }
  if (why.need !== undefined && supports(why.adapter, why.need)) {
    return `the ${why.adapter.name} adapter declares it supports \`${why.need}\``;
  }
  if (why.missing !== undefined && unbuilt.includes(why.missing)) {
    return requireBinaries
      ? `NIGHTSIDE_REQUIRE_BINARIES=1 and the ${why.missing} binding is not built`
      : `the ${why.missing} binding is not built`;
  }
  return undefined;
}

/** The reason text of a not applicable case whose reason stands. */
export function reasonOf(why) {
  if (why.member !== undefined) {
    return valueAt(why.adapter, why.member);
  }
  return SUITE_REASONS[why.suite];
}

/** Who declared the reason, for the report and the results. */
export function declaredBy(why) {
  return why.member !== undefined
    ? `adapter ${why.adapter.name}, \`${why.member}\``
    : `suite, ${why.suite}`;
}

function valueAt(object, path) {
  let value = object;
  for (const key of path.split(".")) {
    if (value === null || (typeof value !== "object" && typeof value !== "function")) {
      return undefined;
    }
    value = value[key];
  }
  return value;
}
