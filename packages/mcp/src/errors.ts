// SPDX-License-Identifier: Apache-2.0 OR MIT
// Tool errors (spec/plugins.md P12): plugin-seed's ToolError codes, and the
// server's own fixed sentences. A message never quotes sender data, a key,
// a file's content or the message of a lower layer.

/** The codes of P12, one to one with plugin-seed's `ToolError`. */
export type ToolErrorCode =
  | "invalid_input"
  | "not_found"
  | "refused"
  | "conflict"
  | "unavailable"
  | "not_implemented"
  | "failed";

/** A failed tool call: a code of P12, a fixed sentence, and counts, codes, ids or booleans. */
export class NightsideToolError extends Error {
  readonly code: ToolErrorCode;
  readonly detail?: Record<string, unknown>;

  constructor(code: ToolErrorCode, message: string, detail?: Record<string, unknown>) {
    super(message);
    this.name = "NightsideToolError";
    this.code = code;
    if (detail !== undefined) {
      this.detail = detail;
    }
  }
}

/** Every sentence a tool error carries. */
export const MESSAGES = {
  invalidInput: "The arguments do not match the tool's input schema.",
  noKey: "No key file is configured: start the server with --key or NIGHTSIDE_KEY.",
  keyUnreadable:
    "The key file cannot be read, or is not a key file of nightside init: check the file given with --key or NIGHTSIDE_KEY.",
  keyOpen:
    "The key file can be read by group or others: run chmod 600 on it, as the CLI asks, and call again.",
  noAt: "No drop is configured: start the server with --at or NIGHTSIDE_AT.",
  noDoh: "The drop of --at is a name address, which needs --doh or NIGHTSIDE_DOH.",
  atOnion:
    "The drop of --at is an onion address, which this server cannot reach: run nightside inbox with the same messages folder.",
  atUnusable: "The drop of --at cannot be used: check the address given with --at or NIGHTSIDE_AT.",
  unreachable: "The drop's descriptor could not be fetched from the address of --at.",
  descriptorFile: "The descriptor file of --at cannot be read.",
  noHttp:
    "The descriptor lists no http address, and this server reaches http addresses only: run nightside inbox with the same messages folder.",
  descriptorInvalid: "The descriptor does not verify.",
  wrongOwner: "The descriptor's owner key is not the key file's owner key.",
  noDir: "No messages folder is configured: start the server with --dir or NIGHTSIDE_DIR.",
  dirUnreadable: "The messages folder cannot be read.",
  dirUnwritable: "The messages folder cannot be written.",
  notStored: "No such stored message.",
  noPart: "The message has no such part.",
  badOffset: "The offset is past the end of the part, or not at the start of a character.",
  notShown:
    "This message's profile is not shown to tools. The owner can allow it when starting the server.",
  needsConfirmation:
    "This call changes something outside this computer and needs the owner's yes to this exact call: call again with confirmedByUser true once the owner said yes.",
  noReplyTo:
    "This message cannot be answered: its sender asked for no reply, or its profile takes none.",
  tooLong: "The reply text is over 65,536 bytes in UTF-8.",
  failed: "The call failed.",
} as const;

/** A NightsideToolError as it is, or `failed` for anything else. */
export function toolError(e: unknown): NightsideToolError {
  return e instanceof NightsideToolError ? e : new NightsideToolError("failed", MESSAGES.failed);
}
