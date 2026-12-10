// SPDX-License-Identifier: Apache-2.0 OR MIT
// @starside-io/nightside-carrier-folder: the folder carrier
// (spec/carriers/folder.md), for Node. Senders write sealed messages into
// a shared folder as `{id}.nightside`; the owner lists, reads, opens and
// removes them.

export { envelopeId } from "./envelope-id.js";
export {
  type FolderListing,
  type ListedFile,
  listMessages,
  type ReadOptions,
  type ReadResult,
  readMessage,
  removeMessage,
  type WriteResult,
  writeMessage,
} from "./folder.js";
export {
  classify,
  DESCRIPTOR_NAME,
  type Decision,
  decide,
  type EntryClass,
  type EntryKind,
  firstByteOk,
  HOUR,
  ID_TEXT_LENGTH,
  idText,
  isStale,
  MESSAGE_SUFFIX,
  messageName,
  RANDOM_LENGTH,
  randomChars,
  removes,
  STALE_AFTER,
  startOfHour,
  TEMP_SUFFIX,
  tempName,
} from "./names.js";
