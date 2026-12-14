# @starside-io/nightside-form

`<nightside-form>`, a web component that seals a message in the sender's browser and posts it to a Nightside drop ([spec/carriers/http.md, H16](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#browser-form-in-01-h16)). The drop only ever holds ciphertext. From 0.4 it shows the sender a receipt of ten words once, and a second element, `<nightside-receipt>`, takes those words to check whether the owner has the message and to read the owner's reply ([H35](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#receipts-and-replies-in-clients-h35)). All checks and all cryptography run in the WebAssembly builds of `@starside-io/nightside`.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). File uploads above the compact cap (0.3), and receipts, `<nightside-receipt>` and key and name addresses (0.4) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4". The 0.6 work ships from 0.6.0 on, and so does anything in sections and lines marked "from 0.6".

## Install

```
npm install @starside-io/nightside-form
```

The package ships two things:

| File                                                              | For                                                                                                                                                          |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `dist/nightside-form.js` and the three `.wasm` files next to it   | A website that serves the form itself: one script file, which registers both elements when it runs, and the modules it loads ([What to host](#what-to-host)) |
| `dist/index.js` (`import ... from "@starside-io/nightside-form"`) | A site with its own bundler: `define()`, `NightsideForm`, `NightsideReceipt`, `defaultStrings`. Importing it registers nothing                               |

## On a website

Copy the files listed in [What to host](#what-to-host) from the package's `dist/` to the same folder on your site, and serve them from your own origin. Then:

```html
<script type="module" src="/nightside/nightside-form.js"
        integrity="sha256-PASTE-THE-INTEGRITY-VALUE"></script>

<nightside-form to="https://drop.example.com/v1"
                fingerprint="rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq">
  <p>
    This form seals your message in your browser and needs JavaScript.
    Without it, use the drop's
    <a href="https://drop.example.com/v1/paste" rel="noreferrer">page for sealed messages</a>,
    which needs no JavaScript.
  </p>
</nightside-form>
```

The fallback above is for a drop that offers the no-script page (from 0.2). For a drop that does not, see [Fallback content](#fallback-content).

The `integrity` value is in `dist/nightside-form.json` (key `integrity`), and the build prints it. The script loads `nightside-form.wasm` from next to itself and checks its SHA-256 against the value built into the script before it instantiates anything. A module that does not match is never run, and the form shows a failure.

The page's Content Security Policy, if it has one, must allow the script, `connect-src` to the drop's origin and the script's own origin, and WebAssembly (`script-src 'wasm-unsafe-eval'`). A form whose `to` is a name address also needs `connect-src` to its DNS over HTTPS server ([Addresses](#addresses-from-04)).

### What to host

| File                            | Loaded                                                                       | Bytes (gzip), 0.4 |
| ------------------------------- | ---------------------------------------------------------------------------- | ----------------: |
| `nightside-form.js`             | by the `<script>` tag, with `integrity` from `nightside-form.json`           |   83,766 (22,757) |
| `nightside-form.wasm`           | on the first seal or check (the sender module)                               | 804,347 (257,376) |
| `nightside-form-reply.wasm`     | only when a receipt check meets an owner's reply (opening a reply), from 0.4 | 690,215 (204,466) |
| `nightside-form-discovery.wasm` | only when `to` is a key or name address, from 0.4                            |   60,684 (28,297) |

The three modules sit next to each other: the script finds `nightside-form.wasm` next to itself (or at the `wasm` attribute) and the other two next to that. The script carries the SHA-256 of each module and checks it before it instantiates the module, so the one `integrity` value (and the descriptor's `form` hash) covers all four files. `nightside-form.json` holds every hash (`sha256`, `integrity`, `wasmSha256`, `replyWasmSha256`, `discoveryWasmSha256`); it is for you and is not loaded by the page. A page that never checks receipts and never uses a key or name address never fetches the last two, but they should be hosted anyway: a missing one only fails the feature that needs it.

Use the `integrity` attribute on the script tag, `type="module"`, and `crossorigin="anonymous"` when the script is on another origin than the page. The modules need no attribute: their hashes are inside the script.

## Attributes

| Attribute     | Required | Meaning                                                                                                                                                                                                                                                                                                                         |
| ------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `to`          | yes      | The drop URL: an `https` origin or any URL on it, or `http` when the host is a `.onion` address. The form fetches the descriptor from `/.well-known/nightside` on that origin and verifies both owner signatures before it uses anything in it. From 0.4 also a key address or a name address ([Addresses](#addresses-from-04)) |
| `fingerprint` | no       | The owner fingerprint, 52 characters of lowercase base32. When set, a descriptor with another fingerprint is refused and nothing is sealed                                                                                                                                                                                      |
| `profile`     | no       | The profile to seal under. Default `contact`                                                                                                                                                                                                                                                                                    |
| `type`        | no       | The message type. Default `contact/v1`                                                                                                                                                                                                                                                                                          |
| `receipt`     | no       | From 0.4. `off`: seal with no receipt, whatever the profile. Absent or empty: a receipt on `tip` and `contact`, none on the others. Any other value is refused ([Receipts](#receipts-from-04))                                                                                                                                  |
| `doh`         | no       | From 0.4. The DNS over HTTPS server (an `https` URL) that looks up a name address in `to`. Required for a name address, unused otherwise. There is no default                                                                                                                                                                   |
| `wasm`        | no       | One-file script only: another URL for the sender module, on the same origin as the script; the reply and discovery modules are looked for next to it. Any other origin is refused. One page loads one of each module: the first element's URL is used                                                                           |

The form refuses, with a visible message and before anything is sealed, when `to` is missing or not one of the three address forms, when `to` is a name address and `doh` is missing or not an `https` URL (from 0.4), when `receipt` is neither empty nor `off` (from 0.4), when `fingerprint` is malformed or differs from the descriptor's, when the descriptor does not offer the profile or does not accept the type, when `to` is an onion address and the descriptor lists no onion address (from 0.2), and when the message and files alone (the message's UTF-8 bytes plus the file sizes) are already larger than the drop takes: the compact cap `C` (the smaller of the descriptor's `limits.compact` and the `max` of the carrier the form sends through; from 0.6 the smallest over the addresses it sends to) for a drop that takes no uploads, the message cap `M` (the smaller of `limits.message` and the same `max`; from 0.6 the largest over those addresses) for one that does (from 0.3, see [Large files](#large-files-from-03)). That is a cheap early check; the sealed message's exact length is checked against the same cap before anything is sent, and one over it is refused too (nothing is sent).

## What it does

- A message (required), the sender's contact details (optional, one line of free text) and files (optional, any number). The message is part 1 and the body; each file is the next part, under its file name. The contact details are sealed as the manifest `from`, for the owner only, and only when the sender typed something other than spaces; left empty, the manifest has no `from`. The protocol sets no length limit on them, and the form adds none.
- The descriptor is fetched once, when the sender first moves into the form, and kept until something fails. Each submit seals and sends one compact envelope to the descriptor's first `http` address, or, from 0.3, uploads a message larger than the compact cap there ([Large files](#large-files-from-03)). From 0.6 it seals once and sends the same envelope, or the same upload, to every `http` address of the descriptor ([H37, H38](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#which-addresses-h37)); see [Several drops](#several-drops-from-06).
- From 0.2, when `to` is an onion address (its host ends in `.onion`), the form sends to the first address of the descriptor's first `onion` carrier instead, and from 0.6 to every onion address of the descriptor ([spec/carriers/onion.md, O4](https://github.com/starside-io/nightside/blob/main/spec/carriers/onion.md#choosing-an-address-o4)). If the descriptor lists no onion address, the form fails with a visible message (`onionMissing`) and seals and sends nothing: it never falls back to an `http` address. Outside Tor Browser an onion `to` cannot be reached, so the descriptor fetch fails and nothing is sent. The form takes addresses only from the verified descriptor and ignores any `Onion-Location` header field (O7).
- States: idle, working (the controls are disabled), sent, failed. On success the form says the message was sent and clears every field (message, contact details, files); from 0.4, when the message has a receipt, it also shows the ten words until the sender chooses Done ([Receipts](#receipts-from-04)). On failure it shows one short message for the cause and keeps what the sender typed.
- It sends requests only to the origin of `to`, the origins of the addresses in the verified descriptor, and the origin the script was loaded from (the modules): `GET`, `POST` and, for uploads, `PUT`. For a key or name address, the origin of `to` is the origin the descriptor came from; for a name address only, the form also sends one `POST` to the `doh` server. No cookies, no `localStorage`, `sessionStorage`, IndexedDB or Cache API.
- No form history: the form, the message and the contact details field carry `autocomplete="off"`, so the browser is asked not to keep what was typed in them. No fonts, images, external styles or analytics. Every request is sent with no credentials and no referrer.

## Styling

The element renders in a shadow root with plain, neutral styles that inherit the page's font and color. Change them with these custom properties on the element:

| Property                             | Default             |
| ------------------------------------ | ------------------- |
| `--nightside-form-gap`               | `0.75rem`           |
| `--nightside-form-color`             | `inherit`           |
| `--nightside-form-label-weight`      | `600`               |
| `--nightside-form-border`            | `1px solid #8a8a8a` |
| `--nightside-form-radius`            | `4px`               |
| `--nightside-form-field-background`  | `transparent`       |
| `--nightside-form-message-height`    | `8rem`              |
| `--nightside-form-button-background` | `#f0f0f0`           |
| `--nightside-form-button-color`      | `#111`              |
| `--nightside-form-focus-color`       | `currentColor`      |
| `--nightside-form-error-color`       | `#b00020`           |
| `--nightside-form-progress-color`    | `auto`              |
| `--nightside-form-words-font`        | `ui-monospace, ...` |
| `--nightside-form-words-columns`     | `2`                 |

Or style the parts with `::part()`: `form`, `fieldset`, `label`, `message` (the textarea), `from` (the contact details input), `files` (the file input), `submit`, `status`, for large files `notice`, `progress`, `cancel` and `resume`, and for the receipt (from 0.4) `receipt`, `receipt-heading`, `receipt-intro`, `receipt-words` (the list), `receipt-word`, `receipt-address`, `receipt-once` and `receipt-done`. `<nightside-receipt>` takes the same custom properties, and has the parts `form`, `fieldset`, `label`, `words` (the input), `submit`, `status`, `result`, `receipt-status`, `reply`, `reply-heading`, `reply-verified`, `reply-from`, `reply-texts`, `reply-text`, `reply-files`, `reply-file`, `reply-download` and `clear`.

```css
nightside-form::part(submit) {
  background: #222;
  color: #fff;
}
```

## Text

Every visible string is in one table, `defaultStrings`. Replace any of them through the element's `strings` property:

```js
document.querySelector("nightside-form").strings = { submit: "Send", sent: "Thank you." };
```

The label of the contact details field is `fromLabel` (default "Your contact details (optional)"). The `refused` string may contain `{code}`, which becomes the drop's error code (such as `suite`). The `uploading` string may contain `{percent}`, which becomes how much of an upload is sent, in whole percent. From 0.4: `receiptAddress` contains `{address}` (the `to` the message went to), `fingerprintPair` contains `{expected}` and `{found}`, `replyFrom` contains `{from}` and `replyFile` contains `{name}`. Both elements read the same table, and each has its own `strings` property.

## With a bundler

```js
import { define } from "@starside-io/nightside-form";

define();
```

`define()` registers `<nightside-form>` and `<nightside-receipt>`, once each. Here `@starside-io/nightside` loads its own modules the way your bundler serves them, with no hash check of its own and no `wasm` attribute: your bundle is what you pin. `@starside-io/nightside/upload` and `@starside-io/nightside/discovery` are dynamic `import()`s, so your bundler can split them into chunks loaded on demand; the receipt check of `@starside-io/nightside/carrier` is imported by name, so a bundler leaves out the owner calls of that entry point.

## Fallback content

The element's own children are what a browser shows with scripts off (Tor Browser at its Safest level, for one). Once the script runs, the shadow root replaces them. With scripts off nothing in the element runs, so the fallback is whatever you write there ([spec/carriers/http.md, H22](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#browser-form-with-scripts-off-from-02-h22)).

From 0.2, where the drop offers the no-script page, link to it: `{addr}/paste`, for the address the sender should use (the onion address on an onion page), with a sentence saying that page needs no JavaScript. To find out whether a drop offers it, request `GET {addr}/paste`: a drop that does not answers 404.

```html
<nightside-form to="http://exampleabcxyz.onion/v1">
  <p>
    This form seals your message in your browser and needs JavaScript.
    Without it, use the drop's
    <a href="http://exampleabcxyz.onion/v1/paste" rel="noreferrer">page for sealed messages</a>,
    which needs no JavaScript.
  </p>
</nightside-form>
```

- The link is the address followed by `/paste` and nothing else: no query string, no fragment, nothing the sender typed or anything about the sender.
- `rel="noreferrer"` keeps the browser from telling the drop which page the sender came from.

Where the drop does not offer the page (every 0.1 drop), the fallback stays a note to seal and send with the `nightside` CLI:

```html
<nightside-form to="https://drop.example.com/v1"
                fingerprint="rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq">
  <p>
    This form seals your message in your browser and needs JavaScript.
    Without it, seal and send your message with the <code>nightside</code> command line tool:
    <code>nightside send --to https://drop.example.com/v1 --fingerprint rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq --profile contact --type contact/v1 --message message.txt</code>
  </p>
</nightside-form>
```

## Large files (from 0.3)

A message whose sealed form is larger than the drop's compact cap `C` goes as an upload ([spec/carriers/http.md, H23 to H27 and H31](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#paths-without-scripts-and-the-browser-form-h31)): the form opens it with the message header, sends the sealed chunks of 1 MiB one `PUT` each, at most 4 at a time, and commits it.

**Limits.**

| Message and files               | What the form does                                                                                                                                                                        |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sealed, at most `C`             | Sends it compactly, as before. The upload client is not loaded                                                                                                                            |
| Over `C`, at most `M`           | Uploads it. A file is read by slices of one chunk and sealed as it goes; at most a few chunks are held in memory, never a whole file                                                      |
| Over `M`                        | Refuses before anything is sealed: `overMessageCap`                                                                                                                                       |
| Over `C`, drop takes no uploads | Refuses before anything is sealed: `tooLarge`. A drop that takes none sets `limits.message` equal to `limits.compact`; one that answers its upload paths 404 anyway gets the same message |

`C` is the smaller of `limits.compact` and the carrier's `max`, `M` the smaller of `limits.message` and that `max`, for the address the form sends to (its onion address when `to` is one: an upload never touches the clearnet for an onion `to`). From 0.6, with several addresses, `C` is the smallest of theirs and `M` the largest, and an address whose own `M` the message is over is left out.

**What the sender sees.**

- Before a large send starts: when the files chosen take the message over `C`, a note under the button (`largeNotice`) says the files go in pieces, that the page has to stay open, and that closing or reloading it loses the upload.
- While uploading: a native `<progress>` element labelled `progressLabel`, whose value is the bytes the drop holds out of the total, with the percent as its text alternative, and the status line `uploading` ("Uploading: 42% sent. ..."). A `cancel` button stops it.
- After a cancel (`cancelled`), a network failure that outlasted the retries (`interrupted`), or a busy or full drop (`busy`, `full`), a `resume` button ("Continue upload") goes on with the same upload: a fresh open, then only the chunks the drop does not hold. The envelope id stays the same and nothing is sealed again. Editing the form drops the interrupted upload; the next send seals again.
- A chunk the drop already holds with other bytes, or one it lost that the form no longer holds, means the upload can never complete (`conflict`): the sender sends again, which seals a new message.
- On success the same `sent` message as for a small one, no envelope id, and every field cleared. From 0.4 the receipt words of a large message are shown when the upload completes, as for a small one. Until then the phrase is held in memory only, with the upload; an upload that is abandoned (the page closed, the element removed, the form edited, a new send) takes its phrase with it, wiped.

**Closing the page loses the upload.** Progress, the keys and the sealer live in the page's memory only: nothing is written to cookies, `localStorage`, `sessionStorage`, IndexedDB or the Cache API, and no service worker or other background mechanism carries on. A page closed or reloaded mid-upload abandons it; it expires on the drop after 24 to 25 hours, and the sender starts again. When the element is removed from the page, a running upload stops and everything it holds is released.

**What to host.** Nothing new for uploads. The upload client of `@starside-io/nightside/upload` is inside `nightside-form.js`, evaluated only on the first message over `C`, so the one `integrity` value and the descriptor's `form` hash cover it. Serve the same files with the same attributes as above (`type="module"`, `integrity` from `dist/nightside-form.json`, and `crossorigin="anonymous"` when the script is on another origin). The page's Content Security Policy needs nothing more than before: `PUT` requests go to the drop's origin, already in `connect-src`. The browser sends a CORS preflight for them, which the drop answers.

Why one file: measured with esbuild on this tree, the script is 47,046 bytes (14,583 gzip) with the upload client inside. Kept as a second file loaded on demand, the script would be about 36,000 bytes (10,850 gzip) and the upload client file 10,368 bytes (4,035 gzip). The second file would save a small-message page about 3.7 KB gzip, under 2% of what that page loads with the 212 KB gzip module, and it would need its own SHA-256 in the pinned script, checked before it runs, which for a script means importing it from a `blob:` URL that the page's Content Security Policy would have to allow.

With a bundler, `@starside-io/nightside/upload` is a dynamic `import()` in `dist/logic.js`, so your bundler can split it into a chunk loaded on demand.

## The form hash in the descriptor

The descriptor's `form` field is the SHA-256 of the exact `nightside-form.js` file you serve, the same digest as its `integrity` value. Take the hex value (key `sha256` in `dist/nightside-form.json`) and sign it into the descriptor:

```
nightside descriptor --out descriptor.cbor --form <sha256 hex> ...
```

The script carries the SHA-256 of `nightside-form.wasm`, `nightside-form-reply.wasm` and `nightside-form-discovery.wasm`, so the one hash covers the modules too. Rebuild from the same tree and you get the same bytes, so anyone can check the published hash.

## Receipts (from 0.4)

A message sealed under `tip` or `contact` carries a receipt by default (spec/carriers/http.md decision 77): the form draws ten words from the EFF large wordlist in the browser (about 129 bits), puts only a hash of what they give in the message header, and, once the drop has answered 2xx, shows the words once ([H35](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#receipts-and-replies-in-clients-h35)). No profile other than `tip` and `contact` gets one (`file` takes no replies), and `receipt="off"` turns it off for those two. With no receipt, the success is exactly as in 0.3: the `sent` line and empty fields.

What the sender sees after sending:

- the `sent` line, as before;
- `receiptHeading` ("Your receipt: ten words"), then `receiptIntro`: write the words down, in order, with the drop address; with them you can check later whether the message arrived, and read the owner's reply;
- the ten words, numbered, in an ordered list of plain, selectable text, in a monospace font in two columns;
- `receiptAddress`: the drop address the message went to, as the page gave it (a drop URL, a key address or a name address);
- `receiptOnce`: the words are shown only now, the page keeps nothing, once Done is chosen they are gone, and anyone with the words can read the reply;
- a `receiptDone` button ("Done, I wrote them down"). Until it is chosen, the form's fields stay disabled, so a second message cannot replace the words by accident.

Done removes every word from the page and wipes the phrase (`ReceiptPhrase.wipe()`). Removing the element from the page does the same. The words are never put in an attribute, a `title`, an `aria-label`, a URL, the live status region, the console, the clipboard, an error message or browser storage, and `String`, `JSON.stringify` and the console show the phrase object as `[receipt phrase]`. There is no copy button: the clipboard is shared with every other application, and a person who wants to copy can select the words. A send that fails wipes its phrase; the next send draws a new one. No send response carries a receipt (decision 71): the phrase never leaves the page, only the hash of its receipt id does, inside the sealed message.

## Several drops (from 0.6)

When the descriptor lists several drop addresses ([spec/carriers/http.md, H36 to H38](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#several-drops-h36)), the form seals the message once and sends it to every one at once: every `http` address, or every onion address when `to` is an onion address. No attribute is needed.

- The message counts as sent when at least one address took it. When some did not, the status line says so with `sentSome` ("Your message was sent to 2 of 3 drop addresses."), in place of `sent`; the receipt words are shown as for any sent message. The count is of addresses, not of drops: a drop reached at two addresses counts twice.
- When no address took it, the form fails with the message of the first address's cause, as with one drop.
- A large message goes as one upload to each address, sealed once. Progress sums them all. The form waits until every upload has committed or stopped. When none committed and some can go on (a cancel, a network failure), Continue upload resumes each of those on its own, with nothing sealed again; an upload that an address refuses for good (`conflict`) is dropped and the others go on. Once one address has the message, the form is done, and the uploads that stopped elsewhere are released, not resumed.
- `<nightside-receipt>` asks every address and reads the answers together: `statusAcknowledged` when any address says so, else `statusHeld` when any has the message, and the first reply that verifies. A reply that does not verify is discarded; with one address, as before, it shows `replyInvalid`.
- Requests still go only to the origins of `to` and of the descriptor's addresses.

## Checking a receipt and reading a reply (from 0.4)

`<nightside-receipt>` takes the ten words a sender wrote down, and asks the drop about the message (`GET {addr}/receipts/{token}`, [H32](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#receipts-get-addrreceiptstoken-h32)). The script defines it next to `<nightside-form>`. It takes the same `to`, `fingerprint`, `doh` and `wasm` attributes, with the same rules, and nothing else:

```html
<nightside-receipt to="https://drop.example.com/v1"
                   fingerprint="rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq">
  <p>Checking a receipt needs JavaScript. Without it, use <code>nightside receipt --at https://drop.example.com/v1</code>.</p>
</nightside-receipt>
```

It shows one text field (`wordsLabel`, "Your ten receipt words": `autocomplete="off"`, `autocapitalize="off"`, `autocorrect="off"`, `spellcheck="false"`), a `check` button, and then one of:

| Answer                                                                                                                         | Text                 |
| ------------------------------------------------------------------------------------------------------------------------------ | -------------------- |
| The drop has the message, not acknowledged yet                                                                                 | `statusHeld`         |
| The owner acknowledged it                                                                                                      | `statusAcknowledged` |
| The drop knows no such receipt (404): it keeps no receipts, the receipt expired with the message, or the message never arrived | `statusUnknown`      |

followed by `noReply` ("No reply yet.") or the owner's reply: `replyHeading`, `replyVerified` ("Verified: this reply is signed by the owner keys of this drop."), the owner's `from` when set, each text part as text, and each file as a download link (`replyFile`). The reply's signature is checked by `@starside-io/nightside` against both owner keys of the verified descriptor before the reply is opened (S19); a reply that does not verify is discarded unopened and the element shows only `replyInvalid`. "Verified" is shown because, and only because, that check passed.

- **A reply is untrusted.** Its text is set with `textContent`, never parsed as markup. A file is offered as a download through an object URL with the `download` attribute, its name stripped of path separators, control characters and leading dots (or `reply-part-N`), and its media type kept only if it is one of `text/plain`, `application/pdf`, `image/png` and `image/jpeg`; any other type, or none, is offered as `application/octet-stream`. The object URLs are revoked when the result is cleared, when a new check starts and when the element leaves the page.
- **The words.** They are read from the field when the check starts, and the field is emptied when the check ends, whatever the outcome; the phrase object is wiped then too. Words that are not ten words of the list are refused (`wordsInvalid`) before anything is fetched, and no error text ever repeats them. The request carries the receipt token in its path, never the words.
- **Failures** keep their own text: `wordsMissing`, `wordsInvalid`, `unreachable` (the drop could not be reached), `fingerprint` or `fingerprintPair`, `replyInvalid`, `checkIntegrity` (a module failed its hash check), `busy`.
- A `clear` button empties the field and removes the result from the page.
- Origins: as the form, minus uploads: the drop's, the script's (for the modules), and for a name address the `doh` server.
- The reply module (`nightside-form-reply.wasm`) is fetched only when the drop returns a reply, and checked against its SHA-256 in the script before it is instantiated.

To try the whole loop by hand, see `examples/contact-form` in the repository.

## Addresses (from 0.4)

`to` takes any of the three forms of [spec/discovery.md, D1](https://github.com/starside-io/nightside/blob/main/spec/discovery.md#addresses-a-person-shares-d1), told apart by their first characters:

| `to`         | Example                                                                     | The form                                                                                                                                                                                   |
| ------------ | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Drop URL     | `https://drop.example.com/v1`                                               | fetches the descriptor on that origin, as before. Loads no discovery code                                                                                                                  |
| Key address  | `ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@drop.example.com` | fetches the descriptor on the host and refuses it unless its owner fingerprint is the address's. No DNS                                                                                    |
| Name address | `tips@example.com`, with `doh="https://dns.example/dns-query"`              | looks up the TXT record `tips._nightside.example.com` with DNS over HTTPS at `doh`, fetches the descriptor the record points to, and refuses it unless its fingerprint is the record's `k` |

- **`doh` is required for a name address, and there is no default.** Without it the form shows `dohMissing` and logs the same text on the console for the page author, before any request. The DNS over HTTPS server is your choice; it is one more origin the page contacts (allow it in `connect-src`), and **it learns the name looked up** (`tips._nightside.example.com`), so it learns that someone on your page is about to write to that address. A key address involves no DNS at all.
- **What the record can be trusted for (D6).** Without DNSSEC, a name address is only as trustworthy as the DNS provider of its domain and the path to the DNS over HTTPS server: whoever controls the answer can publish their own `k` and `d`, and the form will then verify a descriptor signed by their key. The record's `k` protects against a hostile host of the drop or of the website, which can change the descriptor but cannot sign it with the owner's keys; it does not protect against a hostile DNS provider. Publish the fingerprint somewhere independent of DNS too, and prefer a key address, or set `fingerprint`, where you can.
- **Two fingerprints.** When `fingerprint` is set and differs from the key address's or the record's `k`, or a descriptor differs from either, the form stops, sends nothing, and shows both values (`fingerprintPair`): one of the two sources is wrong or hostile, and the page cannot tell which (D3 step 4). With a key address this happens before any request; with a name address right after the lookup, before the descriptor is fetched.
- A bogus answer (SERVFAIL from a validating server) or any other DNS error shows `lookup`; no record, several, or a malformed one shows `record`.
- The form takes the record's clearnet address (`d`), not its onion address (`o`). A key address on an onion host sends over onion, as an onion drop URL does.
- **Origins.** For a key address: the host's origin, then the descriptor's addresses. For a name address: one `POST` to exactly the `doh` URL, then one `GET {origin}/.well-known/nightside` on the origin the record names, then the descriptor's addresses. The form's fetch guard refuses anything else before it is sent. The DNS over HTTPS server is contacted only for a name address.
- **Code.** The discovery code of `@starside-io/nightside/discovery` is inside `nightside-form.js` (about 9,400 bytes, 1,700 gzip, measured on 2026-12-10: 82,879 bytes and 22,191 gzip with it, 73,463 and 20,476 without, built without the pin entry), and runs only for a key or name address; its module, `nightside-form-discovery.wasm`, is fetched only then and checked against its SHA-256 first. Small next to the 257 KB gzip sender module every page loads, so there is no separate build without it.

## Not built

- No envelope id shown, for a compact message or an upload.
- No resume after the page is closed or reloaded (H31: nothing is kept in browser storage).
- No U-labels in addresses: give a domain with other characters in A-label form (`xn--`), converted with IDNA2008 first.

The no-script paste page and a drop serving the form script are built in 0.2, in the drop packages (`nightside-drop`, `@starside-io/nightside-drop`), not in this one.

## Building

`pnpm build` runs `tsc`, then `scripts/build-script.mjs`, which bundles `dist/index.js` and the `@starside-io/nightside` code it uses into `dist/nightside-form.js` with esbuild, copies the sender, reply and discovery modules to `dist/nightside-form.wasm`, `dist/nightside-form-reply.wasm` and `dist/nightside-form-discovery.wasm`, writes `dist/nightside-form.json` and prints the hashes. `node scripts/build-script.mjs --out DIR` writes the five files to another folder; the tests build twice and compare the bytes.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

`dist/nightside-form.wasm` contains the EFF large wordlist, licensed under CC BY 4.0: see [NOTICE](NOTICE) for the attribution.
