# @starside-io/nightside-form

`<nightside-form>`, a web component that seals a message in the sender's browser and posts it to a Nightside drop ([spec/carriers/http.md, H16](https://github.com/starside-io/nightside/blob/main/spec/carriers/http.md#browser-form-in-01-h16)). The drop only ever holds ciphertext. All checks and all cryptography run in the WebAssembly sender build of `@starside-io/nightside`.

## Install

```
npm install @starside-io/nightside-form
```

The package ships two things:

| File                                                              | For                                                                                                                       |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `dist/nightside-form.js` and `dist/nightside-form.wasm`           | A website that serves the form itself: one script file, which registers the element when it runs, and the module it loads |
| `dist/index.js` (`import ... from "@starside-io/nightside-form"`) | A site with its own bundler: `define()`, `NightsideForm`, `defaultStrings`. Importing it registers nothing                |

## On a website

Copy `dist/nightside-form.js` and `dist/nightside-form.wasm` from the package to the same folder on your site, and serve both from your own origin. Then:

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

The page's Content Security Policy, if it has one, must allow the script, `connect-src` to the drop's origin and the script's own origin, and WebAssembly (`script-src 'wasm-unsafe-eval'`).

## Attributes

| Attribute     | Required | Meaning                                                                                                                                                                                                                                        |
| ------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `to`          | yes      | The drop URL: an `https` origin or any URL on it, or `http` when the host is a `.onion` address. The form fetches the descriptor from `/.well-known/nightside` on that origin and verifies both owner signatures before it uses anything in it |
| `fingerprint` | no       | The owner fingerprint, 52 characters of lowercase base32. When set, a descriptor with another fingerprint is refused and nothing is sealed                                                                                                     |
| `profile`     | no       | The profile to seal under. Default `contact`                                                                                                                                                                                                   |
| `type`        | no       | The message type. Default `contact/v1`                                                                                                                                                                                                         |
| `wasm`        | no       | One-file script only: another URL for the module, on the same origin as the script. Any other origin is refused. One page loads one module: the first element's URL is used                                                                    |

The form refuses, with a visible message and before anything is sealed, when `to` is missing or not a drop URL, when `fingerprint` is malformed or differs from the descriptor's, when the descriptor does not offer the profile or does not accept the type, when `to` is an onion address and the descriptor lists no onion address (from 0.2), and when the message and files alone (the message's UTF-8 bytes plus the file sizes) are already larger than the drop takes: the smaller of the descriptor's `limits.compact` and the `max` of the carrier the form sends through. That is a cheap early check; the sealed envelope is checked against the same cap before it is sent, and one over it is refused too (nothing is sent).

## What it does

- A message (required), the sender's contact details (optional, one line of free text) and files (optional, any number). The message is part 1 and the body; each file is the next part, under its file name. The contact details are sealed as the manifest `from`, for the owner only, and only when the sender typed something other than spaces; left empty, the manifest has no `from`. The protocol sets no length limit on them, and the form adds none.
- The descriptor is fetched once, when the sender first moves into the form, and kept until something fails. Each submit seals and sends one compact envelope to the descriptor's first `http` address.
- From 0.2, when `to` is an onion address (its host ends in `.onion`), the form sends to the first address of the descriptor's first `onion` carrier instead ([spec/carriers/onion.md, O4](https://github.com/starside-io/nightside/blob/main/spec/carriers/onion.md#choosing-an-address-o4)). If the descriptor lists no onion address, the form fails with a visible message (`onionMissing`) and seals and sends nothing: it never falls back to an `http` address. Outside Tor Browser an onion `to` cannot be reached, so the descriptor fetch fails and nothing is sent. The form takes addresses only from the verified descriptor and ignores any `Onion-Location` header field (O7).
- States: idle, working (the controls are disabled), sent, failed. On success the form says the message was sent and clears every field (message, contact details, files). On failure it shows one short message for the cause and keeps what the sender typed.
- It sends requests only to the origin of `to`, the origins of the addresses in the verified descriptor, and the origin the script was loaded from (the module). No cookies, no `localStorage`, `sessionStorage`, IndexedDB or Cache API.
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

Or style the parts with `::part()`: `form`, `fieldset`, `label`, `message` (the textarea), `from` (the contact details input), `files` (the file input), `submit`, `status`.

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

The label of the contact details field is `fromLabel` (default "Your contact details (optional)"). The `refused` string may contain `{code}`, which becomes the drop's error code (such as `suite`).

## With a bundler

```js
import { define } from "@starside-io/nightside-form";

define();
```

`define()` registers `<nightside-form>` once. Here `@starside-io/nightside` loads its own sender module the way your bundler serves it, with no hash check of its own and no `wasm` attribute: your bundle is what you pin.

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

## The form hash in the descriptor

The descriptor's `form` field is the SHA-256 of the exact `nightside-form.js` file you serve, the same digest as its `integrity` value. Take the hex value (key `sha256` in `dist/nightside-form.json`) and sign it into the descriptor:

```
nightside descriptor --out descriptor.cbor --form <sha256 hex> ...
```

The script carries the SHA-256 of `nightside-form.wasm`, so the one hash covers the module too. Rebuild from the same tree and you get the same bytes, so anyone can check the published hash.

## Not built

- No receipt and no envelope id shown: receipts are 0.4.
- No key addresses such as `tips@example.com` as `to`: they arrive with discovery at 0.4.

The no-script paste page and a drop serving the form script are built in 0.2, in the drop packages (`nightside-drop`, `@starside-io/nightside-drop`), not in this one.

## Building

`pnpm build` runs `tsc`, then `scripts/build-script.mjs`, which bundles `dist/index.js` and the `@starside-io/nightside` code it uses into `dist/nightside-form.js` with esbuild, copies the sender module to `dist/nightside-form.wasm`, writes `dist/nightside-form.json` and prints the hashes. `node scripts/build-script.mjs --out DIR` writes the three files to another folder; the tests build twice and compare the bytes.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
