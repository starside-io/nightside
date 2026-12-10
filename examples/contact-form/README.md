# Contact form demo

A local, runnable demo of the Nightside 0.1 goal: a contact form in a browser seals a message, a drop stores it, and the owner reads it on this computer with the `nightside` CLI.

Sections marked "from 0.3" or "from 0.4" describe what ships from version 0.4.0 on, which carries the 0.3 work and the 0.4 work together (there was no 0.3.0 release); the demo runs from this repository's source.

What it proves, end to end, with the real pieces:

- `nightside init` makes an owner key, and `nightside descriptor` signs a descriptor for it: one `http` carrier address, profile `contact`, accepted type `contact/v1`, and the form hash (`form`) of the exact `nightside-form.js` the page serves.
- `nightside-drop` serves that descriptor and stores what senders post.
- `<nightside-form>` (`@starside-io/nightside-form`) fetches the descriptor, verifies both owner signatures and the pinned fingerprint, seals the message in the browser, and posts the envelope to the drop. The drop only ever holds ciphertext.
- `nightside inbox` fetches, opens and acknowledges the message with the owner key.
- From 0.4, the form shows the sender ten receipt words once; the receipt page (`<nightside-receipt>`) checks them, and `nightside reply` lets the owner answer, so the sender reads a reply verified against the owner's keys.

## Run it

From the repository root:

```
cargo build --release -p nightside-cli -p nightside-drop
pnpm --filter @starside-io/nightside-form build
node examples/contact-form/run.mjs
```

`node examples/contact-form/run.mjs --build` runs the two build commands first. `--drop-port N` and `--page-port N` change the ports (defaults 8787 and 8788). If a port is taken, the script says so and stops; it never stops anything else to free a port.

Each run makes a fresh folder `examples/contact-form/.demo/<time>/` (ignored by git) with the demo key, the descriptor, the drop's store and the inbox output. Nothing is read from or written to your own key location.

The script prints the page URL and the exact `nightside inbox` command for this run. Ctrl-C stops the page server and the drop.

## In the browser

Open `http://localhost:8788/`. You see a heading, a short paragraph and the form: a message field, an optional contact details field, a file picker and a send button. Type a message, and your contact details if you want the owner to see them, and send it. The form says the message was sent, clears the fields, and shows ten receipt words, numbered, with the drop address and a "Done, I wrote them down" button (see [Receipts and replies](#receipts-and-replies-from-04)). The terminal running `run.mjs` shows the drop's log line for the post, for example `2026-12-08T10:00:00Z messages 204`.

If something is wrong, the form shows one short message and keeps what you typed. The browser's developer tools show the requests: the descriptor fetch and the preflight `OPTIONS` and `POST` to `http://127.0.0.1:8787`.

## A large file (from 0.3)

The demo descriptor has a compact cap of 262,144 bytes and a message cap of 64 MiB, and the drop takes uploads. Pick a file larger than about 256 KB: a note under the button says it goes in pieces and that the page must stay open. On send, a progress bar and a "Cancel upload" button appear. Cancel, then "Continue upload", goes on with the same upload, with nothing sealed again; so does "Continue upload" after a network failure (try the browser's offline mode in its developer tools, then go back online). The developer tools show `POST /v1/uploads`, one `PUT /v1/uploads/<id>/<part>/<n>` per chunk of 1 MiB (each with its preflight `OPTIONS`) and `POST /v1/uploads/<id>/commit`. The demo-only bridge passes every method through, `PUT` included. Closing or reloading the page mid-upload loses it, and you send again. A file over 64 MiB is refused before anything is sealed.

`nightside inbox` reads the uploaded message the same way as a small one.

## Receipts and replies (from 0.4)

The demo descriptor offers the `contact` profile, which seals with a receipt by default, and `nightside-drop` keeps receipts unless started with `--no-receipts`. The whole loop, by hand:

1. **Send.** On `http://localhost:8788/`, send a message. Under "Your message was sent." the form shows ten words in a numbered list, the drop address, a sentence saying they are shown only now and that anyone with them can read the reply, and a "Done, I wrote them down" button. Write the words down. Until you choose Done the form cannot send again; Done removes the words from the page. Nothing is stored in the browser: reload the page and they are gone.
2. **Check: held.** Open `http://localhost:8788/receipt.html`, type the ten words (any case, any spacing) and choose Check. The page says "Held. The drop has your message, and the owner has not acknowledged it yet. No reply yet." and empties the field. The developer tools show `GET /v1/receipts/<token>`: the token is derived from the words, which never leave the page.
3. **Read, as the owner.** Run the `nightside inbox` command `run.mjs` printed (below). It writes the message to `.demo/<time>/inbox/<envelope id>/`, with a `reply-to` file next to it, and acknowledges the message.
4. **Reply, as the owner.** Run the `nightside reply` command `run.mjs` printed, with that envelope id:

   ```
   printf 'Received, thank you.\n' | target/release/nightside reply --at https://127.0.0.1:8787/v1 \
     --to-message examples/contact-form/.demo/<time>/inbox/<envelope id> \
     --key examples/contact-form/.demo/<time>/keys/key.cbor \
     --message - --insecure-plain-http-loopback
   ```

   It seals the reply to the one-time key in the message, signs it with both owner keys and posts it; it prints the reply's envelope id. Add `--file PATH` to attach a file.
5. **Check again: acknowledged, with the reply.** On the receipt page, type the words again. The page says "Acknowledged. The owner has your message.", then "The owner's reply" and "Verified: this reply is signed by the owner keys of this drop.", the reply text, and a download link for each attached file. Text is shown as text, never as markup, and a file is offered as a download with a generic type unless it is plain text, PDF, PNG or JPEG. "Clear" removes it all from the page.

Wrong words get "These are not ten receipt words..." before anything is sent. The CLI does the same check: `target/release/nightside receipt --at https://127.0.0.1:8787/v1 --insecure-plain-http-loopback`, then type the words.

## Read the message

Run the `nightside inbox` command `run.mjs` printed. It looks like this:

```
target/release/nightside inbox --at https://127.0.0.1:8787/v1 \
  --key examples/contact-form/.demo/<time>/keys/key.cbor \
  --out-dir examples/contact-form/.demo/<time>/inbox \
  --insecure-plain-http-loopback
```

It prints the manifest of each message, with a `from` line (`/ from / 2: "..."`) when contact details were typed, and writes the message text to `.demo/<time>/inbox/<envelope id>/part-1` (attached files as `part-2` and on), and a `reply-to` file for a message that can be answered. The message is then acknowledged, which deletes it from the drop; its receipt stays, as `acknowledged`, until the message would have expired, and the owner can still reply.

## The demo-only bridge (no TLS here)

A drop address must be `https` (`spec/carriers/http.md`, H2). This demo runs on one computer with no TLS: the drop speaks plain HTTP on `127.0.0.1`. So:

- The descriptor names the drop as `https://127.0.0.1:8787/v1`.
- `index.html` and `receipt.html` install a small fetch wrapper, in a clearly marked inline script, before the form script loads. It sends any request for `https://127.0.0.1:8787` to `http://127.0.0.1:8787` instead and passes every other request through untouched. The page is on `http://localhost:8788`, so the browser still makes a real cross-origin request to the drop, and the drop's real CORS answers and preflight are used.
- The CLI reaches the same drop with its test-only `--insecure-plain-http-loopback` switch, which sends requests for an `https` address on a loopback host as plain `http`. The descriptor still says `https`, and owner requests are signed for that address.

The wrapper and the switch exist only because this demo has no TLS. A real site needs none of it: the drop sits behind TLS at its `https` address, the page carries only the form script and the `<nightside-form>` element, and the owner runs `nightside inbox --at https://drop.example.com/v1` with no extra switch.

## What the demo does not show

- No TLS, as above.
- No envelope id in the browser, for a small message or an upload.
- No key address or name address in `to`: the demo has no DNS. `<nightside-form to="ns1:<fingerprint>@<host>">` needs the drop on `https://<host>`, and a name address needs a `doh` attribute and a TXT record.
- No no-script paste page of its own. With scripts off the browser shows the fallback inside `<nightside-form>`. From 0.2, `run.mjs` asks the drop for `GET {addr}/paste` when it starts: where the drop offers the no-script page, the fallback is a link to it (`rel="noreferrer"`, no query string, spec/carriers/http.md H22); where it does not (404), the fallback is the note to seal and send with the CLI. `run.mjs` prints which one the page carries.
