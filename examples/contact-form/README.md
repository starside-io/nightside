# Contact form demo

A local, runnable demo of the Nightside 0.1 goal: a contact form in a browser seals a message, a drop stores it, and the owner reads it on this computer with the `nightside` CLI.

What it proves, end to end, with the real pieces:

- `nightside init` makes an owner key, and `nightside descriptor` signs a descriptor for it: one `http` carrier address, profile `contact`, accepted type `contact/v1`, and the form hash (`form`) of the exact `nightside-form.js` the page serves.
- `nightside-drop` serves that descriptor and stores what senders post.
- `<nightside-form>` (`@starside-io/nightside-form`) fetches the descriptor, verifies both owner signatures and the pinned fingerprint, seals the message in the browser, and posts the envelope to the drop. The drop only ever holds ciphertext.
- `nightside inbox` fetches, opens and acknowledges the message with the owner key.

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

Open `http://localhost:8788/`. You see a heading, a short paragraph and the form: a message field, an optional contact details field, a file picker and a send button. Type a message, and your contact details if you want the owner to see them, and send it. The form says the message was sent and clears the fields. The terminal running `run.mjs` shows the drop's log line for the post, for example `2026-12-08T10:00:00Z messages 204`.

If something is wrong, the form shows one short message and keeps what you typed. The browser's developer tools show the requests: the descriptor fetch and the preflight `OPTIONS` and `POST` to `http://127.0.0.1:8787`.

## A large file (from 0.3)

The demo descriptor has a compact cap of 262,144 bytes and a message cap of 64 MiB, and the drop takes uploads. Pick a file larger than about 256 KB: a note under the button says it goes in pieces and that the page must stay open. On send, a progress bar and a "Cancel upload" button appear. Cancel, then "Continue upload", goes on with the same upload, with nothing sealed again; so does "Continue upload" after a network failure (try the browser's offline mode in its developer tools, then go back online). The developer tools show `POST /v1/uploads`, one `PUT /v1/uploads/<id>/<part>/<n>` per chunk of 1 MiB (each with its preflight `OPTIONS`) and `POST /v1/uploads/<id>/commit`. The demo-only bridge passes every method through, `PUT` included. Closing or reloading the page mid-upload loses it, and you send again. A file over 64 MiB is refused before anything is sealed.

`nightside inbox` reads the uploaded message the same way as a small one.

## Read the message

Run the `nightside inbox` command `run.mjs` printed. It looks like this:

```
target/release/nightside inbox --at https://127.0.0.1:8787/v1 \
  --key examples/contact-form/.demo/<time>/keys/key.cbor \
  --out-dir examples/contact-form/.demo/<time>/inbox \
  --insecure-plain-http-loopback
```

It prints the manifest of each message, with a `from` line (`/ from / 2: "..."`) when contact details were typed, and writes the message text to `.demo/<time>/inbox/<envelope id>/part-1` (attached files as `part-2` and on). The message is then acknowledged, which deletes it from the drop.

## The demo-only bridge (no TLS here)

A drop address must be `https` (`spec/carriers/http.md`, H2). This demo runs on one computer with no TLS: the drop speaks plain HTTP on `127.0.0.1`. So:

- The descriptor names the drop as `https://127.0.0.1:8787/v1`.
- `index.html` installs a small fetch wrapper, in a clearly marked inline script, before the form script loads. It sends any request for `https://127.0.0.1:8787` to `http://127.0.0.1:8787` instead and passes every other request through untouched. The page is on `http://localhost:8788`, so the browser still makes a real cross-origin request to the drop, and the drop's real CORS answers and preflight are used.
- The CLI reaches the same drop with its test-only `--insecure-plain-http-loopback` switch, which sends requests for an `https` address on a loopback host as plain `http`. The descriptor still says `https`, and owner requests are signed for that address.

The wrapper and the switch exist only because this demo has no TLS. A real site needs none of it: the drop sits behind TLS at its `https` address, the page carries only the form script and the `<nightside-form>` element, and the owner runs `nightside inbox --at https://drop.example.com/v1` with no extra switch.

## What the demo does not show

- No TLS, as above.
- No receipt and no envelope id in the browser, for a small message or an upload: receipts arrive at 0.4.
- No no-script paste page of its own. With scripts off the browser shows the fallback inside `<nightside-form>`. From 0.2, `run.mjs` asks the drop for `GET {addr}/paste` when it starts: where the drop offers the no-script page, the fallback is a link to it (`rel="noreferrer"`, no query string, spec/carriers/http.md H22); where it does not (404), the fallback is the note to seal and send with the CLI. `run.mjs` prints which one the page carries.
