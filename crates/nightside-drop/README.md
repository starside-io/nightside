# nightside-drop

The reference self-hosted drop of the HTTP carrier (`spec/carriers/http.md`): one binary, a folder, no database. It serves the owner's signed descriptor, takes sealed envelopes from senders, whole or as uploads in chunks, and answers the owner's signed inbox, fetch, head, chunk and ack calls. It never holds a private key and has no option to load one.

Every protocol rule lives in `nightside-carriers` (`http::HttpDrop`, feature `drop`). This crate is the I/O around it: an HTTP/1.1 server on the standard library, a folder store, the clock and an optional log.

## Running it

```
nightside-drop --descriptor descriptor.cbor --store /var/lib/nightside --listen 127.0.0.1:8787
```

| Option | Meaning |
|---|---|
| `--descriptor FILE` | The owner's signed descriptor, made with `nightside descriptor`. |
| `--store DIR` | The store directory. Created with mode 0700 if missing; refused if group or others can access it. |
| `--listen ADDR:PORT` | Default `127.0.0.1:8787`, loopback, for a proxy or onion service in front. |
| `--quota BYTES` | Storage quota. A message, an upload or a chunk that would take the store over it gets 503 `full` (H6 step 10, H24 to H26). Every byte stored counts, chunks of uploads not committed yet included; opening an upload reserves nothing (decision 65). Default 1,073,741,824 (1 GiB). |
| `--log` | One line per request with the fields H14 allows. Off by default. |
| `--no-script` | Offer the no-script paths (H17 to H20): the page at `GET {addr}/paste`, and `POST {addr}/paste` and `POST {addr}/file`, which take a sealed message as an armor block or a `.nightside` file from a plain HTML form. Off by default: all three are 404. See [No-script paths](#no-script-paths). |
| `--onion-location ADDR` | With `--no-script`: send `Onion-Location` on the no-script pages served through a clearnet `https` address, pointing to `ADDR` and the same endpoint (spec/carriers/onion.md, O7). `ADDR` must be an address of an `onion` carrier of the descriptor with a `.onion` host. |
| `--form-script FILE`, `--form-wasm FILE` | Serve the form bundle (H21): `nightside-form.js` and `nightside-form.wasm` of `@starside-io/nightside-form`, at `{addr}/nightside-form.js` and `{addr}/nightside-form.wasm`, `Cache-Control: public, max-age=300`. Both or neither. The drop refuses to start unless the descriptor has a `form` hash equal to SHA-256 of the script (decision 48). Off by default: both are 404. |
| `--no-uploads` | Take no uploads: `POST {addr}/uploads` and every path under `{addr}/uploads/` are 404. Uploads are otherwise on when the descriptor's `limits.message` is larger than its `limits.compact` (decision 51). Reading by head and chunk stays on. See [Uploads](#uploads). |
| `--max-open-uploads COUNT` | Hold at most COUNT uploads at once; a new upload over it gets 503 `full` (H27). An upload counts until it expires, 25 hours after its open hour at most, committed or not. Default: no cap. Not with `--no-uploads`. |
| `--insecure-test-clock SECONDS` | Test only: every request is handled as if the time were SECONDS. Prints a warning. Never for a real drop. |

At start the drop decodes the descriptor, verifies both owner signatures, refuses a descriptor that offers `secret`, `report`, `hook` or `agent` (H11), and checks every `http` and `onion` address (H2). If any check fails it prints one line, `nightside-drop: refusing to start: <reason>`, and exits with 1. Otherwise it prints:

```
fingerprint <the owner fingerprint, 52 characters>
listening 127.0.0.1:8787
```

Exit codes: 0 success, 1 failure, 2 usage error.

`SIGTERM` (as `docker stop` sends) and `SIGINT` (Ctrl-C) stop the drop cleanly: it prints `stopping`, stops accepting connections, gives requests in flight up to 5 seconds to finish, and exits with 0. On Unix this is done with `sigwait` on a thread of its own (no signal handler runs), through the `libc` bindings already in the dependency tree; it is the only `unsafe` code of the crate.

## Behind what

The drop speaks plain HTTP only. An `http` carrier address is `https` (H15, decision 26), so put one of these in front:

- A TLS reverse proxy (nginx, Caddy, a platform load balancer) that forwards to the listen address. It must pass an `Authorization` field of 7,168 characters (nginx does by default) and must not rewrite the request path: owner requests sign the path of the carrier address (H7 check 5).
- A Tor onion service whose port maps to the listen address. An `onion` address may be plain `http` (H15).

The descriptor's address is what clients use, for example `https://drop.example.com/v1`; the drop routes by path only. It reads the `Host` field to tell which carrier address a request came through (for a carrier's `max`, H6 step 3); a `Host` that matches no address makes it use the smallest `max`.

### What the proxy in front may log (H14 deployment note)

The drop logs no address, but whatever sits in front sees every connection before the drop does. Before exposing a drop, turn off or restrict the front end's access log, which by default records client addresses, request paths (which hold envelope ids for fetches) and exact times:

- nginx: `access_log off;` in the server block for the drop (or a log format without `$remote_addr`, `$request` and `$time_local`). Keep `error_log` at a level that does not log client addresses for every request.
- Caddy: do not enable the `log` directive for the site.
- A platform load balancer or CDN: check its request logging and turn it off where it can be turned off.
- Do not add `X-Forwarded-For` or `Forwarded` for the drop; it does not read them.

An operator who cannot turn off what the platform keeps should offer the onion carrier, where the drop and the proxy see no client address.

## Uploads

A message larger than the compact cap travels in pieces (spec/carriers/http.md H23 to H27): `POST {addr}/uploads` with its header, `PUT {addr}/uploads/{id}/{part}/{n}` with each sealed chunk (`application/octet-stream`, at most 1,048,592 bytes), in any order and in parallel, and `POST {addr}/uploads/{id}/commit` with part 0. The owner reads any message by `GET {addr}/messages/{id}/head` and `GET {addr}/messages/{id}/{part}/{n}` (H28). A committed upload is byte for byte the compact envelope of the same message: the same envelope id, inbox `size` and bytes. `GET {addr}/messages/{id}` serves a message of at most the compact cap whichever way it arrived, and answers 413 `too-large` above it (decision 61).

- A chunk slot is written once: the same bytes again are 204, other bytes 409 `conflict`. A commit before every chunk is stored is 409 `incomplete`. Opening again returns what the upload holds, which is how a sender resumes after a lost request, a lost connection or a restart of either side.
- An upload expires at its open hour plus 90,000 seconds, whatever is sent; an ack of its message deletes it at once.
- Each new upload gets a random 16-byte generation from the operating system (`getrandom`), stored with it and in its chunks' keys, so chunks of an expired or acknowledged upload, waiting for the sweep, never count for a new upload of the same id (H29).
- The sweep, at start and every 3,600 seconds, removes expired entries and then the chunks no upload or message holds any more (H29 allows 86,400 seconds).

## What it stores

A folder with one directory per key prefix of H13's and H29's layouts, each entry one file named by the rest of its key in lowercase hex:

```
STORE/m/<64 hex>   message: be(hour, 8), the profile id byte, the envelope bytes as received;
                   for an upload, 0x00, the generation, be(size, 8), the header and part 0
STORE/i/<80 hex>   index: be(size, 4), or be(size, 8) above 4 GiB; the name is be(hour, 8)
                   and the envelope id
STORE/r/<64 hex>   replay cache: empty; the name is SHA-256 of a signed owner request
STORE/u/<64 hex>   upload: be(open hour, 8), the generation, the header bytes
STORE/c/<96 hex>/<32 hex>
                   chunk: one directory per upload (the envelope id and the generation),
                   one file per chunk named by be(part, 8) and be(n, 8)
```

An index value of 4 bytes, as every store written before 0.3 holds, reads the same as before; sizes above 4 GiB, which no 4-byte value can hold, are written in 8 bytes. A listing of one upload's chunks, to build its state at open and to check it at commit, reads that upload's directory only.

Each file starts with `be(expiry, 8)`, then the value. Directories are 0700 and files 0600. Nothing taken from a request other than the key ever becomes a path.

How each H13 rule is met:

- `put` writes a temporary file in the same directory (`create_new`, 0600), syncs it, then publishes it with `link(2)`, which fails if the name exists, on Linux and macOS alike. A reader sees a whole file or none, and of two racing puts exactly one creates the entry. An expired entry under the name is removed and the link retried. The directory is synced before `put` returns, so a 204 means the envelope is on disk.
- `get` treats an entry whose expiry is at or before now as absent.
- `list` decodes the names of the prefix's directory (for chunks, of the one upload's directory, or of each upload's in order until the page is full), keeps those after `start`, sorts them (hex sorts like the bytes) and returns up to `limit` unexpired keys.
- Values of every size: a chunk file is at most 1,048,600 bytes.
- `delete` removes the file; a missing file is success; the directory is synced.
- Expiry: a sweep removes every expired file at start and every 3,600 seconds after (H13 allows 86,400), and an upload's directory once empty.
- The quota counts the bytes of entry files held.

Replacing an expired entry, deleting and the sweep share one lock, so a sweep never removes an entry a put has just created under the same name.

### What the filesystem records beyond H14

H14 allows the commit hour and nothing finer. The drop sets each new file's access and modification times, and its directory's after each change, to the start of the current hour. It cannot control:

- The inode change time (`ctime`) of every file and directory, which the kernel sets to the precise time of the last change.
- The access time, which a read updates on a filesystem mounted without `noatime`. Mount the store with `noatime`.
- Inode numbers, which many filesystems allocate in order and so can order the files of one hour.
- A filesystem journal, snapshots, backups, and the bytes of deleted files until they are overwritten.

These fall under the specification's "What a drop cannot control". Put the store on an encrypted volume, mount it `noatime`, and keep it out of backups.

## What it logs

Nothing per request by default. With `--log`, one line per request on standard output:

```
2026-12-07T10:00:00Z messages 204
2026-12-07T10:00:00Z inbox 401 auth
```

The start of the hour, the endpoint name (`descriptor`, `messages`, `message`, `inbox`, `ack`, `paste`, `file`, `form`, `uploads`, `chunk`, `commit`, `head`, `part`, `unknown`, or `http` for a request that is not well-formed HTTP), the status and the error code (also for the HTML pages of the no-script paths). Never an address, a port, a header, a path, a query, an envelope id, a part number, a chunk index, a cursor or a body.

## No-script paths

With `--no-script`, a sender whose browser runs no script (Tor Browser at its Safest level) seals with the `nightside` CLI on their own computer and hands the result to the drop with a plain HTML form:

- `GET {addr}/paste` (and `HEAD`) is the no-script page: a textarea for the armor block, a file input for the `.nightside` file, the owner fingerprint, a link that downloads the signed descriptor, and the CLI steps. The page is the same bytes for every visitor; it loads nothing and runs no script.
- `POST {addr}/paste` and `POST {addr}/file` take `multipart/form-data` with exactly one part, `armor` or `file`. The part's file name and `Content-Type` are never read, stored or logged. The drop unwraps the armor block or the file (binary or armored), then makes exactly the checks of `POST {addr}/messages` and stores exactly the same bytes, so the owner cannot tell which path a message came by.
- Each answer is a small HTML page with the status and code of H4: 200 with the same page for every commit (a repeat included, no envelope id), or the page of the error. The body cap is `A(C) + 4,096` bytes (365,572 for a compact cap of 262,144); a larger `Content-Length` gets 413 without the body being read.
- Every page carries `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin` and `Cache-Control: no-store` (H20). No page sets a cookie.

The parsing, the pages and the checks are those of `nightside-carriers`, shared with `@starside-io/nightside-drop`, so both drops answer byte for byte the same (`test-vectors/v1/http/noscript/`).

## HTTP server

The server is written on the standard library and adds no dependency (only the stop on `SIGTERM` uses `libc`, see above). Each connection carries one request and is closed after the response (`Connection: close`).

- Request line and header fields: at most 16,384 bytes together, CRLF only, origin-form targets only; anything else gets 400 `malformed`, a longer head 431.
- Bodies: `Content-Length` or `Transfer-Encoding: chunked`, read only up to the handler's limit plus one byte (the compact cap on `/messages`, `/uploads` and a commit, `A(C) + 4,096` on `/paste` and `/file`, 1,048,592 on a chunk `PUT`). A `Content-Length` over the limit is not read; the handler answers 413 and the connection lingers (half-closed, reading and dropping at most 1 MiB for 2 seconds) so the client reads the answer. Another transfer coding gets 501.
- At most 64 connections at once, one thread each; further connections wait in the accept queue. A sender's 4 parallel chunk `PUT`s are 4 connections on 4 threads, each holding at most one chunk in memory. Every read and write times out after 10 seconds, and a request must arrive whole within 60, so a slow client holds only its own thread, for a bounded time: a 1 MiB chunk needs about 18 KB/s to arrive in time.
- Responses are the handler's status, header fields and body unchanged, plus `Content-Length` (not on 204 or HEAD) and `Connection: close`. No `Server` field.

The brief for this crate named `tiny_http` 0.12.0. It is not used: with it, one request with a large `Content-Length` that the drop answers without reading (413, as H6 step 3 requires) aborts the process, because its body reader allocates the unread length when dropped; it also has no socket timeouts, no limit on header size, an unbounded thread per connection, an `unwrap` on the peer address, and an accept loop that stops for good on the first accept error.

## Not implemented

- TLS: in front, as above.
- Rate limiting (429 `busy`): not built. The carriers handler leaves it to the caller; this drop does none.
- SQLite: the store is a folder.
- Tor: run an onion service in front; the drop does not embed one.
- ETag and 304 for the descriptor and the form bundle (H5, H21 MAY).
- A listing delay (H14 MAY).

## Install

```
cargo install nightside-drop
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
