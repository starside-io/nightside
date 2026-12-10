# @starside-io/nightside-carrier-dns

The DNS carrier for Nightside ([spec/carriers/dns.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/dns.md)): a small sealed message (at most 4,096 bytes) sent as DNS queries for names under a zone delegated to the drop, and, at `@starside-io/nightside-carrier-dns/server`, the name server that assembles the queries and hands each envelope to the drop's commit function.

Built for 0.5, not yet released: the package is private in this repository and not on npm yet.

ESM only, no side effects. It imports no other package at run time: the DNS message codec is its own.

Every resolver on the way sees the whole sealed message, its size, the zone and the time, and may keep them. Use it only when a person asks for it, never as a fallback, and never through Tor (send by onion or http there).

## Sending

```js
import { send } from "@starside-io/nightside-carrier-dns";

// envelope: the compact envelope `seal` returned, at most the cap.
await send(envelope, { zone: "in.drop.example.com", compact: 262144 });
```

- In Node, the frames go through the system resolver (`node:dns`), or the servers given in `servers` (`["127.0.0.1:5353"]`).
- With `doh` (required outside Node), they go as DNS over HTTPS `POST`s through `fetch`.
- `zone` is the first address of the descriptor's first `dns` carrier; `compact` and `max` lower the cap below 4,096.
- Up to `window` frames (1 to 4, default 4) are in flight at once; a frame with no answer within 10 seconds is sent again, up to 5 times, and one answered `busy` or `full` waits at least 60 seconds, up to 5 times.
- Resolves once a frame is answered `done`. Rejects with a `DnsSendError`: `too-large` or `zone` before anything is sent; `refused` (with the drop's `answer`), `no-answer` or `lost` after.

`frameNames`, `classify`, `Sender` (the sender loop as a state machine) and the DNS message codec are exported too.

## Serving

```js
import { createDrop } from "@starside-io/nightside-drop";
import { serveDns } from "@starside-io/nightside-carrier-dns/server";

const drop = await createDrop({ descriptor, store });
const server = await serveDns({
  drop,
  zones: [{ zone: "in.drop.example.com", cap: 4096 }],
  host: "0.0.0.0",
  port: 53,
});
```

UDP and TCP on one port. At most 64 open assemblies per zone, each at most the cap, living 600 seconds from its first frame, in memory only; at most 16 TCP connections, each closed after 10 idle seconds, 30 seconds in all or 64 queries. The optional `log` gets the hour and the answer text of each frame, nothing else. `NameServer` and `Assembler` are the same rules without sockets.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
