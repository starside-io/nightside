# DNS carrier

DNS carrier for wire version 1, carrier kind `dns` (3). Sections N1 to N11 below are normative for wire version 1 and built in 0.5. Section N12 (abuse limits of the DNS drop) is built in 0.8; it changes no query, name or answer format. Normative together with [spec/schema.md](../schema.md), [spec/sealing.md](../sealing.md) and [spec/carriers/http.md](http.md), whose drop checks, storage and inbox it reuses.

## Scope

A small sealed message sent through DNS, for networks where DNS queries get out and nothing else does: hotel and airport networks before a login page, some restrictive networks, devices that can only resolve names. This document defines what the DNS carrier is, the query names that carry a message, the name server that receives them (a DNS front end of a drop), the answers it gives, the size limit, how the carrier appears in a descriptor, and what it reveals.

What DNS can and cannot do decides the design:

- **A sender cannot write to a zone.** Only whoever controls a zone (its owner, or the DNS provider) publishes records in it, and the TXT records of [spec/discovery.md](../discovery.md) are written by the owner, once. A sender can only ask questions. So the message travels in the questions: query names that end in a zone delegated to a name server the drop runs, which reads the message out of the names it is asked (decision 1).
- **Names are small.** A label is at most 63 octets and a whole name at most 255 octets on the wire, 253 characters as text (RFC 1035, section 2.3.4). Each query carries about 125 bytes of a message, so a message takes tens of queries, and the carrier has a low size limit (N7).
- **Resolvers see and keep everything.** Every resolver on the way sees each query name, which here is the sealed message itself, and many log what they see or sell it to passive DNS databases (N11).
- **Resolvers cache, retry and rewrite.** A resolver may answer a repeat from its cache, send a query more than once, change the case of letters (DNS 0x20), and ask for shorter names first (QNAME minimisation, RFC 9156). Every rule below holds under all four.

In 0.5 the DNS carrier carries messages from a sender to a drop, and nothing else (decision 2). The sender gets the descriptor by another way before it sends (a descriptor file, a QR code, an earlier fetch). The owner reads messages sent by DNS through the drop's HTTP API (N8), and a sender checks a receipt the same way (N9).

## Notation

- MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174 when in capitals.
- ABNF is RFC 5234, with its core rule `DIGIT`.
- Base32 here is RFC 4648, section 6, in lower case without padding, with zero pad bits, the text form of [spec/carriers/http.md, H3](http.md#encodings-and-media-types-h3).
- `{zone}` is one entry of the `addrs` of a `dns` carrier in the descriptor (N2). A DNS drop is a drop (spec/carriers/http.md) that also runs an authoritative name server for `{zone}`. A frame is one query that carries part of a message (N3).
- `C` is the compact cap of the DNS carrier: the smallest of 4,096, the descriptor's `limits.compact`, and the `max` of the `dns` carrier entry when it has one (N7).

## The invariant (N1)

Whatever the carrier, the bytes the owner opens are byte for byte the compact envelope ([spec/schema.md, Compact envelope](../schema.md#compact-envelope)). For DNS: the frames carry the envelope's bytes in order, the DNS drop joins them into exactly those bytes, checks them as `POST {addr}/messages` would ([spec/carriers/http.md, H6](http.md#sending-post-addrmessages-h6)), and commits exactly those bytes; the owner later fetches them unchanged (H9). No frame, label or answer adds or removes a byte of the envelope, and the envelope id is the one the sender's `seal` returned.

## Address in the descriptor (N2)

A `dns` carrier entry (kind 3, already registered by [spec/schema.md](../schema.md#shared-types-and-registries)) lists zones in its `addrs`:

```abnf
zone  = label *("." label)           ; at most 100 characters
label = let-dig [*61(let-dig / "-") let-dig]
let-dig = %x61-7A / DIGIT            ; a to z, 0 to 9
```

- Each entry is a DNS name in A-label form, all lowercase, with no trailing dot, of at most 100 characters (decision 3), for example `in.drop.example.com`. The limit leaves at least 135 characters of every query name for the message.
- The zone is delegated to the DNS drop's name server: the parent zone has `NS` records for `{zone}` that point to it. Whoever controls the parent zone (the owner, or the drop's host with the owner's agreement) sets this up once.
- The entry's optional `max` is the largest envelope the zone takes, as for any carrier ([spec/schema.md, decision 15](../schema.md#open-decisions)); the DNS carrier's cap `C` is never more than 4,096 whatever `max` says (N7).
- **Reading needs HTTP.** A descriptor that lists a `dns` carrier MUST also list an `http` or `onion` carrier served by the same drop: the owner reads messages there (N8), and owner requests are bound to an `http` or `onion` address of the descriptor ([spec/carriers/http.md, H7](http.md#owner-request-authentication-h7), check 3). A signer SHOULD refuse to sign a descriptor that lists `dns` without `http` or `onion`. A decoder does not check it: it is not a wire rule (decision 4).

The schema example's `{1: 3, 2: ["in.drop.example.com"], 3: 2048}` is a valid entry: zone `in.drop.example.com`, cap 2,048 bytes.

## Frames (N3)

A sender sends the envelope as `count` frames. Frame `index` is one DNS query of type TXT, class IN, for the name:

```abnf
frame-name = data-labels "." index "-" count "." tag "." zone
data-labels = data-label *("." data-label)
data-label  = 1*63b32
index       = num                     ; 1 to count
count       = num                     ; 1 to 99
num         = %x31-39 [DIGIT]         ; 1 to 99, no leading zero
tag         = 16b32                 ; first 10 bytes of SHA-256 of the envelope
b32         = %x61-7A / %x32-37       ; a to z, 2 to 7
```

The whole name is at most 253 characters, as RFC 1035 allows. A sender builds the frames of an envelope `E` of `n` bytes as follows, so the frames for an envelope and a zone are the same in every implementation (decision 5):

1. `tag` is the first 10 bytes of SHA-256 of `E`, as 16 characters of base32.
2. The room for data in one name is `R = 253 - len(zone) - 1 - 17 - 6` characters: the whole name at most 253, less the zone and its dot, the tag and its dot, and the longest index label (`99-99`) and its dot. Data labels take `R` characters with one dot after every label, so a name holds `D = R - ceil(R / 64)` characters of base32, rounded down to a multiple of 8, which is `B = D * 5 / 8` bytes. For a zone of 19 characters, `R` = 210, `D` = 200, `B` = 125.
3. `count = ceil(n / B)`, which is at most 99 for any envelope under `C` (N7).
4. Frame `index`, for `index` from 1 to `count`, carries the bytes of `E` from offset `(index - 1) * B` up to, not including, `min(index * B, n)`, as base32, cut into labels of 63 characters from the left, the last label 1 to 63 characters.

A DNS drop MUST take frames with any number of data labels and any slice length, as long as each slice is non-empty and the name is a valid DNS name; the rule above is what a sender MUST follow. Data labels are read left to right.

**Case.** Resolvers may change the case of a query name (DNS 0x20). The DNS drop folds every name to lowercase before it parses it. Base32 in lower case, digits and `-` carry nothing in their case.

**Sending.** The sender sends each frame through the system resolver, or as DNS over HTTPS (RFC 8484) to a server the user configured, or straight to the zone's name server, and waits for its answer (N5). It MAY have up to 4 frames in flight at once. It sends again a frame that got no answer within 10 seconds, up to 5 times, then gives up and says the message was not sent. When a Tor proxy is configured, the sender MUST NOT use the DNS carrier: it uses the `onion` or `http` carrier of the same drop through Tor (spec/carriers/onion.md, O4), which hides more and costs one request.

## The DNS drop (N4)

The DNS drop is an authoritative name server for `{zone}` that is part of a drop: it commits into the drop's store, with the drop's descriptor, under the drop's rules (decision 6). It needs nothing a drop does not already have, plus a UDP and TCP listener on port 53.

**Zone data.** It answers the zone's `SOA` and `NS` queries as any authoritative server does. The `SOA` record's MINIMUM field is 0, so a resolver does not cache a negative answer for a frame name (RFC 2308, section 5). The `SOA` and `NS` records name the zone itself (`{zone}`) as the name server, and the `SOA` names `hostmaster.{zone}` as the mailbox: the descriptor does not say which host runs the name server, and resolvers reach it through the parent zone's delegation, never through these records (decision 12).

**Names that are not frames.** For any name at or under `{zone}` that is not a TXT query for a frame attempt (defined below), it answers NOERROR with no answer records, never NXDOMAIN. A resolver doing QNAME minimisation first asks for `{tag}.{zone}` and other shorter names; an NXDOMAIN there would tell it that nothing exists below, and it would stop (RFC 8020, section 2). A frame name asked with another query type gets the same empty answer and is not processed (decision 7). Which TXT names are frames is decided by their number of labels below `{zone}` (decision 13): a TXT query with three or more labels below the zone is a frame attempt and goes through the steps below, so it gets `malformed` at step 2 when it does not parse as a `frame-name`; a name with fewer labels below the zone (`{zone}` itself, `{tag}.{zone}`, `{index}-{count}.{tag}.{zone}`, as a QNAME-minimising resolver asks them) is not a frame and gets the empty NOERROR answer.

**Frames.** For a TXT query that is a frame attempt, the DNS drop folds its name to lowercase, processes the frame and answers with one TXT record (N5). It keeps, in memory only, one assembly per `tag`:

1. **Rate.** If the drop limits its rate (H14), a frame over the limit gets `busy`. The reference drops (nightside-drop and `@starside-io/nightside-carrier-dns/server`) build the limits of N12 from 0.8: this step fires for a first frame over the opening limit of a source (N12, rule 4), and a query over the response limit of a source is answered before this step, or not at all (N12, rule 3). Before 0.8 they had no limit here, and with their default bound of 64 open assemblies an attacker sending first frames could make the DNS drop answer `busy` to real senders for up to 600 seconds (step 4, decision 8); N12, "What it does not stop", says what remains of that.
2. **Grammar.** A name that does not match `frame-name`, an `index` greater than `count`, or data that is not valid base32 (a length whose remainder modulo 8 is 1, 3 or 6, or non-zero pad bits) gets `malformed`. Nothing is kept. These rules apply to the name as text: a label of 64 characters or more cannot be encoded in a DNS message (RFC 1035, section 2.3.4), so over the wire a query that carries one is a format error, answered FORMERR, and never reaches this step (decision 14).
3. **Done.** If the assembly for `tag` is done (step 7), the frame gets the answer that assembly gave, whichever frame it is. A resolver's retry, or a sender asking again, learns the result.
4. **Assembly.** If there is no assembly for `tag`, the drop opens one with this `count`, unless it already holds as many open assemblies as it allows, in which case the frame gets `busy`. An assembly whose `count` differs from this frame's gets `malformed` and is dropped.
5. **Slot.** If the assembly already has data at `index`: the same data is ignored and gets `more`; other data gets `conflict`, and the first data stays (as [spec/carriers/http.md, H25](http.md#sending-a-chunk-put-addruploadsidpartn-h25) keeps the first chunk). Otherwise the data is stored at `index`.
6. **Size.** If the assembly's stored bytes pass `C`, it is dropped and the frame gets `too-large`.
7. **Complete.** If the assembly now has every index from 1 to `count`, the drop joins the slices in order into `E` and marks the assembly done with the result of these checks, in order:
   - The first 10 bytes of SHA-256 of `E` equal `tag`, or `malformed`.
   - Steps 3 to 11 of [spec/carriers/http.md, H6](http.md#checks-in-order) on `E`, with `C` as the compact cap of step 3: size, strict decode, suite, profile, sealing marker, recipients, layout, room, then commit. The result is `done` on commit, a repeat of a held envelope included (H6, "Duplicates and why they are not an oracle"), or the code of the first check that fails.
   The frame gets that result. Otherwise the frame gets `more`.

An assembly, done or not, lives 600 seconds from its first frame and is then dropped (decision 8). A done assembly keeps its answer for its whole lifetime, and that is intended also when the commit gave `full` or `busy`: every frame of that message then gets `full` or `busy` for up to 600 seconds, so a sender that retries as N5 says sees the same answer each time, gives up after its last retry and says the message was not sent, and a send started after the assembly is dropped is committed afresh (decision 15). A drop MUST NOT write an assembly, a frame or a tag to storage or to a log: if it restarts, open assemblies are lost and a sender sends them again. A sender whose message takes longer than 600 seconds to send starts over.

**Commit.** A message committed by DNS is committed exactly as `POST {addr}/messages` commits one: the same store entries, the same commit hour, the same expiry ([spec/carriers/http.md, H11 and H13](http.md#storage-h13)), the same receipt filing when the drop offers receipts (H32). The inbox does not say which carrier a message came by.

## Answers (N5)

Every answer to a frame is RCODE NOERROR with exactly one TXT record, with TTL 0, whose one character-string is one of (decision 9):

| Text | Means | The sender |
|---|---|---|
| `more` | The frame is held; the message is not complete | Sends the frames it has not sent, or waits for their answers |
| `done` | The message is committed (or was already held) | Stops: the message is sent |
| `malformed`, `too-large`, `suite`, `profile`, `sealed`, `recipient`, `layout`, `conflict` | The check of that name failed (the error codes of [spec/carriers/http.md, H4](http.md#errors-h4)) | Stops and reports it; sending again will not help |
| `busy`, `full` | The drop limits its rate, or has no room | Waits at least 60 seconds and sends the same frame again, at most 5 times; then gives up and says the message was not sent (decision 16) |

- A sender treats the message as sent as soon as any frame gets `done`.
- If every frame has had an answer, none `done` and none an error (the frame that completed the message lost its answer, or the drop restarted), the sender sends frame 1 again: it gets `done` if the message is committed, and `more` if the drop lost the assembly, in which case the sender sends every frame once more, then gives up.
- TTL 0 asks resolvers not to cache answers. Some resolvers keep a minimum TTL of their own; a cached `more` or `done` is harmless, because the frames of one message always get the same final answer, and a cached `busy` only delays the retry.

## Lookups and resolvers (N6)

- **Through a resolver.** The default: the system resolver, which relays each query to the zone's name server. The resolver, its operator and anyone on the path to it see every frame name (N11).
- **DNS over HTTPS.** To a server the user configured, as in [spec/discovery.md, D5](../discovery.md#looking-up-the-record-d5). Only that server sees the frames in the clear on the sender's side. A network that lets HTTPS out does not need this carrier, so this is mostly for networks that pass DNS over HTTPS to one known server.
- **Straight to the name server.** Where port 53 to the internet is open, a sender MAY send frames to `{zone}`'s name server directly, found by an `NS` query. The drop then sees the sender's address, as an HTTP drop would.
- **EDNS Client Subnet.** A resolver may forward part of the sender's address to the name server in an EDNS Client Subnet option (RFC 7871). The DNS drop MUST ignore the option, MUST NOT echo it in an answer, and MUST NOT log or store it.
- **Logs.** The rules of [spec/carriers/http.md, H14](http.md#what-a-drop-stores-and-logs-h14) apply to the DNS drop as they are, with a query name in place of a request target: it MUST NOT log a query name, a resolver address, a tag or any part of a frame. It MAY log, per frame, the answer text and the hour.

## Size (N7)

- **Limit** (decision 10). An envelope sent by DNS is at most `C`: the smallest of 4,096 bytes, the descriptor's `limits.compact`, and the `dns` entry's `max` when it has one. A sender MUST NOT send a larger envelope by DNS. With about 125 bytes per frame, 4,096 bytes is 33 frames for a zone of 19 characters, and at most 55 for a zone of 100 characters, well under the 99 frames the grammar allows.
- **In practice.** A short text message to one recipient is 1,332 bytes with `xwing` (11 frames for a zone of 19 characters) and 1,876 bytes with `mlkem1024-p384` (16 frames), most of it the encapsulated key ([spec/carriers/http.md, H6 and H8](http.md#sending-post-addrmessages-h6)). Each extra recipient adds 1,120 or 1,665 bytes. A message with a receipt carries a reply key of about 1,200 or 1,700 more bytes (N9). The DNS carrier is for a few lines of text to one or two devices; anything larger uses another carrier.
- **Uploads.** There is no multi-part upload over DNS: an envelope is sent whole or not at all.

## Reading (N8)

The owner reads messages sent by DNS exactly as any other: `GET {addr}/inbox`, `GET {addr}/messages/{id}` and `POST {addr}/inbox/ack` on an `http` or `onion` address of the same drop ([spec/carriers/http.md, H8 to H10](http.md#inbox-get-addrinbox-h8)). There is no owner API over DNS (decision 2).

## Receipts and replies (N9)

- **Receipts.** Filed by the DNS drop at commit, as any drop that offers receipts files them (H32), and checked over HTTP: `GET {addr}/receipts/{token}` on an `http` or `onion` address of the drop. Checking a receipt over DNS is not available in 0.5. A sender's client SHOULD tell the person that the receipt is checked over the web or Tor, not over DNS, and that the reply key it implies makes the message about 1,200 (`xwing`) or 1,700 (`mlkem1024-p384`) bytes larger, which may be more frames than the network lets through.
- **Replies.** The owner posts a reply over HTTP (H33) and the sender fetches it with its receipt over HTTP. Fetching a reply over DNS is not available in 0.5.

## When a client uses DNS (N10)

A sender's client uses the DNS carrier only when the person asks for it explicitly (the CLI's `--via dns`), and never as an automatic fallback when another carrier fails (decision 11): DNS shows the whole sealed message to every resolver on the way, which no other carrier does. When asked, it sends to the first zone of the descriptor's first `dns` carrier; if the descriptor has none, or the envelope is over `C`, it fails and says why.

## Threat notes (N11)

DNS carries the same sealed envelope as every other carrier, so what [spec/sealing.md, S9](../sealing.md#what-this-does-not-give-s9) says a carrier sees (suite, profile, kids, number of recipients, padded part sizes, the manifest's length, the receipt id) is seen by everyone below, not only by the drop:

- **The resolver sees everything.** The system resolver (often the network's or the internet provider's), a public resolver, or the configured DNS over HTTPS server sees every frame name: the whole envelope, the zone it goes to, the sender's address, and the time to the second. It can rebuild the envelope from the frames, compute its envelope id and read its receipt id.
- **Logs last.** Resolvers often log queries, and passive DNS databases collect query names from many networks and keep them for years. The ciphertext stays sealed, but its header, size, time and zone may sit in someone's database long after the drop has deleted the message. Anyone who later learns a receipt token can link it to that copy through the receipt id.
- **The zone names the owner.** `{zone}` tells every observer which drop the message went to.
- **The path.** Unencrypted DNS over UDP is readable by anyone on the network path, the Wi-Fi operator included, and can be dropped or altered: altering a frame makes the assembly fail its tag or layout check, never makes the owner open something else.
- **It looks like tunneling.** Many networks and security products flag long, random-looking query names to one zone as DNS tunneling. Using this carrier can draw attention to the sender's device.
- **The name server sees** the resolver's address, sometimes part of the sender's address (EDNS Client Subnet, N6), the frames, and the time; it keeps only what a drop keeps (H14).
- **Timing.** A message is tens of queries in a burst, which is easy to see and time.
- **Busy by first frames.** With the default bound of 64 open assemblies, an attacker sending first frames can make the DNS drop answer `busy` to real senders for up to 600 seconds. From 0.8 the reference drops (nightside-drop and `@starside-io/nightside-carrier-dns/server`) build N12, which bounds what one source can hold, so that an attacker behind one source holds at most its own share of the 64; an attacker with many sources, or one that shares a large public resolver with real senders, can still do it (N12, "What it does not stop").
- **Reflection.** A name server on UDP answers whatever source address a datagram carries, so anyone who can forge source addresses can aim its answers at a third party. Its answers are small (one short TXT record, or the zone's `SOA` or `NS`, with name compression), so it amplifies little, and N12 bounds both: an answer over UDP is at most 4 times its query, and one source key gets at most the response rate of N12 rule 3 (built in 0.8).

What DNS does not reveal: the content, any part's name or type, or the sender's name unless typed into the sealed manifest. Through a resolver, the drop does not see the sender's address.

## Abuse limits (N12)

Built in 0.8. Nothing here changes a query name, a frame, an answer text or the descriptor: every answer below is one N4 and N5 already define, or a plain DNS answer with the TC flag (RFC 1035, section 4.1.1), which every resolver understands (decision 17). The numbers in this section, and what a refused sender gets, are the owner's word of 13 December 2026 (decisions 21 and 22).

**What bounded the reference drops before N12.** At most 64 open and 4,096 done assemblies per zone, each holding at most `C` bytes and living 600 seconds (N4, decision 8); one UDP datagram at a time, at most 4,096 bytes read; at most 16 TCP connections at once, each with a 10 second read and write timeout, a 30 second life and at most 64 queries; a commit only through the H6 checks, so the storage quota (H6 step 10, 503 `full`) bounds what DNS can put in the store, as it bounds HTTP. Nothing bounded how fast the name server answers one address, or how many of the 64 open assemblies one source holds. These bounds all stay; N12 adds to them. The name server of `@starside-io/nightside-carrier-dns/server` answers each UDP query in an asynchronous call, so from 0.8 it answers at most 64 UDP queries at once and drops a datagram beyond that unprocessed, with no answer, as one over the response rate (rule 3); nightside-drop answers UDP on one thread, one datagram at a time, so it has no such queue (decision 23).

**What an open UDP name server needs** (decision 18):

1. **No reflection.** A source that can forge its address must not be able to use the drop to send a third party much more, or much faster, than it sends itself.
2. **No cheap slot exhaustion.** One source must not hold every open assembly.
3. **No cheap store filling.** A commit by DNS must cost the sender at least what a commit by HTTP costs, and be bounded by the same quota.

Requirement 3 already holds: an envelope by DNS takes at least as many queries as it has frames (11 for the shortest message, N7), each answered, against one request by HTTP, and it is committed through the same H6 checks into the same quota. N12 adds no DNS-specific commit limit (decision 19).

**Rules.** A DNS drop that implements N12:

1. **Source key** (decision 20). For each query it takes a source key from the address the datagram or connection came from: an IPv4 address cut to its first 24 bits, an IPv6 address cut to its first 56 bits. An IPv4-mapped IPv6 address (`::ffff:0:0/96`, as a socket that takes both families reports an IPv4 client) is taken as the IPv4 address it maps, so that IPv4 clients do not all share one IPv6 key. It keeps a source key in memory only, for at most 600 seconds after its last query, and MUST NOT write it to storage or to a log, in any form, a hash included: the rule of [spec/carriers/http.md, H14](http.md#what-a-drop-stores-and-logs-h14), "Rate limiting", for a DNS drop, with a resolver address in place of a client address. It keeps at most 4,096 source keys; when a new key would pass that, the key idle longest is forgotten first.
2. **Answer size.** Over UDP, an answer is at most 4 times the size of the query it answers, and at most the query's own limit (`udp_max`, RFC 6891 sections 6.2.3 and 6.2.5). A longer answer is sent as the question alone with TC set, as an answer over the query's limit is sent today. For the answers N4 and N5 define this changes nothing (each is at most about twice its query); it makes the bound a rule a test can check.
3. **Response rate** (decision 21). Over UDP, each source key may get at most 50 answers per second on average, with bursts of up to 200 (a token bucket). A query over that limit is not processed, so it opens, fills and completes no assembly, and of every two such queries the first is answered with the question alone, NOERROR, TC set and no records (the OPT record of RFC 6891 section 7 when the query had one), and the second gets no answer. The pairs are counted per source key in a row: a query within the limit ends a pair, so the next query over it is again a first. A message over the limit that cannot be read as a query has no question to send back and gets no answer in either turn. A resolver that gets TC asks again over TCP (RFC 7766, section 5), where the handshake proves its address; a forged source gets at most half of its queries reflected, each no larger than the query. Queries over TCP are not counted by this rule: they are bounded by the TCP limits above.
4. **Opening** (decision 21). Each source key may hold at most 8 open assemblies per zone, over UDP and TCP together. A first frame (one whose `tag` has no assembly) from a source key that already holds 8 gets `busy` at N4 step 1 and is not stored; the frames of an assembly the source key already holds are not limited by this rule. An assembly counts for the source key of its first frame until it is done or dropped.
5. **What a refused sender sees.** `busy`, or TC and then nothing over UDP. A sender follows N5 (`busy`: wait at least 60 seconds, at most 5 retries) and its resolver retries over TCP after TC. No source is listed, banned or remembered past rule 1's 600 seconds, and no answer says which limit was hit (decision 22).
6. **Counters.** A drop MAY log, per hour, how many queries each rule refused, as H14 allows counters. Never a source key.
7. **Settings.** The three limit numbers of rules 3 and 4 (the response rate, its burst and the opening limit) are settings of the reference drops, and `0` turns that limit off (a rate or a burst of `0` turns the response rate off). Turning a limit off, or raising it, is the operator's choice; the defaults are the ones above. In nightside-drop they are `--dns-rate`, `--dns-burst` and `--dns-open-per-source`. The source key (rule 1, its 24 and 56 bits, 600 seconds and 4,096 keys) and the answer size (rule 2) are not settings: they bound memory and reflection, and turning them off would only unbound them.

**What it does not stop.** An attacker with many source keys (a botnet, many IPv6 prefixes) still holds up to 64 open assemblies, and an attacker who sends through the same large public resolver as real senders shares that resolver's source key with them: rule 4 then turns some real senders away with `busy` for up to 600 seconds, as today. Rules 3 and 4 bound one source; they do not make the drop available against many. The carrier stays one a person chooses by hand (N10) for networks where nothing else gets out.

**How it is shown.** In the name server's tests of both reference drops, with the clock given in the crate and package tests and the elapsed time of the test over loopback: (a) a flood of 1,000 UDP queries from one source gets at most 200 plus 50 per second of elapsed clock processed answers, and of the rest half get TC with no records and half get nothing; a second source key during the flood gets every answer (in the crate and package tests a given address; over loopback, a client on `127.0.1.1` next to one on `127.0.0.1`, which Linux routes to loopback and macOS does not without an added alias, so there the second source is shown at the crate level only; a client on `::1` cannot reach a name server that listens on `127.0.0.1`); (b) the 9th first frame from one source gets `busy` and the 9th tag of another source gets `more`; (c) for every query type the name server answers (TXT frame, TXT not a frame, `SOA`, `NS`, `A`, a name outside the zone) the UDP answer is at most 4 times the query; (d) no log line and no stored byte holds a source address or key. Conformance check 14 runs (a) and (b) against both drops and compares their answers.

## Packages (informative)

- Rust: a `dns` feature of `nightside-carriers`, with no I/O: frame names from an envelope and a zone (N3), the assembly state machine of N4 (a frame name in, an answer text out, the joined envelope handed to the H6 checks the crate already has), and the answers of N5. It takes the DNS message codec of `nightside-discovery`, extended to TXT answers and the `SOA` and `NS` records an authoritative server needs. The DNS listener (UDP and TCP on port 53) is in `nightside-drop`, behind a `dns` feature, because it is I/O and belongs with the store it commits to. The CLI's `send --via dns` sends frames through the system resolver, or to a DNS server given with `--dns-server`, with a small UDP client of its own over the same codec (TCP after a truncated answer), or as DNS over HTTPS with the HTTP client it already has, one frame at a time (N3 allows up to 4 in flight). No new crate. Built in 0.8: the N12 limits sit in the same no-I/O name server (`nightside_carriers::dns::limit` and `NameServer::answer_from`), which is given the source key and the time by its caller; the listeners in `nightside-drop` and in `/server` only cut the address to its key and pass it in.
- npm: `@starside-io/nightside-carrier-dns` (`packages/carrier-dns`, published from 0.5.0), ESM only, `"sideEffects": false`: frame names and the sender loop, with up to 4 frames in flight, with `node:dns` in Node (its `Resolver` asks the system resolver for TXT records, no dependency) and DNS over HTTPS with `fetch` elsewhere, over a small DNS message codec of its own (queries, TXT answers, and the `SOA` and `NS` records the server needs); and a `/server` entry point with the assembler and a `node:dgram` and `node:net` listener, which hands complete envelopes to the commit function of `@starside-io/nightside-drop` (`Drop.commit`). It has no runtime dependency.

## Test vectors

Test vectors for the DNS carrier are under `test-vectors/v1/dns/`, with an `index.json` in the style of the other sets. They MUST cover at least:

Sender, byte for byte:

- The frame names of `sealed/xwing-one-recipient.cbor` and `sealed/mlkem1024-p384-one-recipient.cbor` for zone `in.drop.example.com`, and for a zone of exactly 100 characters.
- Envelopes whose last frame's base32 ends in each valid remainder (0, 2, 4, 5 and 7 characters).
- An envelope of exactly 4,096 bytes, and one of 4,097 bytes (refused).

Drop, as a script of frame names (in any case) and the answer text each must get, against a descriptor in `test-vectors/v1/http/descriptors/`:

- Every frame of a valid envelope in order, in reverse and shuffled; the last frame gets `done`, every other `more`; any frame of the set asked again gets `done`.
- The same with a frame asked twice before completion (`more` both times), and with mixed case names.
- A frame name with an `index` of 0 or over `count`, a `count` of 100, a leading zero, a 15-character tag, a data label of 64 characters (in a name given as text; over the wire it is a format error, decision 14), a `1`, `8`, `9` or `-` in data, non-zero pad bits: each `malformed`.
- Two frames of one tag with different `count`: `malformed`.
- Two frames with the same index and different data: `conflict` for the second.
- An assembly whose stored data passes `C`: `too-large`.
- A complete set whose joined bytes do not match the tag: `malformed`.
- Complete sets that fail H6 steps 4 to 9 (one per step, reusing `test-vectors/v1/http/envelopes/`): the H6 code.
- A complete set of an envelope the drop already holds: `done`, and one stored copy.
- An `A` query for a frame name, a TXT query for `{tag}.{zone}` and for `{zone}`: NOERROR with no answer records, and nothing processed.

## Decisions

The owner answers by number. Decisions 1 to 16 were taken as defaults for 0.5 under the owner's standing instruction; each can be overturned by number. Decisions 17 to 23 are for 0.8 (N12): 17 to 20 and 23 are defaults (23 taken under the owner's standing instruction, not confirmed by the owner); 21 and 22 are security policy (the limit numbers and what a refused sender gets) and are the owner's word of 13 December 2026, given for the recommended option of [docs/design/hardening-0.8.md](../../docs/design/hardening-0.8.md#needs-the-owners-word).

| # | Decision | Draft proposes | Alternatives | Why |
|---|---|---|---|---|
| 1 | What the DNS carrier is | Messages in query names under a zone delegated to a name server the drop runs | Messages published as TXT records; a third-party DNS service | A sender cannot write to a zone; asking questions is the only thing a sender can do through DNS |
| 2 | What it carries in 0.5 | Messages from sender to drop only; descriptors, receipts, replies and the owner's inbox stay on HTTP or onion | Descriptors and replies as TXT answers; an owner API over DNS | Smallest thing that gets a message out of a network where only DNS works; each extra use is a protocol of its own with the same size problem |
| 3 | Zone address | A lowercase A-label DNS name of at most 100 characters, no trailing dot | Any DNS name up to 253 characters; a name with a port | Leaves room in every query for the message; the port is always 53 |
| 4 | HTTP next to DNS | A descriptor with `dns` lists `http` or `onion` of the same drop; a signer refuses otherwise; not a decoder rule | Owner reads over DNS; a decoder rule | The owner's requests are bound to an HTTP address (H7); a decoder rule would be a wire change for a deployment check |
| 5 | Frame names | `{data}.{index}-{count}.{tag}.{zone}`, base32 data in labels of 63, tag the first 10 bytes of SHA-256 of the envelope, frames as full as the name allows | Hex data; a random tag; a header label with a version | Base32 is the project's text form and survives case changes; a tag from the envelope makes a retry find its own assembly, and lets the drop check the join |
| 6 | Who answers | The drop itself, as an authoritative server for the zone, committing to its own store with the H6 checks | A separate DNS relay that posts to the drop over HTTP | No new store, no new trust: the same drop, the same checks, the same inbox |
| 7 | Query type | TXT only; every other name and type under the zone NOERROR and empty, never NXDOMAIN | Also A or AAAA, with answers in addresses | One answer format; NXDOMAIN would stop QNAME-minimising resolvers |
| 8 | Assembly state | In memory only, 600 seconds from the first frame, kept after completion to answer repeats | Stored with the drop's uploads; extended by each frame | Nothing about an unfinished message on disk, as H14 allows memory for 600 seconds; a restart only costs a resend |
| 9 | Answers | One TXT string: `more`, `done`, or an H4 error code name; TTL 0 | Status in an A record (127.0.0.x); a CBOR error | Readable in any DNS tool, no new codes, and the same names as the HTTP carrier |
| 10 | Size limit | 4,096 bytes, or less if `limits.compact` or `max` says so | 2,048; no fixed limit, only `max` | Fits a short message to one or two devices with either suite, in about 33 queries; more queries make the burst more visible and more likely to be cut |
| 11 | When it is used | Only when the person asks; never an automatic fallback; never when a Tor proxy is configured | Fallback when HTTP fails | DNS shows the whole sealed message to every resolver; a person should choose that |
| 12 | `SOA` and `NS` contents | The zone itself as the name server, `hostmaster.{zone}` as the mailbox | A host name from the descriptor or the drop's options | The descriptor names no host for the name server, and resolvers find it through the parent zone's delegation, never through these records |
| 13 | Which TXT names are frames | Three or more labels below the zone: a frame attempt, `malformed` if it does not parse; fewer: not a frame, the empty NOERROR answer | Every TXT name under the zone a frame attempt | A frame has at least a data label, an index label and a tag, and the shorter names are the ones a QNAME-minimising resolver asks on its way down |
| 14 | A data label of 64 characters or more | A format error on the wire (FORMERR); `malformed` applies to names as text | `malformed` on the wire too | Such a label cannot be encoded in a DNS message, so the codec refuses the message before any name is read |
| 15 | A `full` or `busy` commit | Kept as the done assembly's answer for its lifetime, as any other result | Forget the assembly so a retry commits again | One answer per message for the assembly's lifetime, as for every other result, and no second commit attempt from resolver retries while the drop is full |
| 16 | Retries after `busy` or `full` | At least 60 seconds apart, at most 5 for one frame, then the sender gives up | Retry without a bound | A sender that never stops keeps a burst of queries going against a drop that is full |
| 17 | Wire effect of the 0.8 limits | None: refusals use `busy` (N5) and the TC flag of plain DNS; no new answer text, record or descriptor field | A new answer text such as `slow`; a descriptor field announcing limits | Every resolver already handles TC, every sender already handles `busy`; a new text would need every sender changed for no gain |
| 18 | What N12 guards against | Reflection, one source holding every open assembly, and store filling; the last already bounded by H6 and the quota | Also per-zone global limits; also sender proof of work | The first two are what an open UDP server adds over an HTTP drop; proof of work is a sender gate (H12), not a carrier rule |
| 19 | A commit limit for DNS | None: DNS commits go through H6 and the quota as HTTP commits do | A per-source commit count per 600 seconds | A DNS commit already costs 11 or more answered queries; a second limit on the same store would only turn real senders away sooner |
| 20 | Source key | IPv4 /24, IPv6 /56, memory only, at most 600 seconds idle, at most 4,096 keys, never logged or hashed | The whole address; /64 for IPv6; a keyed hash in memory | Resolvers and attackers rotate within a prefix; /56 is a common end-site IPv6 assignment; H14 already allows an address in memory for 600 seconds and forbids hashes in logs |
| 21 | Limit numbers | 50 answers per second, bursts of 200, per source key over UDP; 8 open assemblies per source key per zone | No limits (today); 10 per second; 4 or 16 open assemblies | Security policy: the owner's word of 13 December 2026, as proposed. A message is at most 55 frames with up to 4 in flight (N3, N7), so 200 lets a resolver carry a few messages at once; 8 of 64 open assemblies leaves 56 to every other source |
| 22 | A refused sender | Over the response rate: every other query answered with TC and no records, the rest dropped, the query not processed; over the opening limit: `busy`; no ban list, nothing kept past 600 seconds, no answer naming the limit | Drop every query over the limit; REFUSED; `busy` for every refused frame | Security policy: the owner's word of 13 December 2026, as proposed. TC moves a real resolver to TCP, where its address is proven, and sends a forged source nothing larger than the query; dropping everything starves real resolvers behind a flooded prefix |
| 23 | UDP answers in flight in the JS name server | At most 64 at once, a fixed constant; a datagram beyond that is dropped unprocessed, with no answer, as one over the response rate | No bound (0.7); a setting | Each UDP answer waits on the tag hash and the commit, and every resend of a done frame waits on the same commit, so without a bound a flood queues unbounded work behind a slow commit; 64 is the bound of the other per-drop counts (open assemblies, queries per TCP connection) and well above the 4 frames a sender keeps in flight (N3); like the source key and the answer size, it bounds memory, so it is not a setting. nightside-drop answers UDP on one thread and its socket buffer is its only queue, so it needs no such bound |

## Sources

| What | Document | Section | Link |
|---|---|---|---|
| Label and name size limits (63 and 255 octets), TXT RDATA | RFC 1035 | 2.3.4, 3.3.14 | [rfc1035](https://www.rfc-editor.org/rfc/rfc1035.html) |
| Negative caching from the SOA MINIMUM field | RFC 2308 | 5 | [rfc2308](https://www.rfc-editor.org/rfc/rfc2308.html) |
| NXDOMAIN means nothing exists below the name | RFC 8020 | 2 | [rfc8020](https://www.rfc-editor.org/rfc/rfc8020.html) |
| QNAME minimisation | RFC 9156 | 2, 3 | [rfc9156](https://www.rfc-editor.org/rfc/rfc9156.html) |
| DNS over TCP, required of servers | RFC 7766 | 5 | [rfc7766](https://www.rfc-editor.org/rfc/rfc7766.html) |
| EDNS Client Subnet | RFC 7871 | 6, 11 | [rfc7871](https://www.rfc-editor.org/rfc/rfc7871.html) |
| DNS over HTTPS | RFC 8484 | 4.1, 8 | [rfc8484](https://www.rfc-editor.org/rfc/rfc8484.html) |
| Mixed-case query names (DNS 0x20) | draft-vixie-dnsext-dns0x20-00 | 4 | [datatracker](https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00) |
| Base32 | RFC 4648 | 6 | [rfc4648](https://www.rfc-editor.org/rfc/rfc4648.html) |
| ABNF | RFC 5234 | whole | [rfc5234](https://www.rfc-editor.org/rfc/rfc5234.html) |
| The TC flag (N12) | RFC 1035 | 4.1.1 | [rfc1035](https://www.rfc-editor.org/rfc/rfc1035.html) |
| The requestor's UDP payload size, at least 512 (N12, rule 2) | RFC 6891 | 6.2.3, 6.2.5 | [rfc6891](https://www.rfc-editor.org/rfc/rfc6891.html) |
| A truncated answer is the header, the question and an OPT record (N12, rule 3) | RFC 6891 | 7 | [rfc6891](https://www.rfc-editor.org/rfc/rfc6891.html) |

Fetched on 14 December 2026 and read through a summary of each page, for N12: RFC 1035 section 4.1.1 (the TC flag) and RFC 6891 sections 6.2.3, 6.2.5 and 7. Section 6.2.5 holds only the rule that a size under 512 counts as 512; the requestor's payload size is section 6.2.3. Not re-fetched: every other source above. Their section numbers should be checked before 1.0.
