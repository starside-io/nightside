# nightside-core

The core of the Nightside sealed drop protocol: sealing, opening, chunks, descriptors and their owner signatures, and the deterministic CBOR (RFC 8949) wire format. It takes bytes and returns bytes. It does no I/O: no network, no files, and no clock it is not given. It is `no_std` and never reads a system random number generator; every operation that needs randomness takes 32 bytes of caller entropy.

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). Streaming sealing and opening (0.3) and receipts and replies (0.4, feature `receipt`) ship from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4".

Most Rust apps should depend on [`nightside-protocol`](https://crates.io/crates/nightside-protocol), the public crate, which re-exports this one under the short name `nightside`.

## Features

No feature is on by default. With none, the crate is the wire format only (the CBOR codec, the id registries, the wire objects, Padme, the chunk layout, base64url and the owner request objects) and has no dependency.

| Feature | Adds |
|---|---|
| `seal` | Whole-message sealing and its primitives, verifying the owner signatures and fingerprint of a descriptor, and verifying an owner request. Also the receipt derivations from a phrase (token, receipt id, reply key), sealing with a receipt, sealing a reply and verifying a reply's signature |
| `open` | Whole-message opening in two stages, recipient key pairs, owner key generation, signing a descriptor, and everything `seal` offers for descriptors. Also signing a reply and opening one with the receipt phrase |
| `receipt` | The EFF large wordlist (7,776 words), to draw a receipt phrase (with `seal` or `open`) and to parse one a person typed. Deriving from a phrase already in canonical bytes does not need it |
| `archive-suites` | Reserved for the reserved suites (FrodoKEM, HQC). Enables no code yet |
| `hazmat` | Exports secret key material as bytes, for test vector generation and interoperability debugging only |
| `std` | Links the standard library and forwards `std` to the HPKE crates. Nothing requires it |

`seal` and `open` each pull in libcrux and hpke-rs on its libcrux backend. The launch suites are `mlkem1024-p384` and `xwing`.

## Example

Seal a message for one recipient, then open it as the owner (features `seal` and `open`; this is the crate-level doctest).

```rust
use nightside_core::{
    Entropy, Kid, Message, MessagePart, PartKind, PartNo, ProfileId, RecipientKey,
    RecipientPublicKey, SuiteId, generate_key_pair, open, seal,
};

// The owner's key pair, published in its descriptor under kid "k1".
// Real entropy comes from a CSPRNG; fixed bytes keep this example short.
let pair = generate_key_pair(SuiteId::XWing, Entropy::new([1; 32]))?;
let kid = Kid::new(b"k1")?;

// The sender seals one text part to that key.
let parts = [MessagePart {
    kind: PartKind::Text,
    name: None,
    media: Some("text/plain".into()),
    plaintext: b"Meet at the north gate at nine.",
}];
let message = Message {
    suite: SuiteId::XWing,
    profile: ProfileId::Tip,
    receipt: None,
    gate: None,
    sealed: None,
    msg_type: "tip/v1".into(),
    from: None,
    body: PartNo::new(1),
    reply: None,
    parts: &parts,
};
let recipients = [RecipientPublicKey { kid: kid.clone(), public_key: &pair.public_key }];
let sealed = seal(&message, &recipients, Entropy::new([2; 32]))?;

// The owner opens the manifest (stage 1), then the part (stage 2).
let keys = [RecipientKey { kid, private_key: &pair.private_key }];
let opened = open(&sealed.envelope, &keys)?;
assert_eq!(opened.envelope_id(), &sealed.envelope_id);
assert_eq!(opened.manifest().msg_type, "tip/v1");
let part = opened.open_part(PartNo::new(1).ok_or(nightside_core::Error::OutOfRange)?)?;
assert_eq!(part, b"Meet at the north gate at nine.");
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

The feature `receipt` compiles in `src/eff_large_wordlist.txt`, the EFF large wordlist by Joseph Bonneau for the [Electronic Frontier Foundation](https://www.eff.org/dice), under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The dice numbers were removed; the words are unchanged. See [NOTICE](NOTICE).
