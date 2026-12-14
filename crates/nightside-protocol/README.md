# nightside-protocol

The released packages are 1.0.0, which carries the 0.7 work and the 0.8 work together (there was no 0.7.0 or 0.8.0 release, only release candidates). The 0.3 work and the 0.4 work were released together in 0.4.0 (there was no 0.3.0 release). The `receipt` feature (0.4) ships from 0.4.0 on, and so does anything in sections marked "from 0.3" or "from 0.4".

The public Rust crate of the Nightside sealed drop protocol, for Rust and Tauri apps. Its library name is `nightside`, so code imports it under the short name:

```
cargo add nightside-protocol --features seal
```

Today it re-exports [`nightside-core`](https://crates.io/crates/nightside-core): sealing, opening, descriptors and their owner signatures, and the deterministic CBOR wire format. It does no I/O and is `no_std`. The HTTP server, the CLI and the carriers live in other crates, so a library user never compiles them by accident.

## Features

No feature is on by default. With none, the crate is the wire format only and has no dependency.

| Feature | Adds |
|---|---|
| `seal` | Sealing, and verifying a descriptor's owner signatures before sealing to it |
| `open` | Opening, recipient key pairs, owner key generation and descriptor signing |
| `receipt` | The EFF large wordlist, to draw and parse a receipt phrase (CC BY 4.0, see nightside-core's NOTICE) |
| `archive-suites` | Reserved for the reserved suites (FrodoKEM, HQC). Enables no code yet |
| `std` | Links the standard library. Nothing requires it |

## Example

Seal a message for one recipient, then open it as the owner (features `seal` and `open`).

```rust
use nightside::{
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
let part = opened.open_part(PartNo::new(1).ok_or(nightside::Error::OutOfRange)?)?;
assert_eq!(part, b"Meet at the north gate at nine.");
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
