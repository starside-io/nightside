# Nightside

A protocol for sealed drops: a sender encrypts a message to an owner's keys before it leaves the device, any carrier moves the sealed bytes (HTTP, onion services, DNS, relays, a file, a QR code), and only the owner opens it.

Status: specification draft 2, December 2026. Nothing is built yet.

## Read first

| File | What it covers |
|---|---|
| [spec/nightside.md](spec/nightside.md) | Principles, roles, objects, CBOR encoding, descriptor, HTTP API, profiles, multi-part messages |
| [spec/suites.md](spec/suites.md) | Launch suites, measurements, libraries, crypto check |
| [spec/armor.md](spec/armor.md) | Sealing locally with the CLI, the text block and the `.nightside` file |
| [spec/discovery.md](spec/discovery.md) | From an address to a drop: key address, DNS TXT, well-known |
| [spec/carriers/](spec/carriers/) | Carriers, onion services and other networks |
| [spec/archive.md](spec/archive.md) | Relays, erasure coding, witness logs |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Privacy, sealing modes, threats |
| [RELEASING.md](RELEASING.md) | Build targets, versions, release steps, signing |
| [docs/install.md](docs/install.md) | CLI install channels at launch and later |
| [docs/design/](docs/design/) | Repo layout, comparison, use cases, roadmap, and the original design page |
| [research/](research/) | Benches behind the crypto and encoding picks |

## Decided

| Item | Decision |
|---|---|
| Home | `github.com/starside-io/nightside`, Homebrew tap in `starside-io/homebrew-tap` |
| Rust crates | `nightside-protocol` plus `nightside-core`, `-cli`, `-wasm` and the rest |
| npm | `@nightside` scope |
| PyPI | `nightside` |
| Encoding | Deterministic CBOR (RFC 8949) on the wire, readable text through `nightside inspect` |
| Crypto | HPKE (RFC 9180) on libcrux and hpke-rs, suites `mlkem1024-p384` and `xwing` |
| Signing | One offline minisign key plus Sigstore at launch, two of three maintainers later |

## License

Code: Apache-2.0 OR MIT, at your option ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)).
Specification in `spec/`: CC BY 4.0 ([spec/LICENSE](spec/LICENSE)).
