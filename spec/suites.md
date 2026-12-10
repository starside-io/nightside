# Suites and cryptography

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Crypto check against CIRG

On 30 November 2026 the Cryptography Incident Review Group published [an initial assessment](https://cirg.org/statements/1/) of new results on lattice cryptography. It is not about tip lines. It is about the post-quantum layer Nightside leans on, so the design has to answer to it.

### What it found

- A quantum, quasi-polynomial time attack on some module lattice problems, including some Ring-LWE and Module-LWE versions. ML-KEM and ML-DSA are module lattice schemes.
- Against the NIST standards as specified, the attack costs far more than the best known attacks, which were already far out of reach.
- The worry is how security grows as parameters scale, and the attack is expected to improve.
- No better classical attack on mainstream lattice systems. No quantum attack on unstructured lattices, which the group reads as support for them.

### What it means here

- Nothing Nightside would seal today is broken by this.
- Tips and archives must stay sealed for decades, and ciphertext copied today can be attacked later. Archive profiles are the exposed part.
- Symmetric parts are untouched: the 256-bit AEAD on chunks, HKDF and SHA-256.
- Elliptic curves alone (X25519, P-384) already fall to a large quantum computer, which is why every suite is a hybrid.

### Each recommendation, and the answer

| CIRG recommends | Nightside | Change from draft 1 |
|---|---|---|
| **Keep moving to post-quantum** | Every privacy profile seals with a post-quantum hybrid. No classical-only suite for tip, secret or archive. | None |
| **Use the highest security level the application supports** | ML-KEM-1024 for every privacy profile (tip, secret, archive), ML-DSA-87 for owner signatures. Under 1 ms per recipient, which no sender notices. X-Wing, at the ML-KEM-768 level, only where size matters: light profiles and the DNS carrier. | ML-KEM-768 raised to ML-KEM-1024 for privacy profiles. ML-DSA added beside Ed25519. |
| **Use hybrids that mix different mathematics** | Elliptic curves (P-384 or X25519) plus ML-KEM (module lattices): the key stays as strong as the stronger half. FrodoKEM, an unstructured lattice scheme, and HQC, a code-based scheme, are reserved suites until they have standard hybrids and audited Rust code. | Only standardized hybrids, no combiner of our own |
| **Build systems that can swap schemes quickly** | Every header names a suite id. Descriptors list the suites they accept and several keys per recipient. Retiring a suite is a descriptor update. | Suite ids and a `suites` list added |
| **Prefer diverse designs, even at some cost in efficiency** | SLH-DSA, a hash-based scheme that depends on no lattice at all, is the choice for any signature made rarely and kept for a long time. Slow and large, which suits that use. Nothing signs with it today: release signatures are Sigstore attestations ([RELEASING.md](../RELEASING.md)), and witness logs are not planned ([spec/archive.md](archive.md#not-planned)). | Added |
| **Keep assessing the threat** | The release process tracks CIRG and NIST advisories, and each one gets a written answer: no change, a new default suite, or a deprecation. | Added to the release process |

### Suites at launch

Draft 2 named X25519 with ML-KEM-1024. No standard defines that pair and no HPKE codepoint exists for it, so shipping it would mean inventing a combiner. Nightside uses only the hybrids the IETF HPKE drafts define.

| Suite id | HPKE KEM | Used for |
|---|---|---|
| `mlkem1024-p384` | ML-KEM-1024 + P-384, codepoint 0x0051 | Default for tip, secret, file and archive profiles |
| `xwing` | X-Wing: ML-KEM-768 + X25519, codepoint 0x647a | Contact, hook, report and agent profiles, and every message on the DNS carrier |
| `frodokem976` | FrodoKEM-976 hybrid | Reserved: no standard hybrid and no audited Rust crate yet |
| `hqc` | HQC hybrid | Reserved until the NIST standard (FIPS 207) is final |

### Measured

The key agreement runs once per recipient per message. Parts and chunks only use the symmetric cipher, so the suite has no effect on multi-part messages: a 16-byte tag per 1 MiB chunk, 0.0015% of a large file.

| Hybrid | Public key | Header bytes per recipient | Seal per recipient | Open | Standard |
|---|---|---|---|---|---|
| X-Wing (ML-KEM-768 + X25519) | 1,216 B | 1,168 B | 57 µs | 42 µs | Yes |
| ML-KEM-1024 + X25519 | 1,600 B | 1,648 B | 62 µs | 48 µs | No, dropped |
| ML-KEM-1024 + P-384 | 1,665 B | 1,713 B | 785 µs | 628 µs | Yes |
| FrodoKEM-976 + X25519 | 15,664 B | 15,872 B | 2.1 ms | 2.1 ms | No, reserved |

Rust release build on an Apple Silicon Mac, December 2026. Header bytes include the wrapped 32-byte content key and its tag. The sealing code compiled to WebAssembly is about 15 KB gzipped with ML-KEM, and 24 KB with FrodoKEM added. A message on the DNS carrier is capped near 2 KiB, which one ML-KEM-1024 recipient almost fills on its own; hence X-Wing there.

### Libraries

#### libcrux and hpke-rs

libcrux (Cryspen) for ML-KEM, ML-DSA, Ed25519, HKDF and ChaCha20-Poly1305, with hpke-rs on its libcrux backend for HPKE and both hybrid suites. ML-KEM is formally verified, meaning a machine-checked proof that the code matches the math. The same ML-KEM code ships in OpenSSH, Firefox and Signal. Everything builds for the browser with no C compiler.

#### What is not true yet

No Rust post-quantum library has a published independent audit, this one included. The verification covers parts, not all of it, and the crates are pre-1.0. A 2026 review (IACR ePrint 2026/192) reported 13 bugs across libcrux and hpke-rs, most in unverified code, several since fixed. Nightside pins exact versions and pays for its own audit of the glue it relies on.

| Rejected | Why |
|---|---|
| RustCrypto `ml-kem`, `hpke` (rozbb) | Never independently audited and not formally verified. Kept as a second implementation for conformance tests. |
| `aws-lc-rs` | Validated, but needs a C toolchain and does not build for the browser. |
| liboqs | C, not suited to the browser build. |

#### Re-sealing an archive

Each message's content key is wrapped per recipient in the header, so moving an archive to a new suite means re-wrapping one small header per message, not re-encrypting gigabytes. It cannot help copies of old headers someone already took. That is why archives start at the strongest suite and not the cheapest.
