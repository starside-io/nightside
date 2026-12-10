# nightside-discovery

Discovery for the Nightside sealed drop protocol ([spec/discovery.md](https://github.com/starside-io/nightside/blob/main/spec/discovery.md)): the addresses a person shares instead of a drop URL, the `_nightside` DNS TXT record behind a name address, the DNS over HTTPS messages that look it up, and the fingerprint checks a client makes before it seals anything.

This crate is built for 0.4 and not yet published: it is not on crates.io, and the released 0.2.0 packages do not use it.

```
https://drop.example.com/v1                                               a drop URL
ns1:rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq@exampleabcxyz.onion   a key address
tips@example.com                                                          a name address
```

```
tips._nightside.example.com.  3600  IN  TXT  "v=ns1; k=rr6gbckj...wadfhq; d=https://drop.example.net/v1; o=http://exampleabcxyz.onion/v1"
```

The crate is sans-I/O: it builds and reads bytes, and the caller does every lookup and fetch. It is `no_std` (it needs `alloc`), has no feature and no unsafe code, and links no cryptography. Its one dependency is `nightside-core` without features, for the owner fingerprint type and its base32 text form.

| Function | Does |
|---|---|
| `parse_address(text)` | Tells a drop URL, a key address and a name address apart by their first characters, and parses the last two (D1 to D3). Only A-labels: a non-ASCII domain is `Error::ULabel` (D4) |
| `KeyAddress::descriptor_url()` | `https://{host}/.well-known/nightside`, or `http://` for an onion host (D2) |
| `NameAddress::record_name()` | `{local}._nightside.{domain}` (D3) |
| `encode_query(name)` | The DNS over HTTPS query: ID 0, one TXT question, EDNS with the DNSSEC OK bit (D5) |
| `decode_response(bytes, name)` | The TXT records at the name, the AD bit and the TTL. Strict and panic-free on any input; SERVFAIL (a bogus answer) is an error (D6) |
| `select_record(records)` | The one record that begins with `v=ns1`, joined and parsed by every rule of the record grammar (D3) |
| `Record::source(route)` | `o` or `d` for the route the client takes (spec/carriers/onion.md, O4) |
| `check_pin`, `check_record_descriptor`, `check_key_address_descriptor` | The record's `k` against a fingerprint the user gave, and the verified descriptor's fingerprint against the record or the key address (D2, D3, D6) |

Verifying the descriptor itself (strict decode, both owner signatures, its fingerprint) is `nightside-core`'s, with the feature `seal` or `open`.

## Example

```rust
use nightside_discovery::{Address, Error, encode_query, parse_address};

fn main() -> Result<(), Error> {
    let Address::Name(address) = parse_address("Tips@Example.com")? else {
        return Err(Error::NotAnAddress);
    };
    assert_eq!(address.record_name(), "tips._nightside.example.com");

    // The body of a POST to the configured DNS over HTTPS server,
    // Content-Type application/dns-message.
    let query = encode_query(&address.record_name())?;
    assert_eq!(&query[..2], &[0, 0]);

    // Then: decode_response(&answer, &address.record_name()),
    // select_record, check_pin, record.source(route), fetch and verify
    // the descriptor, and check_record_descriptor.
    Ok(())
}
```

## Test vectors

`test-vectors/v1/discovery/` holds address cases, record cases, the query bytes and DNS responses with their expected results. `cargo run -p nightside-discovery --example discovery-vectors` writes them; the tests check the files against the generator and run every case.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
