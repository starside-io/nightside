# @starside-io/nightside-carrier-dns

The DNS carrier for Nightside: a small sealed message sent as DNS queries under a zone delegated to the drop, through the system resolver in Node or DNS over HTTPS elsewhere, and, at `@starside-io/nightside-carrier-dns/server`, the name server that assembles the queries and hands each envelope to the drop's commit function. Not built yet. See [spec/carriers/dns.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/dns.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
