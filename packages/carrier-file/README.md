# @starside-io/nightside-carrier-file

The file carrier for Nightside: a sealed message or a signed descriptor as a file, told apart by its first byte, named `{id}.nightside`, and offered as a browser download with the right media type. It reads and writes no file system itself: the caller passes bytes. Not built yet. See [spec/carriers/file.md](https://github.com/starside-io/nightside/blob/main/spec/carriers/file.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
