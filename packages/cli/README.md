# @starside-io/nightside-cli

The `nightside` command line from npm, for machines that have Node but no Rust toolchain.

```
npm install -g @starside-io/nightside-cli
npx @starside-io/nightside-cli --help
```

This package is a small launcher. The binary itself comes in one package per platform, listed here as optional dependencies, and npm installs only the one that matches the machine:

| Platform      | Package                                   |
| ------------- | ----------------------------------------- |
| macOS arm64   | `@starside-io/nightside-cli-darwin-arm64` |
| macOS x64     | `@starside-io/nightside-cli-darwin-x64`   |
| Linux arm64   | `@starside-io/nightside-cli-linux-arm64`  |
| Linux x64     | `@starside-io/nightside-cli-linux-x64`    |
| Windows arm64 | `@starside-io/nightside-cli-win32-arm64`  |
| Windows x64   | `@starside-io/nightside-cli-win32-x64`    |

The Linux binaries are static, so they run on glibc and musl systems alike. There is no install script: everything works with `--ignore-scripts`. The launcher passes the arguments, stdin, stdout, stderr, exit status and signals through unchanged, and has no dependencies of its own.

On any other platform, or when optional dependencies were left out, `nightside` prints which platforms are supported and exits with status 1. Build from source there with `cargo install nightside-cli`.

Every package is built from the same release tag as the GitHub release, Homebrew and crates.io, and is published from GitHub Actions with npm provenance. The release's `SHA256SUMS` lists the hash of every binary, and each release archive has a GitHub build attestation.

## License

Apache-2.0 OR MIT.
