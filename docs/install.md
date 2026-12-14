# Installing the CLI

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Installing the CLI

One Rust binary, `nightside`. At launch it ships only through channels that publish from CI with no repository of our own to host: npm, Cargo and Homebrew, plus the GitHub release and its onion mirror. Every channel installs the same build from the same release tag.

Version 1.0.0 is out: the [GitHub release](https://github.com/starside-io/nightside/releases/tag/v1.0.0), npm (under the default `latest` tag, so the commands below install it), crates.io and the Homebrew tap. It carries the 0.7 work and the 0.8 work: there was no 0.7.0 or 0.8.0 release, only release candidates. The onion mirror is not built yet. Against 0.1.0, the proofs repository ([starside-io/nightside-proofs](https://github.com/starside-io/nightside-proofs)) installed the CLI through npm, Cargo, Homebrew and the release archive on Linux x64 and arm64, macOS on Apple Silicon and Intel, and Windows x64 and arm64 (Homebrew on macOS and Linux x64).

The drop, not the CLI, also ships as a Docker image, `ghcr.io/starside-io/nightside-drop`, holding the drop only, with Tor run next to it ([deploy/docker/README.md](../deploy/docker/README.md)). Its package on GitHub Container Registry stays private until the owner sets it public, once. From 1.0.0 (and the 0.8.0 release candidates) the image's store directory has the mode the drop accepts, so it starts on a new named volume; a volume first created from an earlier image (the 0.7.0 release candidate included) must be removed and created again (see that README).

```
# macOS and Linux
brew install starside-io/tap/nightside

# anywhere Node is installed, no Rust needed
npm install -g @starside-io/nightside-cli
# 0.2: seal against a saved descriptor into an armor block to paste
npx @starside-io/nightside-cli seal --to nightside-descriptor.cbor \
    --fingerprint <52 characters> --message note.txt --armor --out message.txt

# Rust users
cargo install nightside-cli        # builds from source, needs Rust 1.94 or newer
cargo binstall nightside-cli       # downloads the prebuilt binary (untested)
```

### Launch channels

| Channel | Command | How it is published | Trust |
|---|---|---|---|
| **GitHub release** | a `.tar.gz` or `.zip` | Static binaries for macOS, Linux and Windows on x64 and arm64, with `SHA256SUMS`. Since 0.1.0: macOS arm64 and x64, Linux arm64 and x64 (static musl), Windows arm64 and x64. The Linux one runs on Tails and from a USB stick. Every other channel points here. | `SHA256SUMS`, plus a GitHub build attestation |
| **npm** | `npm i -g @starside-io/nightside-cli` | A tiny wrapper package plus one package per platform (`@starside-io/nightside-cli-darwin-arm64`, `-linux-x64` and so on) as optional dependencies. npm installs only the one that matches. No install script, works with `--ignore-scripts`. | npm provenance, added automatically when published from GitHub Actions |
| **Cargo** | `cargo install nightside-cli` | Published to crates.io from CI with a token stored as an environment secret for now; trusted publishing, which needs no stored token, is the later option. `cargo install` needs Rust 1.94 or newer; an older toolchain stops with "requires rustc 1.94 or newer". `cargo binstall` fetches the prebuilt binary from the GitHub release; it is expected to work by the archive names but untested. | crates.io checksums; for binstall, the release's `SHA256SUMS` and build attestation |
| **Homebrew** | `brew install starside-io/tap/nightside` | A formula in our own tap repository. The release job commits the new version and checksums to it. | The formula pins each binary's sha256 |
| **Onion mirror** | the release files over Tor | A copy of the GitHub release files, synced after each release. For sources who should never touch the clearnet to get the tool. Not built yet. | Same files, same checksums |

### One release feeds them all

> Diagram: One release tag starts the release job, which builds, checksums and signs the binaries, then publishes the GitHub release, the npm packages, crates.io, the Homebrew tap formula and the onion mirror. Not built yet: the onion mirror.

cargo-dist generates most of this from one config: the build matrix, per-platform archives, checksums, the Homebrew formula push, the npm wrapper and the GitHub attestations. crates.io is one `cargo publish` step, and the mirror sync is one more. After publishing, a job installs from every channel on a clean machine and checks that `nightside --version` and the binary hash match. Not built yet: the mirror sync and the post-publish install check. In 0.1 and 0.2, dist builds the archives and the release workflow writes `SHA256SUMS`, the attestations, the npm packages and the Homebrew formula itself ([packaging/README.md](../packaging/README.md)).

### Signing

#### Sigstore

Keyless and free inside GitHub Actions. It gives npm provenance and GitHub build attestations, which tie each package to the exact workflow run and commit that built it. No key to manage.

### Which one to use

#### Developers

npm or Cargo, whichever the project already uses.

#### Owners and newsrooms

Homebrew on a Mac or Linux machine.

#### Sources

The static download from the onion mirror, checked against the release's `SHA256SUMS` and its GitHub build attestation (`gh attestation verify`), run from Tails or a USB stick. Package managers log installs and tie them to a machine. Not built yet: the onion mirror, so this download path does not exist yet.

### The MCP server (from 0.7)

For an owner who reads messages with an agent, on the owner's own machine. It ships on npm only, as `@starside-io/nightside-mcp`, and needs Node. It reads the key file `nightside init` writes, so install the CLI first.

```
npm install -g @starside-io/nightside-mcp
```

This installs the `nightside-mcp` command. The MCP client starts it as a child process over stdin and stdout; it has no listening socket. In the client's configuration:

```json
{
  "mcpServers": {
    "nightside": {
      "command": "nightside-mcp",
      "args": ["--at", "https://drop.example.com/v1"]
    }
  }
}
```

`--at` is the owner's drop, as for `nightside inbox --at`. The key file defaults to the one `nightside init` writes (`--key`), and the messages folder to `$HOME/.local/state/nightside/messages` (`--dir`), which `nightside inbox --out-dir` can share. Acknowledging and replying stay off unless added with `--enable ack` or `--enable reply`, and tips are not shown to the agent unless added with `--allow-profile tip`: a tip read by a hosted model is disclosed to that model's provider. Every setting and tool: [packages/mcp/README.md](../packages/mcp/README.md).

### Later

Not at launch. Each needs a repository to host, a format to maintain or its own signing, so they wait until people ask for them.

| Channel | Why it waits |
|---|---|
| Debian and Ubuntu (apt), Fedora (dnf) | A hosted repository with its own GPG-signed metadata. `.deb` and `.rpm` files attached to the release would come first. |
| Arch (AUR), Nix, Scoop, winget | Each is a manifest pointing at the release URL and sha256. Best left to community maintainers. |
| Docker image for the CLI | Easy to publish, but nobody needs it while the static binary exists. |
| Apple notarization, Windows code signing | Paid certificates. Added once direct downloads from a browser hit Gatekeeper or SmartScreen warnings for real users. |
