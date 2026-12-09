# Installing the CLI

Source: Nightside Protocol design artifact, draft 2, December 2026 (`docs/design/nightside-protocol.html`).

## Installing the CLI

One Rust binary, `nightside`. At launch it ships only through channels that publish from CI with no repository of our own to host: npm, Cargo and Homebrew, plus the GitHub release and its onion mirror. Every channel installs the same build from the same release tag.

```
# macOS and Linux
brew install starside-io/tap/nightside

# anywhere Node is installed, no Rust needed
npm install -g @starside-io/nightside-cli
npx @starside-io/nightside-cli send tips@example.com --armor

# Rust users
cargo install nightside-cli        # builds from source
cargo binstall nightside-cli       # downloads the prebuilt binary
```

### Launch channels

| Channel | Command | How it is published | Trust |
|---|---|---|---|
| **GitHub release** | a `.tar.gz` or `.zip` | Static binaries for macOS, Linux and Windows on x64 and arm64, with `SHA256SUMS`. The Linux one runs on Tails and from a USB stick. Every other channel points here. | `SHA256SUMS`, plus a GitHub build attestation |
| **npm** | `npm i -g @starside-io/nightside-cli` | A tiny wrapper package plus one package per platform (`@starside-io/nightside-cli-darwin-arm64`, `-linux-x64` and so on) as optional dependencies. npm installs only the one that matches. No install script, works with `--ignore-scripts`. | npm provenance, added automatically when published from GitHub Actions |
| **Cargo** | `cargo install nightside-cli` | Published to crates.io from CI with a token stored as an environment secret for now; trusted publishing, which needs no stored token, is the later option. `cargo binstall` fetches the prebuilt binary from the GitHub release. | crates.io checksums; for binstall, the release's `SHA256SUMS` and build attestation |
| **Homebrew** | `brew install starside-io/tap/nightside` | A formula in our own tap repository. The release job commits the new version and checksums to it. | The formula pins each binary's sha256 |
| **Onion mirror** | the release files over Tor | A copy of the GitHub release files, synced after each release. For sources who should never touch the clearnet to get the tool. | Same files, same checksums |

### One release feeds them all

> Diagram: One release tag starts the release job, which builds, checksums and signs the binaries, then publishes the GitHub release, the npm packages, crates.io, the Homebrew tap formula and the onion mirror.

cargo-dist generates most of this from one config: the build matrix, per-platform archives, checksums, the Homebrew formula push, the npm wrapper and the GitHub attestations. crates.io is one `cargo publish` step, and the mirror sync is one more. After publishing, a job installs from every channel on a clean machine and checks that `nightside --version` and the binary hash match.

### Signing

#### Sigstore

Keyless and free inside GitHub Actions. It gives npm provenance and GitHub build attestations, which tie each package to the exact workflow run and commit that built it. No key to manage.

### Which one to use

#### Developers

npm or Cargo, whichever the project already uses.

#### Owners and newsrooms

Homebrew on a Mac or Linux machine.

#### Sources

The static download from the onion mirror, checked against the release's `SHA256SUMS` and its GitHub build attestation (`gh attestation verify`), run from Tails or a USB stick. Package managers log installs and tie them to a machine.

### Later

Not at launch. Each needs a repository to host, a format to maintain or its own signing, so they wait until people ask for them.

| Channel | Why it waits |
|---|---|
| Debian and Ubuntu (apt), Fedora (dnf) | A hosted repository with its own GPG-signed metadata. `.deb` and `.rpm` files attached to the release would come first. |
| Arch (AUR), Nix, Scoop, winget | Each is a manifest pointing at the release URL and sha256. Best left to community maintainers. |
| Docker image for the CLI | Easy to publish, but nobody needs it while the static binary exists. |
| Apple notarization, Windows code signing | Paid certificates. Added once direct downloads from a browser hit Gatekeeper or SmartScreen warnings for real users. |
