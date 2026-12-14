# Docker: the drop behind an onion service

The `nightside-drop` image holds the drop binary and nothing else: no Tor, no shell, no package manager, no CA certificates (the drop never makes an outbound request). Tor runs next to it, as its own container or as the host's tor daemon ([spec/carriers/onion.md, O1 and O8](../../spec/carriers/onion.md#running-a-drop-as-an-onion-service-o8)).

| File | What it is |
|---|---|
| `Dockerfile` | The drop image: a static musl build of `nightside-drop` from this repository, on `scratch`, as user 65532. Published from each release tag as `ghcr.io/starside-io/nightside-drop:<version>` |
| `compose.yaml` | An example: the drop and a Tor onion service, two containers on a private network, nothing published on a host port |
| `tor/Dockerfile`, `tor/torrc` | The Tor container of the example: Debian stable, `tor` from Debian's archive, one v3 onion service. Built locally, never published |

Several drops for one owner (0.6) are this image run more than once, each with its own store and the same descriptor. [examples/several-drops](../../examples/several-drops/README.md) runs three on one computer, on loopback, as a local demo.

## The image

| | |
|---|---|
| Entry point | `/nightside-drop` |
| Default arguments | `--descriptor /etc/nightside/descriptor.cbor --store /var/lib/nightside --listen 0.0.0.0:8787` |
| User | 65532:65532, not root |
| Ports | 8787, plain HTTP; 53 UDP and TCP only when `--dns-listen` is given (DNS carrier, off by default) |
| Volume | `/var/lib/nightside`, the store: owned by 65532, mode 0700 |
| Platforms | `linux/amd64`, `linux/arm64` |

The descriptor is the owner's signed descriptor, mounted read-only. Every option of [the drop](../../crates/nightside-drop/README.md#running-it) can be given after the image name, which replaces the default arguments, so repeat `--descriptor`, `--store` and `--listen` when you add one.

The drop refuses a store directory that group or others can access. A new, empty named volume takes the owner and mode of the image's `/var/lib/nightside`, so it needs nothing. Every image before the 0.8.0 release candidates, the 0.7.0 release candidate included, gave that directory mode 0755, so a named volume first created from one of them makes the drop exit with "accessible by group or others": remove that volume (the drop never started, so it holds nothing) and let the current image create it again. 1.0.0 is the first release whose image starts on a new named volume (the 0.8.0 release candidates carry the same fix). A host directory mounted in its place keeps its own owner and mode: make it owned by 65532 with mode 0700 (`chown 65532:65532 DIR && chmod 700 DIR`).

The drop handles `SIGTERM` itself: `docker stop` makes it stop accepting, gives requests in flight up to 5 seconds, and exit with 0. No init is needed.

The example adds `--no-script`, which serves the page for senders whose browser runs no script at `{addr}/paste` (see [the drop's README](../../crates/nightside-drop/README.md#no-script-paths)); leave it out to answer 404 there.

## Building

From the repository root:

```
docker buildx build -f deploy/docker/Dockerfile -t nightside-drop:local --load .
```

For both platforms at once (needs a builder that can export a multi-platform image, such as one made with `docker buildx create --driver docker-container`):

```
docker buildx build -f deploy/docker/Dockerfile --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=1.0.0 -t nightside-drop:1.0.0 .
```

The build stage runs on the build machine's own platform and cross-compiles for the target, so neither platform needs emulation. It uses the Rust version of `rust-toolchain.toml`, `cargo build --locked` and the workspace release profile unchanged, and stops if `rust-toolchain.toml` and the builder image disagree.

The release workflow builds the same Dockerfile from the tag, pushes it, and adds a GitHub build attestation for the image digest. The package `ghcr.io/starside-io/nightside-drop` is private until the owner sets it public, once ([packaging/README.md](../../packaging/README.md#one-time-setup)); until then a pull without access to the organization fails. To check a pulled image:

```
gh attestation verify oci://ghcr.io/starside-io/nightside-drop:1.0.0 --repo starside-io/nightside
```

## Running the example

Everything below runs in this directory on the server, except step 2, which runs on the owner's own machine.

**1. Start Tor and read the onion address.**

```
docker compose up -d tor
docker compose exec tor cat /var/lib/tor/nightside-drop/hostname
```

Tor writes the `hostname` file when it first starts, before it has finished connecting to the Tor network. The address is 56 characters followed by `.onion`. It is derived from the key in the same directory, on the `tor-keys` volume.

**2. Make the owner key and the descriptor on your own machine.** Never on the server and never in a container: the drop needs only the signed descriptor, and the owner's secret key must not be on the machine that holds the messages. With the `nightside` CLI ([docs/install.md](../../docs/install.md)):

```
nightside init
nightside descriptor --out descriptor.cbor \
  --carrier onion=http://<address>.onion/v1 \
  --limit-compact 262144 --limit-message 262144 \
  --accept tip/v1 --profile tip
nightside fingerprint descriptor.cbor
```

`init` writes the key file to `~/.config/nightside/key.cbor` (see the [CLI README](../../crates/nightside-cli/README.md) for `--dir` and the other options). Use the address from step 1 in `--carrier`; an onion address may be plain `http` ([spec/carriers/http.md, H15](../../spec/carriers/http.md#transport-h15)). This drop refuses a descriptor that offers `secret`, `report`, `hook` or `agent`. Keep the fingerprint: it is what senders check.

**3. Put the descriptor next to `compose.yaml`.** Copy `descriptor.cbor` to this directory on the server, readable by the drop's user (it is public, so mode 0644 is fine):

```
scp descriptor.cbor server:path/to/nightside/deploy/docker/descriptor.cbor
```

Copy it before starting the drop: if the file is missing, Docker creates a directory in its place and the drop refuses to start.

**4. Start the drop.**

```
docker compose up -d
docker compose logs drop
```

The drop prints `fingerprint <52 characters>` and `listening 0.0.0.0:8787`; the fingerprint must equal the one from step 2. If the descriptor does not verify, it prints one line starting `nightside-drop: refusing to start:` and exits.

Senders reach the drop at `http://<address>.onion/v1` through Tor, and a sender without scripts at `http://<address>.onion/v1/paste`. The owner reads the inbox from their own machine through a Tor they run, with the 0.2 CLI ([spec/carriers/onion.md, O8](../../spec/carriers/onion.md#the-reference-cli-informative)):

```
nightside inbox --at http://<address>.onion/v1 --tor-proxy socks5h://127.0.0.1:9050 --out-dir messages
```

To change the descriptor (a new address, a new device key), replace `descriptor.cbor` and run `docker compose restart drop`.

### What the example sets up

- The drop is on the `drop` network, which is `internal`: no route out, and no port published on the host. Only tor reaches it, at the fixed address `172.30.87.10` (Tor's `HiddenServicePort` takes an IP address, not a host name). Change the subnet in `compose.yaml` and the address in `tor/torrc` together if it collides with a network of the host.
- Tor is on the `drop` network and on `egress`, its way out to the Tor network. It has no SOCKS port.
- Both containers run as unprivileged users with a read-only root file system, no capabilities and `no-new-privileges`.

### Onion service proof of work

Tor can defend an onion service against floods with a client puzzle. It is a setting of this Tor, not of Nightside, and `tor/torrc` carries it commented out:

```
HiddenServicePoWDefensesEnabled 1
```

With it, Tor puts a puzzle in the onion service's descriptor and serves rendezvous requests by the effort a client spent; it is off by default (tor(1), "HiddenServicePoWDefensesEnabled", Default: 0). It came with tor 0.4.8.1-alpha and works only in a tor built with the `pow` module, which needs `--enable-gpl` ([Tor Project, onion service DoS guidelines](https://community.torproject.org/onion-services/advanced/dos/)). Debian 13's `tor` 0.4.9.15 has it: `docker compose exec tor tor --list-modules` prints `pow: yes`. Uncomment the line, then `docker compose up -d --build tor`. Consider it for a `tip` drop.

### Using the host's tor instead

Run only the drop, published on loopback, and point the host's onion service at it:

```
docker run -d --name nightside-drop \
  -p 127.0.0.1:8787:8787 \
  -v nightside-store:/var/lib/nightside \
  -v "$PWD/descriptor.cbor:/etc/nightside/descriptor.cbor:ro" \
  ghcr.io/starside-io/nightside-drop:1.0.0
```

and in the host's torrc:

```
HiddenServiceDir /var/lib/tor/nightside-drop
HiddenServicePort 80 127.0.0.1:8787
```

Publish on `127.0.0.1` only: `-p 8787:8787` would put the drop on every address of the host.

## DNS carrier

The image's drop is built with its `dns` feature, so it can also be the name server of the DNS carrier ([spec/carriers/dns.md](../../spec/carriers/dns.md)). DNS is off by default: the drop answers no DNS unless it is started with `--dns-listen`, and it then refuses to start if the descriptor lists no dns carrier.

Delegate the zone first: the parent zone gets `NS` records for the dns carrier's zone that point to a host name whose address is this machine. Whoever controls the parent zone sets this up once, and resolvers then send the zone's queries to the drop.

Inside the container the drop listens on port 53 as user 65532, which Docker allows (it sets `net.ipv4.ip_unprivileged_port_start` to 0 in containers). Add `--dns-listen 0.0.0.0:53` after the other arguments and publish port 53 for both protocols on the host's public address, since resolvers on the internet must reach it:

```
docker run -d --name nightside-drop \
  -p 127.0.0.1:8787:8787 -p 53:53/udp -p 53:53/tcp \
  -v nightside-store:/var/lib/nightside \
  -v "$PWD/descriptor.cbor:/etc/nightside/descriptor.cbor:ro" \
  ghcr.io/starside-io/nightside-drop:1.0.0 \
  --descriptor /etc/nightside/descriptor.cbor --store /var/lib/nightside \
  --listen 0.0.0.0:8787 --dns-listen 0.0.0.0:53
```

`compose.yaml` has the same as comments. Its drop sits on a network with no route out, and Docker publishes no port from such a network, so a DNS drop under compose also needs a network with a route out. From 0.8 the DNS drop limits what one source can do ([spec/carriers/dns.md, N12](../../spec/carriers/dns.md#abuse-limits-n12); `--dns-rate`, `--dns-burst` and `--dns-open-per-source`), but an attacker with many sources, or one behind the same large public resolver as real senders, can still make it answer `busy` to real senders for up to 600 seconds. The 0.7.0 image has no such limits.

## What is stored and logged

The rules are [spec/carriers/http.md, H14](../../spec/carriers/http.md#what-a-drop-stores-and-logs-h14); the drop's own side is in [its README](../../crates/nightside-drop/README.md#what-it-stores). What this deployment adds:

- **The `drop-store` volume** holds the store: each message's envelope bytes, commit hour, profile and expiry, the index, and the replay cache of owner requests. Nothing else. It lives under Docker's data root (`/var/lib/docker/volumes` by default), where the file system still records change times and, without `noatime`, access times. Put Docker's data root on an encrypted disk mounted `noatime`.
- **Container logs.** Docker's default `json-file` driver keeps everything the containers print, each line with an exact timestamp. The drop prints its two start lines and nothing per request. Do not add `--log` under Docker: Docker would stamp each request line with the exact time, and H14 allows the hour only.
- **Tor's log** (`Log notice stdout`) records Tor's own state. An onion service does not know its clients' addresses, so there is none to log.
- **No published port**, so nothing on the host (a firewall log, a connection tracker) sees a client. The drop sees connections from tor's address only.

## Backups

- **`tor-keys`**: back it up. It holds the onion service's secret key: without it the onion address is lost, and anyone who has it can serve that address. Keep the copy encrypted.

  ```
  docker run --rm -v nightside_tor-keys:/v:ro debian:trixie-slim tar -C /v -cf - . > tor-keys.tar
  docker run --rm -i -v nightside_tor-keys:/v debian:trixie-slim tar -C /v --numeric-owner -xpf - < tor-keys.tar
  ```

  The second line restores it into an empty volume, before `docker compose up`.

- **`drop-store`**: keep it out of backups. Messages are sealed to the owner's keys and the drop deletes each one when the owner acknowledges it or when it expires; a backup would keep them past both (H14). Losing the volume loses only the messages the owner has not fetched yet.

The owner's key file is on the owner's machine, not here; back it up there.

## Not covered

- Clearnet `https`: this example has no TLS termination. A clearnet address needs a TLS reverse proxy in front of the drop (see the drop's README, "Behind what", and what the proxy may log).
- A hardening guide for the host (updates, firewall, disk encryption, access).
- Health checks: the image has no shell or client to run one with.
