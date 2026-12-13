# Several drops, one inbox

A small, local example of what 0.6 adds: one sealed message held by three independent drops, so it survives the loss of two of them ([spec/carriers/http.md, H36 to H43](../../spec/carriers/http.md#several-drops-h36)). It is an example of a very simple deployment, nothing more. The project does not run drops for anyone, and this is not a network.

What it shows, with the real pieces:

- One owner key, and one signed descriptor with one `http` carrier that lists three addresses.
- Three `nightside-drop` processes, each with its own store and its own port, all given the same descriptor. The drops never talk to each other.
- `nightside send` seals the message once and posts the same envelope to all three.
- `nightside inbox` reads from whichever drops answer, keeps one copy per envelope id, and acknowledges the copies it finds later without delivering them again.

Everything here is on loopback and plain HTTP, for a local demo only: the descriptor says `https`, and the CLI's `--insecure-plain-http-loopback` (for tests only) sends plain `http` to a loopback host. A real deployment changes two things: each drop sits behind TLS or an onion service ([deploy/docker](../../deploy/docker/README.md)), and the drops run on separate hosts under separate operators, so that losing one host, one provider or one operator loses one copy and not all of them.

## Files

| File | What it is |
|---|---|
| `compose.yaml` | Three drops and nothing else, each with its own store volume and its own port bound to 127.0.0.1 |
| `run.mjs` | The whole walkthrough below, every command printed with its output and checked against what this file says: three `nightside-drop` processes, or with `--docker` the three services of `compose.yaml` |
| `.demo/` | Keys, descriptor, stores and output of the walkthrough. Ignored by git |

## Run it all at once, without Docker

From the repository root:

```
cargo build --release -p nightside-cli -p nightside-drop
node examples/several-drops/run.mjs
```

`--build` runs the build first. `--ports A,B,C` changes the three ports (default 18781, 18782, 18783). If a port is taken, the script says so and stops; it never stops anything else to free a port. Each run writes to a fresh `examples/several-drops/.demo/<time>/`.

## Run it all at once, with Docker

From the repository root:

```
cargo build --release -p nightside-cli
node examples/several-drops/run.mjs --docker
```

The same walkthrough, with the three drops of `compose.yaml` in place of the processes: `docker compose up -d --build` builds the drop image from this checkout, then `docker compose stop` and `start` stop and start drops b and c, and `docker compose down -v` removes the containers and their store volumes at the end. The script waits for each drop to serve its descriptor after `up` and `start`. It stops before doing anything if containers or volumes of the compose project `nightside-several-drops` are already there. `--build` builds the CLI first. The CI workflow [examples.yml](../../.github/workflows/examples.yml) runs this on every change to the example, the drop image, the drop or the CLI.

Any run stops with exit status 1 at the first step that does not do what this file says.

## The walkthrough, step by step

Run everything from this directory. `nightside` and `nightside-drop` below are the binaries built above:

```
cd examples/several-drops
export PATH="$PWD/../../target/release:$PATH"
```

Every command names its files under `.demo/` (`--dir`, `--key`, `--state-dir`, `--out-dir`), so nothing reads or writes your own `~/.config/nightside` or `~/.local/state/nightside`.

### 1. An owner key and one descriptor

```
nightside init --dir .demo/keys
nightside descriptor --key .demo/keys/key.cbor --out .demo/descriptor.cbor \
  --carrier http=https://127.0.0.1:18781/v1 \
  --carrier-addr https://127.0.0.1:18782/v1 \
  --carrier-addr https://127.0.0.1:18783/v1 \
  --limit-compact 262144 --limit-message 67108864 \
  --accept tip/v1 --profile tip
FP=$(nightside fingerprint .demo/descriptor.cbor)
printf 'Meet at the north gate at nine.\n' > .demo/note.txt
```

One `http` carrier, three addresses. Nothing in the descriptor says these are three drops: a client counts addresses (H36).

### 2. Three drops, the same descriptor

With Docker:

```
docker compose up -d --build
```

The compose file builds the drop image from this checkout with [deploy/docker/Dockerfile](../../deploy/docker/Dockerfile) and tags it `nightside-drop:local`. The published image `ghcr.io/starside-io/nightside-drop` is private until the project sets it public; once it is, replace `build` and `image` in `compose.yaml` with `image: ghcr.io/starside-io/nightside-drop:<version>`. Each drop reads `.demo/descriptor.cbor`, so make it (step 1) before the first `up`.

Without Docker, in three terminals (or with `&`):

```
nightside-drop --descriptor .demo/descriptor.cbor --store .demo/store-a --listen 127.0.0.1:18781
nightside-drop --descriptor .demo/descriptor.cbor --store .demo/store-b --listen 127.0.0.1:18782
nightside-drop --descriptor .demo/descriptor.cbor --store .demo/store-c --listen 127.0.0.1:18783
```

### 3. Send one message

```
nightside send --to https://127.0.0.1:18781/v1 --fingerprint "$FP" \
  --message .demo/note.txt --state-dir .demo/uploads --insecure-plain-http-loopback
```

```
nightside: warning: --insecure-plain-http-loopback is for tests only: requests to a loopback host go as plain http
nightside: sending to https://127.0.0.1:18781/v1
nightside: sending to https://127.0.0.1:18782/v1
nightside: sending to https://127.0.0.1:18783/v1
nightside: 3 of 3 addresses committed
2l3ciiaeggnhhllzgymtufehphkkmcevk2qu7w3box5ovab2kckq
nightside: receipt phrase, shown only this once and stored nowhere: write it down, with the drop address below
nightside:
nightside:     lyrically overbill online eating exchange urchin starlight alkalize saga wager
nightside:
nightside: drop address: https://127.0.0.1:18781/v1
nightside: with both, 'nightside receipt --at https://127.0.0.1:18781/v1' tells you whether the owner has the message, and reads the owner's reply
```

The message is sealed once; the same envelope, with the one envelope id on standard output, is now on all three drops. The ids, the words and the reply key below differ on every run.

### 4. Stop two drops, read from the one left

Stop drops b and c (`docker compose stop drop-b drop-c`, or Ctrl-C in their terminals), then:

```
nightside inbox --at .demo/descriptor.cbor --key .demo/keys/key.cbor \
  --out-dir .demo/inbox --insecure-plain-http-loopback
```

```
nightside: warning: --insecure-plain-http-loopback is for tests only: requests to a loopback host go as plain http
nightside: using https://127.0.0.1:18781/v1
nightside: using https://127.0.0.1:18782/v1
nightside: using https://127.0.0.1:18783/v1
nightside: https://127.0.0.1:18782/v1: cannot reach https://127.0.0.1:18782: io: Connection refused (os error 61)
nightside: https://127.0.0.1:18783/v1: cannot reach https://127.0.0.1:18783: io: Connection refused (os error 61)
/ message 2l3ciiaeggnhhllzgymtufehphkkmcevk2qu7w3box5ovab2kckq: part n is written to part-n in the directory 2l3ciiaeggnhhllzgymtufehphkkmcevk2qu7w3box5ovab2kckq of the output directory, and what a reply needs to reply-to there ('nightside reply --to-message DIR') /
{
  / type / 1: "tip/v1",
  / body / 3: 1,
  / reply / 4: {
    / suite / 1: 81 / mlkem1024-p384 /,
    / key / 2: h'aa21ac01db07dbb71c594238abf922b9...' / 1665 bytes /
  },
  / parts / 5: [
    / part 1 / {
      / kind / 1: 1 / text /,
      / size / 4: 32,
      / sha256 / 5: h'506cc617179612521f62c8e2bca19226f31d9090b44f55ac0f7e766ce0717188'
    }
  ]
}
nightside: acknowledged 1 message(s) at https://127.0.0.1:18781/v1
```

The two stopped drops are reported and skipped; the message comes from drop a and lands in `.demo/inbox/<envelope id>/part-1`. `--at` takes the descriptor file here; the URL of any drop still running works as well. (The "os error" text depends on the system.)

### 5. Start them again, read once more

Start drops b and c again (`docker compose start drop-b drop-c`, or the two commands of step 2), and run the same `inbox` command:

```
nightside: warning: --insecure-plain-http-loopback is for tests only: requests to a loopback host go as plain http
nightside: using https://127.0.0.1:18781/v1
nightside: using https://127.0.0.1:18782/v1
nightside: using https://127.0.0.1:18783/v1
nightside: message 2l3ciiaeggnhhllzgymtufehphkkmcevk2qu7w3box5ovab2kckq is already in .demo/inbox/2l3ciiaeggnhhllzgymtufehphkkmcevk2qu7w3box5ovab2kckq; not fetched again
nightside: acknowledged 1 message(s) at https://127.0.0.1:18782/v1
nightside: acknowledged 1 message(s) at https://127.0.0.1:18783/v1
```

Drops b and c still held their copies. The CLI recognises them by envelope id (the directory `.demo/inbox/<id>` is its record of ids taken, H39), does not fetch or deliver them again, and acknowledges them, so b and c delete them.

### 6. A send with two drops down

Stop b and c again, and send twice: once as before, once with `--min-drops 2`.

```
nightside send --to https://127.0.0.1:18781/v1 --fingerprint "$FP" \
  --message .demo/note.txt --state-dir .demo/uploads --insecure-plain-http-loopback
```

```
nightside: warning: --insecure-plain-http-loopback is for tests only: requests to a loopback host go as plain http
nightside: sending to https://127.0.0.1:18781/v1
nightside: sending to https://127.0.0.1:18782/v1
nightside: sending to https://127.0.0.1:18783/v1
nightside: https://127.0.0.1:18782/v1: cannot reach https://127.0.0.1:18782: io: Connection refused (os error 61)
nightside: https://127.0.0.1:18783/v1: cannot reach https://127.0.0.1:18783: io: Connection refused (os error 61)
nightside: 1 of 3 addresses committed
xjd4wtiklbcngtlrumlva7ceypkqjpy57cbag6syo4ajgoxp3fqq
nightside: receipt phrase, shown only this once and stored nowhere: write it down, with the drop address below
nightside:
nightside:     haziness dealing twig important obedience canola negotiate unclothed volley backlands
nightside:
nightside: drop address: https://127.0.0.1:18781/v1
nightside: with both, 'nightside receipt --at https://127.0.0.1:18781/v1' tells you whether the owner has the message, and reads the owner's reply
```

One drop is enough by default: the send succeeds (exit status 0).

```
nightside send --to https://127.0.0.1:18781/v1 --fingerprint "$FP" \
  --message .demo/note.txt --state-dir .demo/uploads --min-drops 2 --insecure-plain-http-loopback
```

```
nightside: warning: --insecure-plain-http-loopback is for tests only: requests to a loopback host go as plain http
nightside: sending to https://127.0.0.1:18781/v1
nightside: sending to https://127.0.0.1:18782/v1
nightside: sending to https://127.0.0.1:18783/v1
nightside: https://127.0.0.1:18782/v1: cannot reach https://127.0.0.1:18782: io: Connection refused (os error 61)
nightside: https://127.0.0.1:18783/v1: cannot reach https://127.0.0.1:18783: io: Connection refused (os error 61)
nightside: 1 of 3 addresses committed
iydwct2rkpgvhok4aj7zk3e4xfc2tejrsdxokjd75qvfa2znlyla
nightside: receipt phrase, shown only this once and stored nowhere: write it down, with the drop address below
nightside:
nightside:     preschool womanhood pureness wow reuse autism henna manila attentive badness
nightside:
nightside: drop address: https://127.0.0.1:18781/v1
nightside: with both, 'nightside receipt --at https://127.0.0.1:18781/v1' tells you whether the owner has the message, and reads the owner's reply
nightside: only 1 of 3 addresses committed, fewer than --min-drops 2; the message stays at https://127.0.0.1:18781/v1 until the owner reads it there or it expires
```

The send fails (exit status 1) and says which address holds the copy: nothing withdraws a committed message, so the owner will read it from drop a. The words are still shown, because the message can reach the owner. `--min-drops` is the sender's own setting and is never sent.

### Clean up

```
docker compose down -v      # with Docker: removes the containers and the three store volumes
rm -rf .demo
```

Without Docker, stop the three `nightside-drop` processes first.

## What this example is not

- Not a relay network: the drops do not copy messages to each other, and nothing here is operated by the project. A sender reaches every drop itself, and the owner reads every drop itself.
- Not a deployment guide: there is no TLS, no onion service and no second host here. See [deploy/docker](../../deploy/docker/README.md) for one drop behind an onion service, and repeat it per drop, on separate hosts.
- Three addresses are not proof of three independent drops: a client counts addresses, and two addresses can lead to one drop (H36).
