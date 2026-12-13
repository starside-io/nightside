// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Receipts and replies (spec/carriers/http.md H32 to H34) through the
//! `nightside-drop` binary over sockets on 127.0.0.1: a message with a
//! receipt is sent, its receipt read, a signed reply posted, the message
//! acknowledged; then the folder store holds the receipt, acknowledged and
//! reply files and nothing that ties them to the message (H34), and the
//! log holds no token and no receipt id (H14). `--no-receipts` files
//! nothing and answers 404.

mod support;

use std::fs;
use std::path::Path;

use nightside_carriers::http::{
    self, ClientRequest, read_receipt, read_reply_post, receipt_request, reply_request,
};
use nightside_core::{
    Entropy, Envelope, EnvelopeId, OwnerPrivateKey, ProfileId, ReceiptPhrase, ReceiptSecret,
    ReceiptStatus, base32, sign_reply,
};
use support::{Json, Reply, Scratch, Server, hex, read_v1, unhex, v1};

/// 2026-12-10T10:00:42Z.
const NOW: u64 = 1_796_896_842;
const ADDR: &str = "https://drop.example.com/v1";

fn owner() -> OwnerPrivateKey {
    let json = Json::parse(&String::from_utf8(read_v1("signed/minimal.json")).unwrap());
    OwnerPrivateKey::from_bytes(
        &unhex(json.get("owner_ed25519_seed").str().unwrap()),
        &unhex(json.get("owner_ml_dsa_87_seed").str().unwrap()),
    )
    .unwrap()
}

fn secret() -> ReceiptSecret {
    let json = Json::parse(&String::from_utf8(read_v1("reply/xwing/vector.json")).unwrap());
    let phrase = json.get("phrase").str().unwrap();
    ReceiptSecret::derive(&ReceiptPhrase::from_canonical_bytes(phrase.as_bytes()).unwrap()).unwrap()
}

/// reply/xwing/message.cbor as a `contact` message: the same receipt, a
/// profile drop.cbor does not archive, so the ack deletes the message.
fn contact_message() -> Vec<u8> {
    let bytes = read_v1("reply/xwing/message.cbor");
    let envelope = Envelope::decode(&bytes).unwrap();
    let mut header = envelope.header().clone();
    header.profile = ProfileId::Contact;
    Envelope::new(header, envelope.parts().to_vec())
        .unwrap()
        .encode()
        .unwrap()
}

fn send(port: u16, request: &ClientRequest) -> Reply {
    let rest = request.url.split_once("://").unwrap().1;
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let mut headers: Vec<(&str, &str)> = vec![("Host", host)];
    for (n, v) in &request.headers {
        headers.push((n, v));
    }
    support::request(port, &request.method, path, &headers, &request.body)
}

/// Every file of the store under `dir`, with its bytes.
fn files(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            files(&path, out);
        } else {
            out.push((path.display().to_string(), fs::read(&path).unwrap()));
        }
    }
}

fn found(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn receipt_reply_ack_store_and_log() {
    let scratch = Scratch::new("receipts");
    let store = scratch.path("store");
    let mut server = Server::start(
        &v1().join("http/descriptors/drop.cbor"),
        &store,
        &["--log", "--insecure-test-clock", &NOW.to_string()],
    );
    let key = owner();
    let secret = secret();
    let token = secret.token().unwrap();
    let receipt_id = secret.receipt_id().unwrap();
    let message = contact_message();
    let id =
        EnvelopeId::from_header_bytes(Envelope::decode(&message).unwrap().header_bytes()).unwrap();

    // Nothing filed yet: "nothing known", not an error.
    let reply = send(server.port, &receipt_request(ADDR, &token));
    assert_eq!(read_receipt(reply.status, &reply.body), Ok(None));
    let reply = send(server.port, &http::send_request(ADDR, &message));
    assert_eq!(reply.status, 204);
    let reply = send(server.port, &receipt_request(ADDR, &token));
    let state = read_receipt(reply.status, &reply.body).unwrap().unwrap();
    assert_eq!((state.status, state.reply), (ReceiptStatus::Held, None));

    // The owner's signed reply.
    let object = sign_reply(
        &key,
        &receipt_id,
        &read_v1("reply/xwing/reply.cbor"),
        Entropy::new([3; 32]),
    )
    .unwrap();
    let post = reply_request(&key, ADDR, &receipt_id, &object, NOW, Entropy::new([4; 32])).unwrap();
    let reply = send(server.port, &post);
    assert_eq!(read_reply_post(reply.status, &reply.body), Ok(()));

    // The ack deletes the message and marks the receipt.
    let ack = http::ack_request(&key, ADDR, &[id], NOW, Entropy::new([5; 32])).unwrap();
    assert_eq!(send(server.port, &ack).status, 204);
    let reply = send(server.port, &receipt_request(ADDR, &token));
    let state = read_receipt(reply.status, &reply.body).unwrap().unwrap();
    assert_eq!(state.status, ReceiptStatus::Acknowledged);
    assert_eq!(state.reply, Some(object.clone()));
    assert!(server.alive());

    // The store: the three receipt files, named by the receipt id, and
    // nothing of the message.
    for (dir, value) in [
        (
            "t",
            (NOW - NOW % 3_600 + 3_600 + 86_400).to_be_bytes().to_vec(),
        ),
        ("a", Vec::new()),
        ("p", object.encode().unwrap()),
    ] {
        let names: Vec<_> = fs::read_dir(store.join(dir))
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        assert_eq!(names.len(), 1, "{dir}");
        assert_eq!(
            names[0].file_name().into_string().unwrap(),
            hex(&receipt_id.0)
        );
        let bytes = fs::read(names[0].path()).unwrap();
        let expiry = NOW - NOW % 3_600 + 3_600 + 86_400;
        assert_eq!(&bytes[..8], expiry.to_be_bytes(), "{dir}");
        assert_eq!(&bytes[8..], value.as_slice(), "{dir}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = names[0].metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{dir}");
        }
    }
    let mut all = Vec::new();
    files(&store, &mut all);
    let header = Envelope::decode(&message).unwrap().header_bytes().to_vec();
    for (path, bytes) in &all {
        for needle in [
            &id.0[..],
            id.to_base32().as_bytes(),
            hex(&id.0).as_bytes(),
            &header[..],
        ] {
            assert!(!found(path.as_bytes(), needle), "{path}");
            assert!(!found(bytes, needle), "{path} holds the message");
        }
    }
    for dir in ["m", "i", "u"] {
        assert_eq!(fs::read_dir(store.join(dir)).unwrap().count(), 0, "{dir}");
    }

    // The log: endpoint names, statuses and codes only; never a token or
    // a receipt id in any form.
    // Two start lines and six request lines, the last maybe still on its
    // way when the last response arrived.
    let output = server.output_lines(2 + 6);
    let log: Vec<&str> = output.lines().skip(2).collect();
    assert_eq!(
        log,
        [
            "2026-12-10T10:00:00Z receipts 404 not-found",
            "2026-12-10T10:00:00Z messages 204",
            "2026-12-10T10:00:00Z receipts 200",
            "2026-12-10T10:00:00Z replies 204",
            "2026-12-10T10:00:00Z ack 204",
            "2026-12-10T10:00:00Z receipts 200",
        ]
    );
    for needle in [
        token.to_base32(),
        base32::encode(token.as_bytes()),
        hex(token.as_bytes()),
        receipt_id.to_base32(),
        hex(&receipt_id.0),
    ] {
        assert!(!output.contains(&needle), "the log holds {needle}");
    }
}

#[test]
fn no_receipts() {
    let scratch = Scratch::new("no-receipts");
    let store = scratch.path("store");
    let server = Server::start(
        &v1().join("http/descriptors/drop.cbor"),
        &store,
        &["--no-receipts", "--insecure-test-clock", &NOW.to_string()],
    );
    let token = secret().token().unwrap();
    let reply = send(
        server.port,
        &http::send_request(ADDR, &read_v1("reply/xwing/message.cbor")),
    );
    assert_eq!(reply.status, 204);
    let reply = send(server.port, &receipt_request(ADDR, &token));
    assert_eq!(read_receipt(reply.status, &reply.body), Ok(None));
    assert_eq!(fs::read_dir(store.join("t")).unwrap().count(), 0);
    let mut help = support::run_bin(&[std::ffi::OsStr::new("--help")]).1;
    help.retain(|c| c != '\n');
    assert!(help.contains("--no-receipts"));
}
