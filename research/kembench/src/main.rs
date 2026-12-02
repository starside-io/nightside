use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use frodo_kem_rs::Algorithm as Frodo;
use libcrux_ml_kem::{mlkem1024, mlkem768};
use serde::{Deserialize, Serialize};
use std::time::Instant;

fn rnd<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).unwrap();
    b
}
fn rndv(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).unwrap();
    b
}

/// Time a closure: average microseconds over `n` runs.
fn time<F: FnMut()>(n: u32, mut f: F) -> f64 {
    for _ in 0..(n / 10).max(1) {
        f();
    }
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    t.elapsed().as_secs_f64() * 1e6 / n as f64
}

struct Row {
    suite: &'static str,
    pk: usize,
    enc: usize,
    keygen: f64,
    encap: f64,
    decap: f64,
}

// Each part of a hybrid, measured on its own. A hybrid's cost is the sum.
fn x25519() -> (usize, usize, f64, f64, f64) {
    let sk = x25519_dalek::StaticSecret::from(rnd::<32>());
    let pk = x25519_dalek::PublicKey::from(&sk);
    let kg = time(2000, || {
        let s = x25519_dalek::StaticSecret::from(rnd::<32>());
        std::hint::black_box(x25519_dalek::PublicKey::from(&s));
    });
    // encap = ephemeral keygen + DH
    let en = time(2000, || {
        let e = x25519_dalek::StaticSecret::from(rnd::<32>());
        let epk = x25519_dalek::PublicKey::from(&e);
        std::hint::black_box((epk, e.diffie_hellman(&pk)));
    });
    let epk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(rnd::<32>()));
    let de = time(2000, || {
        std::hint::black_box(sk.diffie_hellman(&epk));
    });
    (32, 32, kg, en, de)
}

fn p384() -> (usize, usize, f64, f64, f64) {
    use p384::{ecdh::diffie_hellman, SecretKey};
    let new = || loop {
        if let Ok(k) = SecretKey::from_slice(&rnd::<48>()) {
            return k;
        }
    };
    let sk = new();
    let pk = sk.public_key();
    let pk_len = 97; // uncompressed SEC1 point, as HPKE encodes P-384
    let kg = time(300, || {
        std::hint::black_box(new().public_key());
    });
    let en = time(300, || {
        let e = new();
        std::hint::black_box((e.public_key(), diffie_hellman(e.to_nonzero_scalar(), pk.as_affine())));
    });
    let epk = new().public_key();
    let de = time(300, || {
        std::hint::black_box(diffie_hellman(sk.to_nonzero_scalar(), epk.as_affine()));
    });
    (pk_len, pk_len, kg, en, de)
}

fn mlkem768_m() -> (usize, usize, f64, f64, f64) {
    let kp = mlkem768::generate_key_pair(rnd::<64>());
    let (ct, _) = mlkem768::encapsulate(kp.public_key(), rnd::<32>());
    let kg = time(2000, || {
        std::hint::black_box(mlkem768::generate_key_pair(rnd::<64>()));
    });
    let en = time(2000, || {
        std::hint::black_box(mlkem768::encapsulate(kp.public_key(), rnd::<32>()));
    });
    let de = time(2000, || {
        std::hint::black_box(mlkem768::decapsulate(kp.private_key(), &ct));
    });
    (kp.public_key().as_slice().len(), ct.as_slice().len(), kg, en, de)
}

fn mlkem1024_m() -> (usize, usize, f64, f64, f64) {
    let kp = mlkem1024::generate_key_pair(rnd::<64>());
    let (ct, _) = mlkem1024::encapsulate(kp.public_key(), rnd::<32>());
    let kg = time(2000, || {
        std::hint::black_box(mlkem1024::generate_key_pair(rnd::<64>()));
    });
    let en = time(2000, || {
        std::hint::black_box(mlkem1024::encapsulate(kp.public_key(), rnd::<32>()));
    });
    let de = time(2000, || {
        std::hint::black_box(mlkem1024::decapsulate(kp.private_key(), &ct));
    });
    (kp.public_key().as_slice().len(), ct.as_slice().len(), kg, en, de)
}

fn frodo976() -> (usize, usize, f64, f64, f64) {
    let a = Frodo::FrodoKem976Shake;
    let p = a.params();
    let (pk, sk) = a.generate_keypair_from_seed(rndv(p.key_seed_length)).unwrap();
    let (ct, _) = a.encapsulate(&pk, rndv(p.message_length), rndv(p.salt_length)).unwrap();
    let kg = time(30, || {
        std::hint::black_box(a.generate_keypair_from_seed(rndv(p.key_seed_length)).unwrap());
    });
    let en = time(30, || {
        std::hint::black_box(a.encapsulate(&pk, rndv(p.message_length), rndv(p.salt_length)).unwrap());
    });
    let de = time(30, || {
        std::hint::black_box(a.decapsulate(&sk, &ct).unwrap());
    });
    (pk.value().len(), ct.value().len(), kg, en, de)
}

fn sum(suite: &'static str, parts: &[(usize, usize, f64, f64, f64)]) -> Row {
    Row {
        suite,
        pk: parts.iter().map(|p| p.0).sum(),
        enc: parts.iter().map(|p| p.1).sum(),
        keygen: parts.iter().map(|p| p.2).sum(),
        encap: parts.iter().map(|p| p.3).sum(),
        decap: parts.iter().map(|p| p.4).sum(),
    }
}

// ---------------- header encodings ----------------

#[derive(Serialize, Deserialize)]
struct RecipientBin {
    kid: String,
    #[serde(with = "serde_bytes")]
    enc: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wrapped: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct HeaderBin {
    v: u8,
    #[serde(with = "serde_bytes")]
    id: Vec<u8>,
    suite: String,
    profile: String,
    parts: Vec<u64>,
    recipients: Vec<RecipientBin>,
    pow: u64,
}
#[derive(Serialize, Deserialize)]
struct RecipientTxt {
    kid: String,
    enc: String,
    wrapped: String,
}
#[derive(Serialize, Deserialize)]
struct HeaderTxt {
    v: u8,
    id: String,
    suite: String,
    profile: String,
    parts: Vec<u64>,
    recipients: Vec<RecipientTxt>,
    pow: u64,
}

fn header(enc_len: usize, n_rcpt: usize, n_parts: usize) -> HeaderBin {
    HeaderBin {
        v: 1,
        id: rndv(16),
        suite: "x25519-mlkem1024".into(),
        profile: "tip".into(),
        parts: (0..n_parts).map(|i| 1u64 << (16 + (i % 8))).collect(),
        recipients: (0..n_rcpt)
            .map(|i| RecipientBin {
                kid: ["desk", "editor", "backup"][i % 3].into(),
                enc: rndv(enc_len),
                wrapped: rndv(48), // 32-byte content key + 16-byte tag
            })
            .collect(),
        pow: 123_456_789,
    }
}
fn to_txt(h: &HeaderBin) -> HeaderTxt {
    HeaderTxt {
        v: h.v,
        id: B64.encode(&h.id),
        suite: h.suite.clone(),
        profile: h.profile.clone(),
        parts: h.parts.clone(),
        recipients: h
            .recipients
            .iter()
            .map(|r| RecipientTxt { kid: r.kid.clone(), enc: B64.encode(&r.enc), wrapped: B64.encode(&r.wrapped) })
            .collect(),
        pow: h.pow,
    }
}

fn encodings(enc_len: usize, n_rcpt: usize, n_parts: usize) {
    let h = header(enc_len, n_rcpt, n_parts);
    let t = to_txt(&h);
    let raw: usize = 16 + h.recipients.iter().map(|r| r.enc.len() + r.wrapped.len()).sum::<usize>();
    let json = serde_json::to_vec(&t).unwrap();
    let yaml = serde_yaml::to_string(&t).unwrap().into_bytes();
    let mut cbor = Vec::new();
    ciborium::into_writer(&h, &mut cbor).unwrap();
    let mp = rmp_serde::to_vec(&h).unwrap();
    let pc = postcard::to_allocvec(&h).unwrap();
    let n = 3000;
    let dj = time(n, || {
        let x: HeaderTxt = serde_json::from_slice(&json).unwrap();
        // decoding JSON also means decoding the base64 fields
        for r in &x.recipients {
            std::hint::black_box(B64.decode(&r.enc).unwrap());
        }
    });
    let dy = time(n / 10, || {
        let x: HeaderTxt = serde_yaml::from_slice(&yaml).unwrap();
        for r in &x.recipients {
            std::hint::black_box(B64.decode(&r.enc).unwrap());
        }
    });
    let dc = time(n, || {
        std::hint::black_box(ciborium::from_reader::<HeaderBin, _>(&cbor[..]).unwrap());
    });
    let dm = time(n, || {
        std::hint::black_box(rmp_serde::from_slice::<HeaderBin>(&mp).unwrap());
    });
    let dp = time(n, || {
        std::hint::black_box(postcard::from_bytes::<HeaderBin>(&pc).unwrap());
    });
    println!(
        "| {} recipients, {} parts | {} | {} ({:.1} us) | {} ({:.1} us) | {} ({:.1} us) | {} ({:.1} us) | {} ({:.1} us) |",
        n_rcpt, n_parts, raw, json.len(), dj, yaml.len(), dy, cbor.len(), dc, mp.len(), dm, pc.len(), dp
    );
}

fn main() {
    let x = x25519();
    let p = p384();
    let m7 = mlkem768_m();
    let m10 = mlkem1024_m();
    let f = frodo976();
    let rows = [
        sum("X25519 alone (not post-quantum)", &[x]),
        sum("X-Wing: X25519 + ML-KEM-768", &[x, m7]),
        sum("X25519 + ML-KEM-1024", &[x, m10]),
        sum("P-384 + ML-KEM-1024", &[p, m10]),
        sum("X25519 + FrodoKEM-976", &[x, f]),
        sum("X25519 + ML-KEM-1024 + FrodoKEM-976", &[x, m10, f]),
    ];
    println!("| Suite | Public key (B) | Per recipient in header (B) | Keygen (us) | Seal per recipient (us) | Open (us) |");
    println!("|---|---|---|---|---|---|");
    for r in &rows {
        println!(
            "| {} | {} | {} | {:.1} | {:.1} | {:.1} |",
            r.suite, r.pk, r.enc + 48, r.keygen, r.encap, r.decap
        );
    }

    println!("\nHeader encodings, X25519 + ML-KEM-1024 (enc {} B). Size in bytes, decode time:", x.1 + m10.1);
    println!("| Header | raw binary fields | JSON + base64 | YAML + base64 | CBOR | MessagePack | postcard |");
    println!("|---|---|---|---|---|---|---|");
    for (r, parts) in [(1, 1), (1, 10), (3, 10), (3, 200)] {
        encodings(x.1 + m10.1, r, parts);
    }

    // Multi-part overhead: the KEM runs once per recipient per message, never per part or chunk.
    println!("\nMulti-part overhead (1 MiB chunks, 16-byte AEAD tag per chunk, nonces derived):");
    for (name, size) in [("10 KiB note", 10u64 << 10), ("25 MiB photo set", 25 << 20), ("2 GiB video", 2 << 30)] {
        let chunks = size.div_ceil(1 << 20);
        let tags = chunks * 16;
        println!("  {:<18} {:>5} chunks, {:>6} B of tags ({:.4}% overhead)", name, chunks, tags, tags as f64 * 100.0 / size as f64);
    }
}
