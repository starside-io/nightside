// Seal-only entry point: the sender side of each suite, exported to JS.
#[unsafe(no_mangle)]
pub extern "C" fn seal(pk: *const u8, seed: *const u8, out: *mut u8) -> u32 {
    let pk = unsafe { core::slice::from_raw_parts(pk, 1600) };
    let seed = unsafe { core::slice::from_raw_parts(seed, 96) };
    let out = unsafe { core::slice::from_raw_parts_mut(out, 20000) };
    let mut x = [0u8; 32]; x.copy_from_slice(&pk[..32]);
    let mut e = [0u8; 32]; e.copy_from_slice(&seed[..32]);
    let es = x25519_dalek::StaticSecret::from(e);
    let ss = es.diffie_hellman(&x25519_dalek::PublicKey::from(x));
    out[..32].copy_from_slice(ss.as_bytes());
    let mut r = [0u8; 32]; r.copy_from_slice(&seed[32..64]);
    #[cfg(feature = "xwing")]
    {
        let k = libcrux_ml_kem::mlkem768::MlKem768PublicKey::try_from(&pk[32..32 + 1184]).unwrap();
        let (ct, s) = libcrux_ml_kem::mlkem768::encapsulate(&k, r);
        out[32..64].copy_from_slice(&s); out[64..64 + 1088].copy_from_slice(ct.as_slice());
    }
    #[cfg(not(feature = "xwing"))]
    {
        let k = libcrux_ml_kem::mlkem1024::MlKem1024PublicKey::try_from(&pk[32..1600]).unwrap();
        let (ct, s) = libcrux_ml_kem::mlkem1024::encapsulate(&k, r);
        out[32..64].copy_from_slice(&s); out[64..64 + 1568].copy_from_slice(ct.as_slice());
    }
    #[cfg(feature = "frodo")]
    {
        let a = frodo_kem_rs::Algorithm::FrodoKem976Shake;
        if let Ok((pk2, _)) = a.generate_keypair_from_seed(&seed[..a.params().key_seed_length.min(96)]) {
            if let Ok((ct, _)) = a.encapsulate(&pk2, &seed[..24], &seed[24..56]) { out[2000..2000 + ct.value().len()].copy_from_slice(ct.value()); }
        }
    }
    1
}
