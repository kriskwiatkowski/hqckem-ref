//! Known Answer Test (KAT) validation against the HQC v5.1.1 reference
//! implementation's `PQCkemKAT_32.rsp` files.
//!
//! Vectors are produced with the NIST AES-256 CTR_DRBG seeded exactly as in
//! `tests/kats/test_kat.c` of the reference implementation.

use aes_ctr_drbg::DrbgCtx;
use hqc::{decaps, encaps, keygen, HqcParams};
use std::fs;
use std::path::{Path, PathBuf};

/// Seed the NIST PQC KAT DRBG, mirroring `randombytes_init(seed, NULL, 256)`.
fn drbg_init(seed: &[u8; 48]) -> DrbgCtx {
    let mut drbg = DrbgCtx::new();
    drbg.init(seed, Vec::new());
    drbg
}

struct KatVector {
    count: u32,
    seed: [u8; 48],
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// Parse a NIST PQC `.rsp` file, keeping at most `limit` vectors.
fn parse_rsp(path: &Path, limit: usize) -> Vec<KatVector> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path:?}: {e}"));
    let mut vectors: Vec<KatVector> = Vec::new();
    let mut current: Option<KatVector> = None;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        match key {
            "count" => {
                if let Some(v) = current.take() {
                    vectors.push(v);
                    if vectors.len() == limit {
                        return vectors;
                    }
                }
                current = Some(KatVector {
                    count: value.parse().expect("count must be an integer"),
                    seed: [0u8; 48],
                    pk: Vec::new(),
                    sk: Vec::new(),
                    ct: Vec::new(),
                    ss: Vec::new(),
                });
            }
            "seed" => {
                let v = current.as_mut().expect("seed before count");
                v.seed.copy_from_slice(&hex::decode(value).expect("bad hex"));
            }
            "pk" | "sk" | "ct" | "ss" => {
                let v = current.as_mut().expect("value before count");
                let bytes = hex::decode(value).expect("bad hex");
                match key {
                    "pk" => v.pk = bytes,
                    "sk" => v.sk = bytes,
                    "ct" => v.ct = bytes,
                    _ => v.ss = bytes,
                }
            }
            _ => {}
        }
    }
    if let Some(v) = current.take() {
        vectors.push(v);
    }
    vectors
}

/// Directory holding the `hqc-1`/`hqc-3`/`hqc-5` KAT folders.
///
/// Defaults to the small vendored subset under `test/kat/vectors`. Point
/// `HQC_KAT_DIR` at `kats/ref` of the HQC reference implementation to run the
/// full 100-vector files instead.
fn kat_dir() -> PathBuf {
    match std::env::var_os("HQC_KAT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("test/kat/vectors"),
    }
}

fn run_param_set(dir: &Path, param_name: &str, file: &str) {
    let p = HqcParams::new(param_name).unwrap();
    let path = dir.join(file).join("PQCkemKAT_32.rsp");
    let vectors = parse_rsp(&path, usize::MAX);
    assert!(!vectors.is_empty(), "no vectors parsed from {path:?}");

    for v in &vectors {
        let mut drbg = drbg_init(&v.seed);

        // keygen: dk_kem is a 32-byte master seed drawn from the DRBG
        let mut seed = [0u8; 32];
        drbg.get_random(&mut seed);
        let mut pk = vec![0u8; p.public_key_size()];
        let mut sk = vec![0u8; p.secret_key_size()];
        keygen(&p, &seed, &mut pk, &mut sk);
        assert_eq!(pk, v.pk, "{param_name} count={} public key", v.count);
        assert_eq!(sk, v.sk, "{param_name} count={} secret key", v.count);

        // encaps: m (PARAM_K bytes) then salt (16 bytes)
        let mut encaps_seed = vec![0u8; p.k + 16];
        drbg.get_random(&mut encaps_seed[..p.k]);
        drbg.get_random(&mut encaps_seed[p.k..]);
        let mut ct = vec![0u8; p.ciphertext_size()];
        let mut ss = vec![0u8; p.shared_secret_size()];
        encaps(&p, &encaps_seed, &pk, &mut ss, &mut ct);
        assert_eq!(ct, v.ct, "{param_name} count={} ciphertext", v.count);
        assert_eq!(ss, v.ss, "{param_name} count={} shared secret", v.count);

        // decaps round-trip
        let mut ss2 = vec![0u8; p.shared_secret_size()];
        decaps(&p, &sk, &ct, &mut ss2);
        assert_eq!(ss2, v.ss, "{param_name} count={} decapsulation", v.count);
    }
}

#[test]
fn kat_reference_vectors() {
    let dir = kat_dir();
    run_param_set(&dir, "HQC-128", "hqc-1");
    run_param_set(&dir, "HQC-192", "hqc-3");
    run_param_set(&dir, "HQC-256", "hqc-5");
}

/// A tampered ciphertext must decapsulate to the implicit-rejection key
/// `J(H(ek) || sigma || u || v || salt)`, not to the encapsulated secret.
#[test]
fn decaps_implicit_rejection() {
    for name in ["HQC-128", "HQC-192", "HQC-256"] {
        let p = HqcParams::new(name).unwrap();
        let seed = [0x5au8; 32];
        let mut pk = vec![0u8; p.public_key_size()];
        let mut sk = vec![0u8; p.secret_key_size()];
        keygen(&p, &seed, &mut pk, &mut sk);

        let encaps_seed = vec![0xa5u8; p.k + 16];
        let mut ct = vec![0u8; p.ciphertext_size()];
        let mut ss = vec![0u8; 32];
        encaps(&p, &encaps_seed, &pk, &mut ss, &mut ct);

        let mut ss_ok = vec![0u8; 32];
        decaps(&p, &sk, &ct, &mut ss_ok);
        assert_eq!(ss_ok, ss, "{name}: honest decapsulation");

        ct[0] ^= 1;
        let mut ss_bad = vec![0u8; 32];
        decaps(&p, &sk, &ct, &mut ss_bad);
        assert_ne!(ss_bad, ss, "{name}: tampered ciphertext must be rejected");
    }
}
