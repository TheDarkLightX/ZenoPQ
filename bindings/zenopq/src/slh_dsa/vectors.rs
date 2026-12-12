//! Exercise public APIs against imported FIPS 205 vectors.
use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn read(p: SlhDsaParam, suite: &str) -> String {
    let dir = PathBuf::from(
        std::env::var_os("PQ_VECTORS").expect("point PQ_VECTORS at imported SLH-DSA vectors"),
    );
    std::fs::read_to_string(dir.join(format!("{}_{}.vec", p.tag(), suite))).unwrap()
}

fn cases(source: &str) -> impl Iterator<Item = BTreeMap<&str, &str>> {
    source
        .trim()
        .split("\n\n")
        .filter(|case| case.starts_with("tgId="))
        .map(|case| {
            case.lines()
                .map(|line| line.split_once('=').unwrap())
                .collect()
        })
}

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "requires imported PQ_VECTORS"]
fn acvp_keygen() {
    for p in SlhDsaParam::ALL {
        let mut count = 0;
        for case in cases(&read(p, "keygen")) {
            let (pk, sk) = p
                .keygen_internal(
                    &bytes(case["skSeed"]),
                    &bytes(case["skPrf"]),
                    &bytes(case["pkSeed"]),
                )
                .unwrap();
            assert!(
                pk == bytes(case["pk"]) && sk.as_bytes() == bytes(case["sk"]),
                "{p} tcId {}",
                case["tcId"]
            );
            count += 1;
        }
        assert_eq!(count, 10);
        eprintln!("{p} matched {count} keygen cases");
    }
}

#[test]
#[ignore = "requires imported PQ_VECTORS"]
fn acvp_sigver() {
    for p in SlhDsaParam::ALL {
        let mut count = 0;
        for case in cases(&read(p, "sigver")) {
            let pk = bytes(case["pk"]);
            let msg = bytes(case["message"]);
            let sig = bytes(case["signature"]);
            let valid = match (case["interface"], case["preHash"]) {
                ("internal", "none") => p.verify_internal(&pk, &msg, &sig),
                ("external", "pure") => p.verify(&pk, &msg, &bytes(case["context"]), &sig),
                ("external", "preHash") => p.verify_prehash(
                    &pk,
                    &msg,
                    &bytes(case["context"]),
                    case["hashAlg"].parse().unwrap(),
                    &sig,
                ),
                _ => panic!("unrecognized vector mode"),
            };
            assert_eq!(
                valid,
                case["testPassed"] == "1",
                "{p} tcId {}",
                case["tcId"]
            );
            count += 1;
        }
        assert_eq!(count, 42);
        eprintln!("{p} matched {count} verification cases");
    }
}

fn sign_vectors(p: SlhDsaParam) {
    let mut count = 0;
    for case in cases(&read(p, "siggen")) {
        let sk = bytes(case["sk"]);
        let msg = bytes(case["message"]);
        let expected = bytes(case["signature"]);
        let additional = bytes(case["addrnd"]);
        let rnd = match case["deterministic"] {
            "0" => Randomness::Hedged(&additional),
            "1" => Randomness::Deterministic,
            _ => panic!("unrecognized randomness mode"),
        };
        let signature = match (case["interface"], case["preHash"]) {
            ("internal", "none") => p.sign_internal(&sk, &msg, rnd),
            ("external", "pure") => p.sign(&sk, &msg, &bytes(case["context"]), rnd),
            ("external", "preHash") => p.sign_prehash(
                &sk,
                &msg,
                &bytes(case["context"]),
                case["hashAlg"].parse().unwrap(),
                rnd,
            ),
            _ => panic!("unrecognized vector mode"),
        };
        assert!(
            signature.as_deref() == Ok(expected.as_slice()),
            "{p} tcId {}",
            case["tcId"]
        );
        count += 1;
    }
    assert_eq!(count, 52);
    eprintln!("{p} matched {count} signing cases");
}

macro_rules! signature_cases{
    ($($test:ident => $param:ident),*) => {$(
        #[test]
        #[ignore="long known-answer test, requires imported PQ_VECTORS"]
        fn $test(){sign_vectors(SlhDsaParam::$param);}
    )*};
}

signature_cases! {
    acvp_sha2_128f => Sha2_128f, acvp_shake_128f => Shake_128f,
    acvp_sha2_192f => Sha2_192f, acvp_shake_192f => Shake_192f,
    acvp_sha2_256f => Sha2_256f, acvp_shake_256f => Shake_256f,
    acvp_sha2_128s => Sha2_128s, acvp_shake_128s => Shake_128s,
    acvp_sha2_192s => Sha2_192s, acvp_shake_192s => Shake_192s,
    acvp_sha2_256s => Sha2_256s, acvp_shake_256s => Shake_256s
}

#[test]
fn validate_dimensions() {
    for (i, p) in SlhDsaParam::ALL.into_iter().enumerate() {
        let s = p.shape();
        let n = p.n();
        assert_eq!(s.digest_len(), [30, 34, 39, 42, 47, 49][i % 6]);
        assert_eq!(
            p.signature_len(),
            n * (1 + (1 + s.a) * s.k + (2 * n + 3 + s.h) * s.d)
        );
        let mut addr = s.address(&vec![0xff; s.digest_len()]);
        assert_eq!(addr.tree, u64::MAX >> (64 - s.h * (s.d - 1)));
        for _ in 1..s.d {
            assert_eq!(addr.pair, (1 << s.h) - 1);
            s.next(&mut addr);
        }
        assert_eq!(addr.tree, 0);
        assert_eq!(addr.pair, (1 << s.h) - 1);
    }
}

#[test]
fn reject_cross_mode_and_malformed_inputs() {
    let p = SlhDsaParam::Sha2_128f;
    let (pk, sk) = p.keygen_internal(&[5; 16], &[7; 16], &[9; 16]).unwrap();
    let sk = sk.as_bytes();
    let rnd = Randomness::Deterministic;
    let mut sig = p.sign_hardened(sk, b"", &[4; 255], rnd).unwrap();
    assert!(p.verify(&pk, b"", &[4; 255], &sig));
    assert!(!p.verify_internal(&pk, b"", &sig));
    assert!(!p.verify_prehash(&pk, b"", &[4; 255], PreHash::Sha2_256, &sig));
    assert!(!p.verify(&pk, b"", &[4; 256], &sig));
    assert!(!p.verify(&pk, b"", &[4; 255], &sig[..sig.len() - 1]));
    assert!(!p.verify(&pk[..31], b"", &[4; 255], &sig));
    sig[100] ^= 1;
    assert!(!p.verify(&pk, b"", &[4; 255], &sig));
    let mut bad = sk.to_vec();
    bad[63] ^= 1;
    assert_eq!(
        p.sign_hardened(&bad, b"", &[], rnd),
        Err(Error::FaultDetected)
    );
    assert_eq!(
        p.sign(sk, b"", &[0; 256], rnd),
        Err(Error::ContextTooLong(256))
    );
    assert!(matches!(
        p.sign(sk, b"", &[], Randomness::Hedged(&[0; 15])),
        Err(Error::InvalidLength { what: "addrnd", .. })
    ));
}

#[test]
fn metadata() {
    for (i, p) in SlhDsaParam::ALL.into_iter().enumerate() {
        assert_eq!(p as usize, i);
        assert_eq!(p.name().parse::<SlhDsaParam>().unwrap(), p);
        assert_eq!(p.tag().parse::<SlhDsaParam>().unwrap(), p);
    }
    for p in PreHash::ALL {
        assert_eq!(PreHash::from_id(p.id()), Some(p));
        assert_eq!(p.name().parse::<PreHash>().unwrap(), p);
    }
    assert_eq!(PreHash::from_id(0), None);
    assert_eq!(PreHash::from_id(13), None);
}
// Public NIST ACVP-Server sigGen examples at c719d09ba78c58c8a2083f0967c23fafb2e088bc.
// Keep a small independent known-answer test in default runs. Full-length
// byte equality for these and the other 622 vectors is exercised above.
#[test]
fn compact_known_answers() {
    use sha2::{Digest, Sha256};
    let p = SlhDsaParam::Sha2_128f;
    // tcId 117, deterministic internal message
    let key = bytes(concat!(
        "904752c006be939c4016f2fd2b077fd0c488a19eb3adca41aed312d2d2e5ab94",
        "44a2895fa0cd6b645353172800a6349419abe76aa1bf60de9de4fa77cdce56a5"
    ));
    let (_, sk) = p
        .keygen_internal(&key[..16], &key[16..32], &key[32..48])
        .unwrap();
    assert!(sk.as_bytes() == key);
    let sig = p
        .sign_internal(&key, &[0x4c], Randomness::Deterministic)
        .unwrap();
    assert_eq!(
        &Sha256::digest(sig)[..],
        bytes("758ffa2a7ac4e902f260f8ae27e2e77e04968e25b3b78eb7853cfd3ddfce6c26")
    );
    // tcId 371, hedged pure signature
    let p = SlhDsaParam::Shake_128f;
    let key = bytes(concat!(
        "d3214a2d821c161ca4313f906fe7c1c8d78ae447596bb52abd3bab5b524336f8",
        "e3044f10b8eb734a94940b1105e517c2227f73dc25da34cdd15fdf99b15342d9"
    ));
    let context = bytes("c0e807afa1ecc11b6416c0448b385cd8d3da4529861ce758519ef7a9");
    let extra = bytes("c6e77fc82f6985ebed9d3e88b1daad82");
    let sig = p
        .sign_hardened(&key, &[0x1b], &context, Randomness::Hedged(&extra))
        .unwrap();
    assert_eq!(
        &Sha256::digest(sig)[..],
        bytes("90085c1318b9d26875e6154301742f76e9a6ef00e3629d127bd7dc85ea995d90")
    );
}
