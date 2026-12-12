use super::ring::{Q, inverse};
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

type Record<'a> = BTreeMap<&'a str, &'a str>;

fn bytes(s: &str) -> Vec<u8> {
    fn nibble(x: u8) -> u8 {
        match x {
            b'0'..=b'9' => x - b'0',
            b'a'..=b'f' => x - b'a' + 10,
            _ => panic!("invalid vector encoding"),
        }
    }
    assert!(s.len().is_multiple_of(2));
    s.as_bytes()
        .chunks_exact(2)
        .map(|b| nibble(b[0]) << 4 | nibble(b[1]))
        .collect()
}

fn cases(p: MlDsaParam, operation: &str, n: usize, mut check: impl FnMut(&Record<'_>)) {
    let set = &p.name()[7..];
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors")
        .join(format!("mldsa{set}_{operation}.vec"));
    let input = std::fs::read_to_string(file).expect("checked-in ML-DSA ACVP file");
    let mut count = 0;
    let mut v = BTreeMap::new();
    for line in input.lines().chain([""]) {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !v.is_empty() {
                check(&v);
                count += 1;
                v.clear();
            }
        } else {
            let (field, value) = line.split_once('=').unwrap();
            assert!(v.insert(field, value).is_none());
        }
    }
    assert_eq!(count, n);
}

#[test]
fn all_75_acvp_keygen() {
    for p in MlDsaParam::ALL {
        cases(p, "keygen", 25, |v| {
            let (pk, sk) = p.keygen_internal(&bytes(v["seed"])).unwrap();
            assert_eq!(pk, bytes(v["pk"]), "{} test {}", p.name(), v["tcId"]);
            assert!(
                sk.as_bytes() == bytes(v["sk"]),
                "{} test {}",
                p.name(),
                v["tcId"]
            );
            assert_eq!(
                p.prepare_secret_key(sk.as_bytes()).unwrap().public_key(),
                &p.prepare_public_key(&pk).unwrap()
            );
        });
    }
}

#[test]
fn all_270_acvp_siggen() {
    for p in MlDsaParam::ALL {
        let mut modes = [0; 6];
        cases(p, "siggen", 90, |v| {
            let sk = bytes(v["sk"]);
            let raw = bytes(v["rnd"]);
            let rnd = match v["deterministic"] {
                "0" => Randomness::Hedged(&raw),
                "1" => {
                    assert_eq!(raw, [0; 32]);
                    Randomness::Deterministic
                }
                _ => panic!("unknown randomness mode"),
            };
            let prepared = p.prepare_secret_key(&sk).unwrap();
            let (mode, plain, cached) = match (v["interface"], v["externalMu"]) {
                ("external", "0") => {
                    let (msg, ctx) = (bytes(v["message"]), bytes(v["context"]));
                    (
                        0,
                        p.sign(&sk, &msg, &ctx, rnd),
                        prepared.sign(&msg, &ctx, rnd),
                    )
                }
                ("internal", "0") => {
                    let msg = bytes(v["message"]);
                    (
                        1,
                        p.sign_internal(&sk, &msg, rnd),
                        prepared.sign_internal(&msg, rnd),
                    )
                }
                ("internal", "1") => {
                    let mu = bytes(v["mu"]);
                    (2, p.sign_mu(&sk, &mu, rnd), prepared.sign_mu(&mu, rnd))
                }
                _ => panic!("unexpected ML-DSA mode"),
            };
            modes[2 * mode + usize::from(v["deterministic"] == "1")] += 1;
            let sig = plain.unwrap();
            assert!(
                sig == bytes(v["signature"]),
                "{} test {}",
                p.name(),
                v["tcId"]
            );
            assert!(cached.unwrap() == sig);
        });
        assert_eq!(modes, [15; 6]);
    }
}

#[test]
fn all_135_acvp_sigver() {
    for p in MlDsaParam::ALL {
        let mut valid = 0;
        cases(p, "sigver", 45, |v| {
            let (pk, sig) = (bytes(v["pk"]), bytes(v["signature"]));
            let prepared = p.prepare_public_key(&pk).unwrap();
            let (plain, cached) = match (v["interface"], v["externalMu"]) {
                ("external", "0") => {
                    let (msg, ctx) = (bytes(v["message"]), bytes(v["context"]));
                    (
                        p.verify(&pk, &msg, &ctx, &sig),
                        prepared.verify(&msg, &ctx, &sig),
                    )
                }
                ("internal", "0") => {
                    let msg = bytes(v["message"]);
                    (
                        p.verify_internal(&pk, &msg, &sig),
                        prepared.verify_internal(&msg, &sig),
                    )
                }
                ("internal", "1") => {
                    let mu = bytes(v["mu"]);
                    (p.verify_mu(&pk, &mu, &sig), prepared.verify_mu(&mu, &sig))
                }
                _ => panic!("unexpected ML-DSA mode"),
            };
            let ok = match v["testPassed"] {
                "1" => true,
                "0" => false,
                _ => panic!("invalid expected result"),
            };
            assert_eq!((plain, cached), (ok, ok), "{} test {}", p.name(), v["tcId"]);
            valid += usize::from(ok);
        });
        assert_eq!(valid, 9);
    }
}

#[test]
fn ntt_negacyclic_oracle() {
    let a: Poly = std::array::from_fn(|i| ((i * 37_011 + 983) % Q as usize) as i32);
    let b: Poly = std::array::from_fn(|i| ((i * 53_867 + 1) % Q as usize) as i32);
    let mut oracle = [0i64; N];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            let sign = if i + j >= N { -1 } else { 1 };
            oracle[(i + j) % N] += sign * i64::from(x) * i64::from(y);
        }
    }
    let mut ah = a;
    let mut bh = b;
    ntt(&mut ah);
    ntt(&mut bh);
    let actual = product(&ah, &bh);
    inverse(&mut ah);
    assert_eq!(a, ah);
    assert_eq!(*actual, oracle.map(|x| x.rem_euclid(i64::from(Q)) as i32));
}

#[test]
fn boundaries_and_domains() {
    let det = Randomness::Deterministic;
    for p in MlDsaParam::ALL {
        let (pk, sk) = p.keygen_internal(&[73; 32]).unwrap();
        let prepared = p.prepare_secret_key(&sk).unwrap();
        let public = p.prepare_public_key(&pk).unwrap();
        assert_eq!(public.param(), p);
        assert_eq!(prepared.param(), p);
        assert!(format!("{prepared:?}").contains("[REDACTED]"));
        assert_eq!(prepared.public_key(), &public);
        for len in [0, 1, 255] {
            let ctx = vec![22; len];
            let mut msg = vec![0, len as u8];
            msg.extend_from_slice(&ctx);
            let mu = repr(&[&public.tr, &msg]);
            let sig = prepared.sign(b"", &ctx, det).unwrap();
            assert!(public.verify(b"", &ctx, &sig));
            assert!(public.verify_internal(&msg, &sig));
            assert!(public.verify_mu(&*mu, &sig));
            assert!(!public.verify_internal(b"", &sig));
            assert_eq!(prepared.sign_internal(&msg, det).unwrap(), sig);
            assert_eq!(
                prepared
                    .sign_mu(&*mu, Randomness::Hedged(&[0; 32]))
                    .unwrap(),
                sig
            );
            let hedged = prepared
                .sign(b"", &ctx, Randomness::Hedged(&[1; 32]))
                .unwrap();
            assert!(public.verify(b"", &ctx, &hedged));
            assert_ne!(hedged, sig);
            assert!(!p.verify(&pk, b"x", &ctx, &sig));
            assert!(!p.verify(&pk, b"", &[9; 256], &sig));
            assert!(!p.verify(&pk[..pk.len() - 1], b"", &ctx, &sig));
            assert!(!p.verify(&pk, b"", &ctx, &sig[1..]));
            assert!(!prepared.public_key().verify_mu(&mu[..63], &sig));
            assert!(!p.verify_mu(&pk, &[0; 65], &sig));
            let mut different = sig.clone();
            different[0] ^= 1;
            assert!(!public.verify(b"", &ctx, &different));
        }
        assert_eq!(
            prepared.sign(&[], &[0; 256], det),
            Err(Error::ContextTooLong(256))
        );
        assert_eq!(
            p.sign(&sk, &[], &[0; 256], det),
            Err(Error::ContextTooLong(256))
        );
        for n in [0, 31, 33] {
            let b = vec![0; n];
            assert!(
                matches!(p.keygen_internal(&b),Err(Error::InvalidLength{what:"xi",expected:32,actual}) if actual==n)
            );
            assert_eq!(
                prepared.sign(&[], &[], Randomness::Hedged(&b)),
                Err(Error::InvalidLength {
                    what: "rnd",
                    expected: 32,
                    actual: n
                })
            );
        }
        for n in [0, 63, 65] {
            assert_eq!(
                p.sign_mu(&sk, &vec![0; n], det),
                Err(Error::InvalidLength {
                    what: "mu",
                    expected: 64,
                    actual: n
                })
            );
        }
        assert!(matches!(
            p.prepare_secret_key(&sk[1..]),
            Err(Error::InvalidLength {
                what: "secret key",
                ..
            })
        ));
        assert!(matches!(
            p.prepare_public_key(&pk[1..]),
            Err(Error::InvalidLength {
                what: "public key",
                ..
            })
        ));
        #[cfg(feature = "os-rng")]
        {
            let fresh = prepared.sign(b"msg", b"ctx", Randomness::Os).unwrap();
            assert!(public.verify(b"msg", b"ctx", &fresh));
        }
    }
}

#[test]
fn plain_and_prepared_refuse_inconsistent_keys() {
    for p in MlDsaParam::ALL {
        let (pk, sk) = p.keygen_internal(&[0; 32]).unwrap();
        for idx in [0, 64, 127, HEADER, sk.len() - 1] {
            let mut bad = Zeroizing::new(sk.as_bytes().to_vec());
            if idx == HEADER {
                bad[idx] = 255;
            } else {
                bad[idx] ^= 1;
            }
            assert!(matches!(p.prepare_secret_key(&bad), Err(Error::InvalidKey)));
            assert_eq!(
                p.sign(&bad, b"", b"", Randomness::Deterministic),
                Err(Error::InvalidKey)
            );
        }
        // Independent signing seed K has no consistency relation to the public key.
        let mut altered = Zeroizing::new(sk.as_bytes().to_vec());
        altered[32] ^= 1;
        let s = p.prepare_secret_key(&altered).unwrap();
        assert_eq!(s.public_key(), &p.prepare_public_key(&pk).unwrap());
        let sig = s.sign(b"test", b"", Randomness::Deterministic).unwrap();
        assert!(p.verify(&pk, b"test", b"", &sig));
    }
}

#[test]
fn hint_padding_order_and_cumulative_limits() {
    for p in MlDsaParam::ALL {
        let Params { k, omega, .. } = p.params();
        let mut bytes = vec![0; omega + k];
        assert!(decode_hints(&bytes, omega, k).is_some());
        bytes[omega - 1] = 1;
        assert!(decode_hints(&bytes, omega, k).is_none());
        bytes.fill(0);
        bytes[omega..].fill(2);
        bytes[0] = 2;
        for bad in [2, 1] {
            bytes[1] = bad;
            assert!(decode_hints(&bytes, omega, k).is_none());
        }
        bytes[1] = 3;
        assert!(decode_hints(&bytes, omega, k).is_some());
        bytes[omega + 1] = 1;
        assert!(decode_hints(&bytes, omega, k).is_none());
        bytes[omega] = omega as u8 + 1;
        assert!(decode_hints(&bytes, omega, k).is_none());
        bytes[omega..].fill(omega as u8);
        for (i, b) in bytes[..omega].iter_mut().enumerate() {
            *b = i as u8;
        }
        let rows = decode_hints(&bytes, omega, k).unwrap();
        let mut back = vec![0; omega + k];
        encode_hints(&mut back, omega, &rows);
        assert_eq!(back, bytes);
    }
}

#[test]
fn canonical_digit_boundaries() {
    for p in MlDsaParam::ALL.map(MlDsaParam::params) {
        let g = p.gamma2();
        let m = (Q - 1) / (2 * g);
        for high in 0..m {
            for delta in [-g, -g + 1, -1, 0, 1, g, g + 1] {
                let a = residue(2 * g * high + delta);
                let (hi, lo) = p.decompose(a);
                assert_eq!(residue(hi * 2 * g + lo), a);
                assert!((0..m).contains(&hi));
                assert!((-g..=g).contains(&lo) && (lo != -g || hi == 0));
                assert_eq!(p.use_hint(a, 0), hi);
                assert_eq!(
                    p.use_hint(a, 1),
                    (hi + if lo > 0 { 1 } else { -1 }).rem_euclid(m)
                );
            }
        }
        for x in [0, 4095, 4096, 4097, Q - 1] {
            let (hi, lo) = digits::power2(x as u32);
            assert_eq!(x, 8192 * hi + lo);
            assert!(lo > -4096 && lo <= 4096);
        }
    }
}

#[test]
fn coefficient_encoding_boundaries() {
    for (bits, offset) in [
        (3, 2),
        (4, 4),
        (6, 0),
        (4, 0),
        (10, 0),
        (13, 4096),
        (18, 131072),
        (20, 524288),
    ] {
        let values: Poly = std::array::from_fn(|i| {
            let v = [0, 1, (1 << bits) - 2, (1 << bits) - 1][i % 4];
            if offset == 0 { v } else { offset - v }
        });
        let mut bytes = vec![0; 32 * bits];
        pack(&mut bytes, &values, bits, offset);
        let mut out = [0; N];
        unpack(&mut out, &bytes, bits, offset);
        assert_eq!(out, values);
    }
}
