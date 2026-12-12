use super::*;
use std::collections::BTreeMap;

fn hex(data: &str) -> Vec<u8> {
    assert_eq!(data.len() % 2, 0);
    (0..data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn all_ml_kem_acvp_cases() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors");
    for (p, suffix) in [
        (MlKemParam::MlKem768, "768"),
        (MlKemParam::MlKem1024, "1024"),
    ] {
        let mut counts = [0usize; 5];
        for opname in ["keygen", "encapdecap"] {
            let file = root.join(format!("mlkem{suffix}_{opname}.vec"));
            let text = std::fs::read_to_string(file).unwrap().replace("\r\n", "\n");
            for stanza in text.split("\n\n") {
                let case: BTreeMap<_, _> = stanza
                    .lines()
                    .filter(|line| !line.starts_with('#'))
                    .filter_map(|line| line.split_once('='))
                    .collect();
                if case.is_empty() {
                    continue;
                }
                let id = case["tcId"];
                let field = |name: &str| hex(case[name]);
                match case.get("function").copied().unwrap_or(opname) {
                    "keygen" => {
                        let (ek, dk) = p.keygen_internal(&field("d"), &field("z")).unwrap();
                        assert_eq!(ek, field("ek"), "tcId {id}");
                        assert_eq!(dk.as_bytes(), field("dk"), "tcId {id}");
                        assert_eq!(
                            p.prepare_decaps_key(&dk).unwrap().encaps_key(),
                            &p.prepare_encaps_key(&ek).unwrap()
                        );
                        counts[0] += 1;
                    }
                    "encapsulation" => {
                        let (ek, m) = (field("ek"), field("m"));
                        let (ct, ss) = p.encaps_internal(&ek, &m).unwrap();
                        assert_eq!(ct, field("c"), "tcId {id}");
                        assert_eq!(ss.as_bytes(), field("k"), "tcId {id}");
                        let cached = p.prepare_encaps_key(&ek).unwrap();
                        assert_eq!(cached.encaps_internal(&m).unwrap(), (ct, ss), "tcId {id}");
                        counts[1] += 1;
                    }
                    "decapsulation" => {
                        let (dk, ct) = (field("dk"), field("c"));
                        let ss = p.decaps(&dk, &ct).unwrap();
                        assert_eq!(ss.as_bytes(), field("k"), "tcId {id}");
                        let cached = p.prepare_decaps_key(&dk).unwrap();
                        assert_eq!(cached.decaps(&ct).unwrap(), ss, "tcId {id}");
                        counts[2] += 1;
                    }
                    "encapsulationKeyCheck" => {
                        let ek = field("ek");
                        assert_eq!(
                            p.check_encaps_key(&ek),
                            case["testPassed"] == "1",
                            "tcId {id}"
                        );
                        assert_eq!(
                            p.prepare_encaps_key(&ek).is_ok(),
                            case["testPassed"] == "1",
                            "tcId {id}"
                        );
                        counts[3] += 1;
                    }
                    "decapsulationKeyCheck" => {
                        let dk = field("dk");
                        assert_eq!(
                            p.check_decaps_key(&dk),
                            case["testPassed"] == "1",
                            "tcId {id}"
                        );
                        counts[4] += 1;
                    }
                    other => panic!("unexpected vector type {other}"),
                }
            }
        }
        assert_eq!(counts, [25, 25, 10, 10, 10]);
    }
}

#[cfg(feature = "os-rng")]
#[test]
fn os_randomness_and_prepared_reuse() {
    for p in MlKemParam::ALL {
        let (ek, dk) = p.keygen().unwrap();
        let sender = p.prepare_encaps_key(&ek).unwrap();
        let recipient = p.prepare_decaps_key(&dk).unwrap();
        assert_eq!(sender.param(), p);
        assert_eq!(recipient.param(), p);
        assert_eq!(recipient.encaps_key(), &sender);
        assert_eq!(
            format!("{recipient:?}"),
            format!("PreparedDecapsKey({}, [REDACTED])", p.name())
        );
        for (ct, ss) in [
            sender.encaps().unwrap(),
            p.encaps(&ek).unwrap(),
            sender.encaps_internal(&[99; 32]).unwrap(),
        ] {
            assert_eq!(ss.as_bytes().len(), SHARED_SECRET_LEN);
            assert_eq!(recipient.decaps(&ct).unwrap(), ss);
            assert_eq!(p.decaps(&dk, &ct).unwrap(), ss);
        }
    }
}

#[test]
fn implicit_rejection_uses_all_ciphertext_bytes_and_the_private_suffix() {
    for p in MlKemParam::ALL {
        let (ek, dk) = p.keygen_internal(&[11; 32], &[22; 32]).unwrap();
        let recipient = p.prepare_decaps_key(&dk).unwrap();
        let (ct, ss) = p.encaps_internal(&ek, &[33; 32]).unwrap();
        for ix in [0, ct.len() / 2, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[ix] ^= 1;
            let mut expected = [0; 32];
            shake256(&[&[22; 32], &bad]).read(&mut expected);
            assert_ne!(expected, ss.as_bytes());
            assert_eq!(recipient.decaps(&bad).unwrap().as_bytes(), expected);
            assert_eq!(p.decaps(&dk, &bad).unwrap().as_bytes(), expected);
        }
        assert_eq!(recipient.decaps(&ct).unwrap(), ss);
    }
}

#[test]
fn ordinary_and_prepared_key_check_boundaries() {
    for p in MlKemParam::ALL {
        let mut ek = vec![0; p.encaps_key_len()];
        for i in [0, PACKED * p.rank() - 3] {
            for x in [3328u32, 3329, 4095] {
                for shift in [0, 12] {
                    ek[i..i + 3].copy_from_slice(&(x << shift).to_le_bytes()[..3]);
                    assert_eq!(p.check_encaps_key(&ek), x < Q);
                    assert_eq!(p.prepare_encaps_key(&ek).is_ok(), x < Q);
                }
            }
            ek[i..i + 3].fill(0);
        }
        let (ek, dk) = p.keygen_internal(&[1; 32], &[2; 32]).unwrap();
        let (ct, _) = p.encaps_internal(&ek, &[3; 32]).unwrap();
        let mut altered = dk.to_vec();
        let h = altered.len() - 64;
        altered[h] ^= 1;
        assert!(!p.check_decaps_key(&altered));
        assert_eq!(p.decaps(&altered, &ct), Err(Error::InvalidKey));
        assert!(matches!(
            p.prepare_decaps_key(&altered),
            Err(Error::InvalidKey)
        ));
        // A matching embedded hash alone is sufficient for ordinary §7.3
        // validation. The upstream prepared path also checks §7.2.
        let start = p.rank() * PACKED;
        altered[start..start + 3].fill(0xff);
        let digest = sha3_256(&[&altered[start..h]]);
        altered[h..h + 32].copy_from_slice(&digest);
        assert!(p.check_decaps_key(&altered));
        assert!(p.decaps(&altered, &ct).is_ok());
        assert!(matches!(
            p.prepare_decaps_key(&altered),
            Err(Error::InvalidKey)
        ));
    }
}

#[test]
fn exact_lengths_and_error_precedence() {
    for p in MlKemParam::ALL {
        let (ek, dk) = p.keygen_internal(&[1; 32], &[2; 32]).unwrap();
        let sender = p.prepare_encaps_key(&ek).unwrap();
        let receiver = p.prepare_decaps_key(&dk).unwrap();
        let ct_len = p.ciphertext_len();
        for delta in [-1isize, 1] {
            let wrong = |n: usize| vec![0; n.checked_add_signed(delta).unwrap()];
            let err = |what, expected: usize| Error::InvalidLength {
                what,
                expected,
                actual: expected.checked_add_signed(delta).unwrap(),
            };
            let short = wrong(32);
            assert_eq!(p.keygen_internal(&short, &short), Err(err("d", 32)));
            assert_eq!(p.keygen_internal(&[0; 32], &short), Err(err("z", 32)));
            assert_eq!(sender.encaps_internal(&short), Err(err("m", 32)));
            assert_eq!(
                p.encaps_internal(&vec![255; ek.len()], &short),
                Err(err("m", 32))
            );
            assert_eq!(
                p.encaps_internal(&wrong(ek.len()), &short),
                Err(err("encapsulation key", ek.len()))
            );
            assert_eq!(
                p.decaps(&wrong(dk.len()), &wrong(ct_len)),
                Err(err("decapsulation key", dk.len()))
            );
            assert_eq!(
                p.decaps(&vec![255; dk.len()], &wrong(ct_len)),
                Err(err("ciphertext", ct_len))
            );
            assert_eq!(
                receiver.decaps(&wrong(ct_len)),
                Err(err("ciphertext", ct_len))
            );
            assert!(!p.check_encaps_key(&wrong(ek.len())));
            assert!(!p.check_decaps_key(&wrong(dk.len())));
            assert_eq!(
                p.prepare_encaps_key(&wrong(ek.len())).unwrap_err(),
                err("encapsulation key", ek.len())
            );
            assert_eq!(
                p.prepare_decaps_key(&wrong(dk.len())).unwrap_err(),
                err("decapsulation key", dk.len())
            );
        }
    }
}
