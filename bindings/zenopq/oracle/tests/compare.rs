#![forbid(unsafe_code)]
//! Cross-check synthetic test keys only. The production crate has no
//! dependency on the reference bindings in this separate test project.
use clever_pq as c;
use zenopq as z;

fn coins<'a>(seed: &'a [u8], hedged: bool) -> (c::Randomness<'a>, z::Randomness<'a>) {
    if hedged {
        (c::Randomness::Hedged(seed), z::Randomness::Hedged(seed))
    } else {
        (c::Randomness::Deterministic, z::Randomness::Deterministic)
    }
}

#[test]
fn both_kems() {
    for (left, right) in c::ml_kem::MlKemParam::ALL
        .into_iter()
        .zip(z::ml_kem::MlKemParam::ALL)
    {
        assert_eq!(left.name(), right.name());
        for i in [0, 1, 127, 255] {
            let d = [i; 32];
            let seed = [i ^ 177; 32];
            let coins = [i ^ 33; 32];
            let (pk, sk) = left.keygen_internal(&d, &seed).unwrap();
            let (pubkey, sec) = right.keygen_internal(&d, &seed).unwrap();
            assert_eq!(pk, pubkey);
            assert!(sk.as_bytes() == sec.as_bytes());
            assert!(right.check_encaps_key(&pk) && right.check_decaps_key(&sk));
            let (mut ct, ss) = left.encaps_internal(&pk, &coins).unwrap();
            let (x, key) = right.encaps_internal(&pk, &coins).unwrap();
            assert_eq!(ct, x);
            assert!(ss.as_bytes() == key.as_bytes());
            let cp = left.prepare_decaps_key(&sk).unwrap();
            let rp = right.prepare_decaps_key(&sk).unwrap();
            let (x, key) = rp.encaps_key().encaps_internal(&coins).unwrap();
            assert_eq!(ct, x);
            assert!(ss.as_bytes() == key.as_bytes());
            for corrupt in [false, true] {
                if corrupt {
                    ct[i as usize] ^= 1;
                }
                let reference = left.decaps(&sk, &ct).unwrap();
                assert_eq!(reference, cp.decaps(&ct).unwrap());
                assert!(right.decaps(&sk, &ct).unwrap().as_bytes() == reference.as_bytes());
                assert!(rp.decaps(&ct).unwrap().as_bytes() == reference.as_bytes());
                assert_eq!(ss == reference, !corrupt);
            }
        }
        let (pk, sk) = right.keygen().unwrap();
        let (ct, key) = right.encaps(&pk).unwrap();
        assert!(left.decaps(&sk, &ct).unwrap().as_bytes() == key.as_bytes());
    }
}

#[test]
fn all_lattice_signatures() {
    for (left, right) in c::ml_dsa::MlDsaParam::ALL
        .into_iter()
        .zip(z::ml_dsa::MlDsaParam::ALL)
    {
        assert_eq!(left.name(), right.name());
        let seed = [170; 32];
        let (pk, sk) = left.keygen_internal(&seed).unwrap();
        let (pubkey, sec) = right.keygen_internal(&seed).unwrap();
        assert_eq!(pk, pubkey);
        assert!(sk.as_bytes() == sec.as_bytes());
        let cp = left.prepare_secret_key(&sk).unwrap();
        let rp = right.prepare_secret_key(&sk).unwrap();
        for i in [0, 1, 255] {
            let msg = vec![0x29; i * 3];
            let ctx = vec![0x83; i];
            for hedge in [false, true] {
                let (a, b) = coins(&[147; 32], hedge);
                let mut sig = right.sign(&sk, &msg, &ctx, b).unwrap();
                assert_eq!(sig, left.sign(&sk, &msg, &ctx, a).unwrap());
                assert_eq!(sig, cp.sign(&msg, &ctx, a).unwrap());
                assert_eq!(sig, rp.sign(&msg, &ctx, b).unwrap());
                assert!(cp.public_key().verify(&msg, &ctx, &sig));
                assert!(rp.public_key().verify(&msg, &ctx, &sig));
                assert!(right.verify(&pk, &msg, &ctx, &sig));
                assert!(left.verify(&pk, &msg, &ctx, &sig));
                sig[0] ^= 1;
                assert!(!right.verify(&pk, &msg, &ctx, &sig));
                assert!(!left.verify(&pk, &msg, &ctx, &sig));
                let sig = left.sign_internal(&sk, &msg, a).unwrap();
                assert_eq!(sig, right.sign_internal(&sk, &msg, b).unwrap());
                assert!(
                    right.verify_internal(&pk, &msg, &sig) && left.verify_internal(&pk, &msg, &sig)
                );
                let mu = [i as u8; 64];
                let sig = left.sign_mu(&sk, &mu, a).unwrap();
                assert_eq!(sig, right.sign_mu(&sk, &mu, b).unwrap());
                assert!(right.verify_mu(&pk, &mu, &sig) && left.verify_mu(&pk, &mu, &sig));
            }
        }
        let (pk, sk) = right.keygen().unwrap();
        let sig = right.sign(&sk, b"new", b"", z::Randomness::Os).unwrap();
        assert!(left.verify(&pk, b"new", b"", &sig));
    }
}

#[test]
fn prehash_identifiers() {
    let left = c::slh_dsa::SlhDsaParam::Sha2_128f;
    let right = z::slh_dsa::SlhDsaParam::Sha2_128f;
    let (pk, sk) = right.keygen().unwrap();
    let msg = b"prehash boundary";
    let ctx = [238; 255];
    for id in 1..=12 {
        let ca = c::slh_dsa::PreHash::from_id(id).unwrap();
        let za = z::slh_dsa::PreHash::from_id(id).unwrap();
        assert_eq!(ca.name(), za.name());
        let (a, b) = coins(&[66; 16], id % 2 == 1);
        let sig = right.sign_prehash(&sk, msg, &ctx, za, b).unwrap();
        assert_eq!(sig, left.sign_prehash(&sk, msg, &ctx, ca, a).unwrap());
        assert!(left.verify_prehash(&pk, msg, &ctx, ca, &sig));
        assert!(right.verify_prehash(&pk, msg, &ctx, za, &sig));
        assert!(!right.verify(&pk, msg, &ctx, &sig));
    }
    let sig = right
        .sign_hardened(&sk, msg, &ctx, z::Randomness::Os)
        .unwrap();
    assert!(left.verify(&pk, msg, &ctx, &sig));
}

#[test]
fn all_hash_signatures() {
    for (i, (left, right)) in c::slh_dsa::SlhDsaParam::ALL
        .into_iter()
        .zip(z::slh_dsa::SlhDsaParam::ALL)
        .enumerate()
    {
        assert_eq!(left.name(), right.name());
        let n = left.n();
        let s = vec![185; n];
        let p = vec![5; n];
        let k = vec![197; n];
        let (pk, sk) = left.keygen_internal(&s, &p, &k).unwrap();
        let (pubkey, sec) = right.keygen_internal(&s, &p, &k).unwrap();
        assert_eq!(pubkey, pk);
        assert!(sec.as_bytes() == sk.as_bytes());
        let rnd = vec![i as u8; n];
        let (a, b) = coins(&rnd, i % 2 == 0);
        let msg = b"cross-sign";
        let ctx = [3; 255];
        let mut sig = right.sign_hardened(&sk, msg, &ctx, b).unwrap();
        assert_eq!(sig, left.sign_hardened(&sk, msg, &ctx, a).unwrap());
        assert!(right.verify(&pk, msg, &ctx, &sig) && left.verify(&pk, msg, &ctx, &sig));
        sig[1] ^= 2;
        assert!(!right.verify(&pk, msg, &ctx, &sig) && !left.verify(&pk, msg, &ctx, &sig));
        let sig = right.sign_internal(&sk, msg, b).unwrap();
        assert_eq!(sig, left.sign_internal(&sk, msg, a).unwrap());
        assert!(left.verify_internal(&pk, msg, &sig) && right.verify_internal(&pk, msg, &sig));
        assert!(!right.verify(&pk, msg, b"", &sig));
        println!("{} passed", right.name());
    }
}
