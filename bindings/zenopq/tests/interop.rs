#![forbid(unsafe_code)]
#![cfg(all(feature = "clever-scheduler", feature = "slh-dsa"))]

use zenopq::Randomness;
use zenopq::clever::batch::{BatchSigner, Limits, Measurement, Request, select, signer_bytes};
use zenopq::slh_dsa::SlhDsaParam;

#[test]
fn geometry_and_cache_budgets() {
    for set in SlhDsaParam::ALL {
        let params = set.clever_parameters();
        assert_eq!(set.signature_len(), params.signature_bytes());
        assert_eq!(set.n(), params.geometry().n);
        let sizes = [0, 1, 2].map(|c| signer_bytes(params, c).unwrap());
        assert!(sizes[0] < sizes[1] && sizes[1] < sizes[2]);
        assert!(signer_bytes(params, 3).is_none());
    }
}

#[test]
fn portable_key_to_checked_batch_and_back() {
    for set in [SlhDsaParam::Sha2_128f, SlhDsaParam::Shake_128f] {
        let params = set.clever_parameters();
        let (pk, sk) = set.keygen_internal(&[7; 16], &[8; 16], &[9; 16]).unwrap();
        let requests = [
            Request {
                message: b"record A",
                context: b"example",
                randomness: None,
            },
            Request {
                message: b"record B",
                context: b"",
                randomness: Some(&[15; 16]),
            },
        ];
        let row = Measurement {
            params,
            requests: 2,
            signers: 2,
            threads_per_signer: 2,
            cached_layers: 0,
            batch_ns: 10,
            cpu_ns: 25,
            service_p95_ns: 12,
        };
        let limits = Limits {
            signing_threads: 4,
            retained_bytes: 2 * signer_bytes(params, 0).unwrap(),
            cpu_ns: 25,
            service_p95_ns: 12,
        };
        let plan = select(params, 2, limits, &[row]).unwrap();
        let mut signer = BatchSigner::new(plan, &sk).unwrap();
        let mut result = vec![0u8; plan.output_bytes()];
        assert_eq!(signer.sign(&requests, &mut result), Ok(result.len()));
        for (q, sig) in requests
            .iter()
            .zip(result.chunks_exact(set.signature_len()))
        {
            let coins = q
                .randomness
                .map_or(Randomness::Deterministic, Randomness::Hedged);
            assert_eq!(
                sig,
                set.sign_hardened(&sk, q.message, q.context, coins).unwrap()
            );
            assert!(set.verify(&pk, q.message, q.context, sig));
        }
    }
}
