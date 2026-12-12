#![forbid(unsafe_code)]
//! Synthetic requests and example profiles. Measure profiles locally before use.
use zenopq::{
    clever::batch::{BatchSigner, Limits, Measurement, Request, select},
    slh_dsa::SlhDsaParam,
};

fn main() {
    let set = SlhDsaParam::Sha2_128f;
    let params = set.clever_parameters();
    let (pk, sk) = set.keygen().expect("key generation");
    let loads = [
        Measurement {
            params,
            requests: 256,
            signers: 1,
            threads_per_signer: 8,
            cached_layers: 0,
            batch_ns: 230_025_698,
            cpu_ns: 1_515_000_000,
            service_p95_ns: 1_267_268,
        },
        Measurement {
            params,
            requests: 256,
            signers: 4,
            threads_per_signer: 2,
            cached_layers: 0,
            batch_ns: 203_430_832,
            cpu_ns: 1_365_000_000,
            service_p95_ns: 3_932_389,
        },
    ];
    let mut limits = Limits {
        signing_threads: 8,
        retained_bytes: 150_000,
        service_p95_ns: 2_000_000,
        cpu_ns: 2_000_000_000,
    };
    let low_delay = select(params, 256, limits, &loads).expect("eligible service time");
    assert_eq!(low_delay.measurement().signers, 1);
    limits.service_p95_ns = 4_000_000;
    let plan = select(params, 256, limits, &loads).expect("eligible throughput");
    assert_eq!(plan.measurement().signers, 4);
    let mut signer = BatchSigner::new(plan, &sk).expect("validated signers");
    let messages: Vec<_> = (0u32..256).map(u32::to_be_bytes).collect();
    let requests: Vec<_> = messages
        .iter()
        .map(|m| Request {
            message: m,
            context: b"trial",
            randomness: None,
        })
        .collect();
    let mut out = vec![0; plan.output_bytes()];
    assert_eq!(signer.sign(&requests, &mut out), Ok(out.len()));
    for (sig, q) in out.chunks_exact(set.signature_len()).zip(&requests) {
        assert!(set.verify(&pk, q.message, q.context, sig));
    }
    println!(
        "Verified {} records with {} signers.",
        requests.len(),
        plan.measurement().signers
    );
}
