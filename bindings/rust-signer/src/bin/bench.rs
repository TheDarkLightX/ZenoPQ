#![forbid(unsafe_code)]

use clever_pq_rust_scheduler::{Parameters, Signer, Status};
use pq_native::{Upstream, keygen, sign_reference, verify_reference};
use std::{
    env,
    time::{Duration, Instant},
};

enum Engine {
    Upstream(Upstream),
    Rust(Signer),
}

impl Engine {
    fn new(
        arm: usize,
        params: Parameters,
        key: &[u8],
        threads: usize,
        layers: u8,
    ) -> Result<Self, Status> {
        if arm == 0 {
            Upstream::new(params, key, threads as u32, layers).map(Self::Upstream)
        } else {
            Signer::new(params, key, threads, layers).map(Self::Rust)
        }
    }

    fn sign(
        &mut self,
        msg: &[u8],
        ctx: &[u8],
        rand: Option<&[u8]>,
        sig: &mut [u8],
    ) -> Result<usize, Status> {
        match self {
            Self::Upstream(signer) => signer.sign(msg, ctx, rand, sig),
            Self::Rust(signer) => signer.sign(msg, ctx, rand, sig),
        }
    }

    fn bytes(&self, params: Parameters, layers: u8) -> usize {
        match self {
            Self::Upstream(_) => Upstream::bytes(params, layers),
            Self::Rust(signer) => signer.tracked_bytes(),
        }
    }
}

const REQUESTS: usize = 4;
const CONTEXT: &[u8] = &[0x41, 0x82, 3];

struct Request {
    msg: [u8; 64],
    randomness: Option<Vec<u8>>,
    signature: Vec<u8>,
}

fn byte(state: &mut u32) -> u8 {
    *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    (*state >> 24) as u8
}

fn corpus(params: Parameters, seed: u32) -> (Vec<u8>, Vec<u8>, Vec<Request>) {
    let n = params.geometry().n;
    let mut state = seed;
    let seeds: Vec<_> = (0..3 * n).map(|_| byte(&mut state)).collect();
    let (mut pk, mut sk) = (vec![0; 2 * n], vec![0; 4 * n]);
    assert!(keygen(
        params,
        &mut pk,
        &mut sk,
        &seeds[..n],
        &seeds[n..2 * n],
        &seeds[2 * n..]
    ));
    let requests = (0..REQUESTS)
        .map(|i| {
            let msg = std::array::from_fn(|_| byte(&mut state));
            let randomness =
                (i % 2 == 1).then(|| (0..n).map(|_| byte(&mut state)).collect::<Vec<_>>());
            let mut signature = vec![0; params.signature_bytes()];
            assert!(sign_reference(
                params,
                &sk,
                &msg,
                CONTEXT,
                randomness.as_deref(),
                &mut signature
            ));
            Request {
                msg,
                randomness,
                signature,
            }
        })
        .collect();
    (pk, sk, requests)
}

#[derive(Clone, Copy)]
struct Measure {
    heap: usize,
    setup: Duration,
    sign: [Duration; REQUESTS],
    teardown: Duration,
}

fn measure(
    params: Parameters,
    arm: usize,
    threads: usize,
    layers: u8,
    pk: &[u8],
    sk: &[u8],
    requests: &[Request],
) -> Measure {
    let mut actual = vec![0u8; params.signature_bytes()];
    let start = Instant::now();
    let mut engine = Engine::new(arm, params, sk, threads, layers).unwrap();
    let setup = start.elapsed();
    let mut sign = [Duration::ZERO; REQUESTS];
    for (i, request) in requests.iter().enumerate() {
        let start = Instant::now();
        let count = engine.sign(
            &request.msg,
            CONTEXT,
            request.randomness.as_deref(),
            &mut actual,
        );
        sign[i] = start.elapsed();
        assert_eq!(count, Ok(actual.len()));
        assert_eq!(actual, request.signature);
        assert!(verify_reference(params, pk, &request.msg, CONTEXT, &actual));
    }
    let heap = engine.bytes(params, layers);
    let start = Instant::now();
    drop(engine);
    Measure {
        heap,
        setup,
        sign,
        teardown: start.elapsed(),
    }
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert_eq!(
        args.len(),
        5,
        "usage: bench SET THREADS CACHED_LAYERS PAIRS FIRST_SEED"
    );
    let set = args[0].parse::<u8>().unwrap();
    let params = Parameters::new(set).unwrap();
    let threads = args[1].parse::<usize>().unwrap();
    let layers = args[2].parse::<u8>().unwrap();
    let pairs = args[3].parse::<usize>().unwrap();
    let initial_seed = args[4].parse::<u32>().unwrap();
    println!(
        "round,order,arm,set,threads,layers,seed,heap,setup_ns,first_ns,warm1_ns,warm2_ns,warm3_ns,teardown_ns"
    );
    for round in 0..pairs {
        let seed = initial_seed + 779 * round as u32;
        let (pk, sk, requests) = corpus(params, seed);
        for order in 0..2 {
            let arm = (round + order) % 2;
            let m = measure(params, arm, threads, layers, &pk, &sk, &requests);
            let [first, warm1, warm2, warm3] = m.sign.map(|duration| duration.as_nanos());
            println!(
                "{round},{order},{arm},{set},{threads},{layers},{seed},{},{},{first},{warm1},{warm2},{warm3},{}",
                m.heap,
                m.setup.as_nanos(),
                m.teardown.as_nanos()
            );
        }
    }
}
