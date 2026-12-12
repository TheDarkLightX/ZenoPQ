#![forbid(unsafe_code)]
// Synthetic measurement inputs only.
use clever_pq_rust_scheduler::{
    Parameters, Signer,
    batch::{self, BatchSigner, Request},
};
use pq_native::{Upstream, keygen, sign_reference, verify_reference};
use std::{sync::Barrier, thread, time::Instant};

const CALLS: usize = 256;
const SIZE: usize = 17088;
const BYTES: usize = SIZE * CALLS;
const CTX: &[u8] = &[0x41, 0x82, 3];

fn ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let (_, fields) = stat.rsplit_once(')').unwrap();
    fields
        .split_whitespace()
        .skip(11)
        .take(2)
        .map(|n| n.parse::<u64>().unwrap())
        .sum()
}

fn measure(f: impl FnOnce()) -> (u128, u64) {
    let start_cpu = ticks();
    let start = Instant::now();
    f();
    let wall = start.elapsed().as_nanos();
    let cpu = ticks().checked_sub(start_cpu).unwrap();
    assert!(wall > 0 && cpu > 0);
    (wall, cpu)
}

fn plan(params: Parameters, lanes: usize) -> batch::Plan {
    let (batch_ns, cpu_ns, service_p95_ns) = match lanes {
        1 => (230025698, 1515000000, 1267268),
        4 => (203430832, 1365000000, 3932389),
        _ => unreachable!(),
    };
    let limits = batch::Limits {
        signing_threads: 8,
        retained_bytes: usize::MAX,
        service_p95_ns: u64::MAX,
        cpu_ns: u64::MAX,
    };
    let profile = batch::Measurement {
        params,
        requests: CALLS,
        signers: lanes,
        threads_per_signer: 8 / lanes,
        cached_layers: 0,
        batch_ns,
        cpu_ns,
        service_p95_ns,
    };
    let p = batch::select(params, CALLS, limits, &[profile]).unwrap();
    assert_eq!(p.measurement(), profile);
    assert_eq!(p.output_bytes(), BYTES);
    p
}

fn direct_c(s: &mut Upstream, reqs: &[Request<'_>], dst: &mut [u8]) {
    assert_eq!(dst.len(), reqs.len() * SIZE);
    for (q, out) in reqs.iter().zip(dst.chunks_exact_mut(SIZE)) {
        assert_eq!(s.sign(q.message, q.context, q.randomness, out), Ok(SIZE));
    }
}

fn trial(
    arm: usize,
    params: Parameters,
    sk: &[u8],
    reqs: &[Request<'_>],
    dst: &mut [u8],
) -> ((u128, u64), usize) {
    let (warm, measured) = reqs.split_at(CALLS);
    let (pre, actual) = dst.split_at_mut(BYTES);
    match arm {
        0 | 1 => {
            let p = plan(params, if arm == 0 { 1 } else { 4 });
            let mut s = BatchSigner::new(p, sk).unwrap();
            assert_eq!(s.sign(warm, pre), Ok(BYTES));
            let times = measure(|| assert_eq!(s.sign(measured, actual), Ok(BYTES)));
            (times, s.plan().tracked_bytes())
        }
        2 => {
            let s = Signer::new(params, sk, 8, 0).unwrap();
            let run = |rs: &[Request<'_>], dest: &mut [u8]| {
                assert_eq!(dest.len(), rs.len() * SIZE);
                for (q, out) in rs.iter().zip(dest.chunks_exact_mut(SIZE)) {
                    assert_eq!(s.sign(q.message, q.context, q.randomness, out), Ok(SIZE));
                }
            };
            run(warm, pre);
            let times = measure(|| run(measured, actual));
            (times, s.tracked_bytes())
        }
        3 => {
            let mut s = Upstream::new(params, sk, 8, 0).unwrap();
            direct_c(&mut s, warm, pre);
            let times = measure(|| direct_c(&mut s, measured, actual));
            (times, Upstream::bytes(params, 0))
        }
        4 => {
            let b = &Barrier::new(5);
            let times = thread::scope(|scope| {
                for (lane, (a, d)) in pre
                    .chunks_exact_mut(BYTES / 4)
                    .zip(actual.chunks_exact_mut(BYTES / 4))
                    .enumerate()
                {
                    let r = lane * (CALLS / 4)..(lane + 1) * (CALLS / 4);
                    scope.spawn(move || {
                        let mut s = Upstream::new(params, sk, 2, 0).unwrap();
                        direct_c(&mut s, &warm[r.clone()], a);
                        b.wait();
                        b.wait();
                        direct_c(&mut s, &measured[r], d);
                        b.wait();
                        b.wait();
                    });
                }
                b.wait(); // warmed
                let times = measure(|| {
                    b.wait();
                    b.wait();
                });
                b.wait(); // permit teardown
                times
            });
            (times, 4 * Upstream::bytes(params, 0))
        }
        _ => unreachable!(),
    }
}

fn main() {
    let p = Parameters::new(2).unwrap();
    assert_eq!(p.signature_bytes(), SIZE);
    println!("block,round,order,seed,arm,lanes,threads,calls,wall_ns,cpu_ticks,bytes,checked");
    for block in 0..2 {
        for round in 0..15 {
            let seed = 1661000117 + (block * 1000000 + round * 779) as u32;
            let mut state = seed;
            let mut byte = || {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            };
            let key: [u8; 48] = std::array::from_fn(|_| byte());
            let (mut pk, mut sk) = ([0u8; 32], [0u8; 64]);
            assert!(keygen(
                p,
                &mut pk,
                &mut sk,
                &key[..16],
                &key[16..32],
                &key[32..]
            ));
            let corpus: Vec<([u8; 64], [u8; 16])> = (0..2 * CALLS)
                .map(|i| {
                    let mut msg: [u8; 64] = std::array::from_fn(|_| byte());
                    msg[..4].copy_from_slice(&(i as u32).to_le_bytes());
                    (msg, std::array::from_fn(|_| byte()))
                })
                .collect();
            let reqs: Vec<_> = corpus
                .iter()
                .enumerate()
                .map(|(i, (m, r))| Request {
                    message: m,
                    context: CTX,
                    randomness: (i % 2 == 1).then_some(&r[..]),
                })
                .collect();
            let mut expected = vec![0; 2 * BYTES];
            thread::scope(|scope| {
                for (rs, outs) in reqs
                    .chunks_exact(64)
                    .zip(expected.chunks_exact_mut(SIZE * 64))
                {
                    let sk = &sk;
                    scope.spawn(move || {
                        for (q, out) in rs.iter().zip(outs.chunks_exact_mut(SIZE)) {
                            assert!(sign_reference(
                                p,
                                sk,
                                q.message,
                                q.context,
                                q.randomness,
                                out
                            ));
                        }
                    });
                }
            });
            for order in 0..5 {
                let j = if block == 0 { order } else { 4 - order };
                let arm = (round + [0, 1, 4, 2, 3][j]) % 5;
                let lanes = if arm == 1 || arm == 4 { 4 } else { 1 };
                let threads = 8 / lanes;
                let mut dst = vec![0xa5; 2 * BYTES + 17];
                let ((ns, cpu), bytes) = trial(arm, p, &sk, &reqs, &mut dst[..2 * BYTES]);
                assert!(dst[..2 * BYTES] == expected);
                assert!(dst[2 * BYTES..].iter().all(|&b| b == 0xa5));
                let mut checked = 0;
                for (q, out) in reqs.iter().zip(dst.chunks_exact(SIZE)) {
                    assert!(verify_reference(p, &pk, q.message, q.context, out));
                    checked += 1;
                }
                assert_eq!(checked, 2 * CALLS);
                println!(
                    "{block},{round},{order},{seed},{arm},{lanes},{threads},{CALLS},{ns},{cpu},{bytes},{checked}"
                );
            }
        }
    }
}
