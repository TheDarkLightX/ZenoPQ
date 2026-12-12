use super::*;
use pq_native::{Upstream, sign_reference, verify_reference};
use std::collections::BTreeMap;

fn keys(p: Parameters, salt: u8) -> (Vec<u8>, Vec<u8>) {
    let n = p.geometry().n;
    let seed: Vec<u8> = (0..3 * n)
        .map(|i| salt.wrapping_add((75 * i) as u8))
        .collect();
    let mut pk = vec![0u8; 2 * n];
    let mut sk = vec![0u8; 4 * n];
    assert!(keygen(
        p,
        &mut pk,
        &mut sk,
        &seed[..n],
        &seed[n..2 * n],
        &seed[2 * n..]
    ));
    (pk, sk)
}

#[test]
fn all_parameter_sets_and_cache_depths_match_upstream() {
    let mut cases = 0;
    let mut bytes = 0;
    for set in 1..=12 {
        let p = Parameters::new(set).unwrap();
        let (pk, sk) = keys(p, 23 + set);
        for cached in 0..=2 {
            let threads = [1, 4, 8][usize::from((set + cached) % 3)];
            let signer = Signer::new(p, &sk, threads, cached).unwrap();
            let mut upstream = Upstream::new(p, &sk, threads as u32, cached).unwrap();
            assert!(upstream.cache_matches(&signer.cache));
            bytes += signer.cache.len();
            let rand = vec![set; p.geometry().n];
            let ctx = [13, cached, set];
            for (msg, randomness) in [
                (&b"matrix/deterministic"[..], None),
                (&b"matrix/hedged"[..], Some(rand.as_slice())),
            ] {
                let size = p.signature_bytes();
                let mut a = vec![0x97; size + 1];
                let mut b = vec![0x97; size + 1];
                assert_eq!(upstream.sign(msg, &ctx, randomness, &mut a), Ok(size));
                assert_eq!(signer.sign(msg, &ctx, randomness, &mut b), Ok(size));
                assert_eq!(a, b);
                assert_eq!(b[size], 0x97);
                assert!(verify_reference(p, &pk, msg, &ctx, &b[..size]));
                assert!(signer.work.lock().unwrap().scrubbed());
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 72);
    eprintln!("matched 36 cache images ({bytes} bytes), 72 signatures, 12 parameter sets");
}

#[test]
fn constructor_status_matches_for_invalid_keys() {
    let mut cases = 0;
    for set in 1..=12 {
        let p = Parameters::new(set).unwrap();
        let n = p.geometry().n;
        let (_, mut sk) = keys(p, 77 + set);
        let compare = |sk: &[u8], expected: Result<(), Status>| {
            assert_eq!(Upstream::new(p, sk, 4, 0).map(drop), expected);
            assert_eq!(Signer::new(p, sk, 4, 0).map(drop), expected);
        };
        compare(&sk, Ok(()));
        compare(&sk[..4 * n - 1], Err(Status::BadArgument));
        cases += 2;
        for i in 0..4 {
            sk[i * n] ^= 0x20;
            compare(&sk, if i == 1 { Ok(()) } else { Err(Status::Fault) });
            sk[i * n] ^= 0x20;
            cases += 1;
        }
    }
    assert_eq!(cases, 72);
    assert!(Parameters::new(0).is_none() && Parameters::new(13).is_none());
    let p = Parameters::new(2).unwrap();
    let (_, sk) = keys(p, 92);
    for threads in [0, 19] {
        assert!(matches!(
            Signer::new(p, &sk, threads, 0),
            Err(Status::BadArgument)
        ));
    }
    assert!(matches!(
        Signer::new(p, &sk, 2, 3),
        Err(Status::BadArgument)
    ));
    for threads in [2, 18] {
        let signer = Signer::new(p, &sk, threads, 0).unwrap();
        assert_eq!(
            signer.sign(b"edge", b"", None, &mut vec![0; p.signature_bytes()]),
            Ok(p.signature_bytes())
        );
    }
}

#[test]
fn fault_refusal_scrub_and_reuse() {
    for (set, cached) in [(1, 0), (2, 0), (2, 2), (7, 1), (8, 0)] {
        let p = Parameters::new(set).unwrap();
        let (_, sk) = keys(p, 58 + set);
        let mut signer = Signer::new(p, &sk, 8, cached).unwrap();
        let n = signer.layout.n;
        let size = p.signature_bytes();
        let mut reference = vec![0; size];
        let msg = b"synthetic fault-control";
        let ctx = b"bound context";
        assert!(sign_reference(p, &sk, msg, ctx, None, &mut reference));
        let mut sig = vec![0; size + 1];
        // Apply artificial corruption to a synthetic key's staged candidate.
        // Each control still goes through the unchanged verification and release kernels.
        for offset in [0, n, 2 * n, signer.layout.ht_offset, size - 1] {
            sig.fill(0x91);
            let result =
                signer.sign_with(msg, ctx, None, &mut sig, |w| w.stage[offset] ^= 1, |_| {});
            assert_eq!(result, Err(Status::Fault));
            assert!(sig[..size].iter().all(|&x| x == 0));
            assert_eq!(sig[size], 0x91);
            assert!(signer.work.lock().unwrap().scrubbed());
        }
        for mutation in 0..8 {
            sig.fill(0x91);
            let result = signer.sign_with(
                msg,
                ctx,
                None,
                &mut sig,
                |_| {},
                |w| match mutation {
                    0 => w.stage[0] ^= 1, // request rebind
                    1 => w.diffs[0] = 1,  // verification result must authorize release
                    2 => w.plan[2] ^= 1,
                    3 => w.stage[n] ^= 1,
                    4 => w.stage[size - 1] ^= 1,
                    5 => w.sealed[size / 2] ^= 1,
                    6 => w.digest[0] ^= 1,
                    _ => w.diffs[signer.layout.layers] = 1,
                },
            );
            assert_eq!(result, Err(Status::Fault));
            assert!(sig[..size].iter().all(|&x| x == 0));
            assert!(signer.work.lock().unwrap().scrubbed());
        }
        if cached != 0 {
            signer.cache[0] ^= 1;
            assert_eq!(signer.sign(msg, ctx, None, &mut sig), Err(Status::Fault));
            assert!(sig[..size].iter().all(|&x| x == 0));
            signer.cache[0] ^= 1;
        }
        assert_eq!(signer.sign(msg, ctx, None, &mut sig), Ok(size));
        assert_eq!(&sig[..size], &reference);
    }
}

#[test]
fn api_boundary_and_busy() {
    let p = Parameters::new(2).unwrap();
    let (_, sk) = keys(p, 3);
    let s = Signer::new(p, &sk, 4, 1).unwrap();
    let mut sig = vec![0x42; p.signature_bytes() + 1];
    let mut short = [1u8; 9];
    assert_eq!(
        s.sign(b"m", b"", None, &mut short),
        Err(Status::BadArgument)
    );
    assert_eq!(short, [0; 9]);
    let size = p.signature_bytes();
    assert_eq!(
        s.sign(b"m", &[0; 256], None, &mut sig),
        Err(Status::BadArgument)
    );
    assert_eq!(sig[size], 0x42);
    assert!(sig[..size].iter().all(|&b| b == 0));
    sig.fill(0x42);
    assert_eq!(
        s.sign(b"m", b"", Some(&[0; 15]), &mut sig),
        Err(Status::BadArgument)
    );
    assert!(sig[..size].iter().all(|&b| b == 0));
    sig.fill(0x42);
    std::thread::scope(|scope| {
        let _guard = s.work.lock().unwrap();
        let result = scope
            .spawn(|| s.sign(b"m", b"", None, &mut sig))
            .join()
            .unwrap();
        assert_eq!(result, Err(Status::Busy));
    });
    assert!(sig.iter().all(|&b| b == 0x42));
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "set PQ_VECTORS to the directory of the 12 imported SLH-DSA vector sets"]
fn nist_external_pure_siggen() {
    let root = std::path::PathBuf::from(std::env::var_os("PQ_VECTORS").expect("vector directory"));
    let mut total = 0;
    for set in 1..=12 {
        let p = Parameters::new(set).unwrap();
        let n = p.geometry().n;
        let family = if set <= 6 { "sha2" } else { "shake" };
        let shape = ["128s", "128f", "192s", "192f", "256s", "256f"][usize::from((set - 1) % 6)];
        let file = root.join(format!("{family}_{shape}_siggen.vec"));
        let source = std::fs::read_to_string(file).unwrap();
        let mut count = 0;
        for stanza in source.split("\n\n") {
            let fields: BTreeMap<_, _> = stanza
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|line| line.trim().split_once('='))
                .collect();
            if fields.get("interface") != Some(&"external")
                || fields.get("preHash") != Some(&"pure")
            {
                continue;
            }
            let (sk, msg, ctx) = (
                from_hex(fields["sk"]),
                from_hex(fields["message"]),
                from_hex(fields["context"]),
            );
            let expected = from_hex(fields["signature"]);
            let rand = from_hex(fields["addrnd"]);
            let hedged = fields["deterministic"] == "0";
            let s = Signer::new(p, &sk, 8, count % 2).unwrap();
            let mut actual = vec![0; p.signature_bytes()];
            assert_eq!(
                s.sign(&msg, &ctx, hedged.then_some(rand.as_slice()), &mut actual),
                Ok(actual.len())
            );
            assert_eq!(expected, actual, "tcId={}", fields["tcId"]);
            assert!(verify_reference(p, &sk[2 * n..4 * n], &msg, &ctx, &actual));
            count += 1;
        }
        assert_eq!(count, 14);
        eprintln!("{family}_{shape} matched {count} external pure vectors");
        total += count;
    }
    assert_eq!(total, 168);
}

#[test]
fn parallel_top_check_matches_keygen() {
    let mut decisions = 0;
    for set in [1, 3, 5, 7, 9, 11] {
        let p = Parameters::new(set).unwrap();
        let n = p.geometry().n;
        let (_, mut sk) = keys(p, set + 101);
        for part in 0..=4 {
            if part < 4 {
                sk[n * part] ^= 0x80;
            }
            let expected = Upstream::new(p, &sk, 8, 0).map(drop);
            let actual =
                Signer::new(p, &sk, 8, 0).map(|s| assert!(s.work.lock().unwrap().scrubbed()));
            assert_eq!(actual, expected);
            assert_eq!(actual.is_ok(), part == 1 || part == 4);
            if part < 4 {
                sk[n * part] ^= 0x80;
            }
            decisions += 1;
        }
    }
    assert_eq!(decisions, 30);
}

#[test]
fn unwinding_scrubs_workspace_and_poison_refuses_reuse() {
    let p = Parameters::new(2).unwrap();
    let (_, sk) = keys(p, 55);
    let s = Signer::new(p, &sk, 4, 0).unwrap();
    let size = p.signature_bytes();
    let mut out = vec![0xa7; size + 1];
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = s.sign_with(
            &[],
            &[0; 255],
            None,
            &mut out,
            |_| {},
            |_| panic!("test unwind"),
        );
    }));
    assert!(result.is_err());
    assert!(out[..size].iter().all(|&x| x == 0));
    assert_eq!(out[size], 0xa7);
    assert!(s.work.lock().err().unwrap().into_inner().scrubbed());
    out.fill(0xa7);
    assert_eq!(s.sign(b"", b"", None, &mut out), Err(Status::ThreadError));
    assert!(out[..size].iter().all(|&x| x == 0));
    assert_eq!(out[size], 0xa7);
}

#[test]
fn context_boundary_empty_messages_and_recovery() {
    let p = Parameters::new(2).unwrap();
    let (pk, sk) = keys(p, 81);
    let s = Signer::new(p, &sk, 8, 1).unwrap();
    let mut reference = Upstream::new(p, &sk, 8, 1).unwrap();
    let size = p.signature_bytes();
    let mut out = vec![0x7b; size + 9];
    let mut compare = out.clone();
    for ctx in [0, 1, 254, 255, 256] {
        for rlen in [None, Some(0), Some(15), Some(16), Some(17)] {
            let rand = rlen.map(|n| vec![0xb2; n]);
            let context = vec![0x73; ctx];
            for bound in [0, size - 1, size, size + 9] {
                out.fill(0x7b);
                compare.fill(0x7b);
                let actual = s.sign(&[], &context, rand.as_deref(), &mut out[..bound]);
                let expected =
                    reference.sign(&[], &context, rand.as_deref(), &mut compare[..bound]);
                assert_eq!(actual, expected);
                assert_eq!(out, compare);
                assert!(out[size..].iter().all(|&b| b == 0x7b));
                if actual.is_ok() {
                    assert!(verify_reference(p, &pk, &[], &context, &out[..size]));
                }
            }
        }
    }
}

#[test]
fn release_requires_every_check() {
    use slh_control::Gate;
    for bits in 0usize..1024 {
        let present = |i: usize| bits & (1usize << i) != 0;
        let gate = Gate::start()
            .advance(0, present(0))
            .advance(1, present(1))
            .advance(2, present(2))
            .advance(3, present(3));
        let mut diffs = [0u8; 8];
        if !present(6) {
            diffs[0] = 0x80;
        }
        let diffs = &diffs[..if present(5) { 8 } else { 7 }];
        let seal = [3, 4];
        let stage = [3, if present(8) { 4 } else { 5 }];
        let permit = gate.authorize(
            present(4),
            diffs,
            7,
            &stage,
            &seal,
            if present(7) { 2 } else { 3 },
        );
        let ok = permit.is_some_and(|p| p.finish(present(9), &seal));
        assert_eq!(ok, bits == 1023);
    }
    for d in [7usize, 8, 17, 22] {
        for slot in 0..=d {
            for byte in 1..=u8::MAX {
                let mut diffs = vec![0; d + 1];
                diffs[slot] = byte;
                assert!(!slh_control::all_verified(&diffs, d));
            }
        }
    }
    assert!(!slh_control::all_verified(&[0], 0));
    assert!(!slh_control::all_verified(&[0; 24], 23));
    let gate = Gate::start()
        .advance(0, true)
        .advance(1, true)
        .advance(2, true)
        .advance(3, true);
    let permit = gate.authorize(true, &[0; 8], 7, &[1], &[1], 1).unwrap();
    assert!(!permit.finish(true, &[0]));
}

#[test]
fn cache_selection_matches_literal_minimum() {
    let costs = [
        None,
        Some(Profile {
            first_ns: 0,
            warm_ns: 0,
        }),
        Some(Profile {
            first_ns: 5,
            warm_ns: 4,
        }),
        Some(Profile {
            first_ns: 9,
            warm_ns: 2,
        }),
        Some(Profile {
            first_ns: u64::MAX,
            warm_ns: u64::MAX,
        }),
    ];
    let mut cases = 0usize;
    for set in 1..=12 {
        let p = Parameters::new(set).unwrap();
        let g = p.geometry();
        let leaves = 1 << g.xmss_height;
        let table = g.n * (2 * leaves - 1);
        let one = 2 * g.n + table;
        let two = one + leaves * (table + g.n * (2 * g.n + 3));
        for budget in [0, one - 1, one, two - 1, two, usize::MAX] {
            for requests in [0u64, 1, 2, 3, 4, u64::MAX] {
                for a in costs {
                    for b in costs {
                        for c in costs {
                            let profiles = [a, b, c];
                            let expected = [0, one, two]
                                .into_iter()
                                .zip(profiles)
                                .enumerate()
                                .filter(|(_, (bytes, _))| requests > 0 && *bytes <= budget)
                                .filter_map(|(i, (_, cost))| {
                                    cost.map(|x| {
                                        (
                                            u128::from(x.first_ns)
                                                + u128::from(requests - 1) * u128::from(x.warm_ns),
                                            i as u8,
                                        )
                                    })
                                })
                                .min()
                                .map(|(_, depth)| depth);
                            assert_eq!(plan_cache(p, requests, budget, profiles), expected);
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 54_000);
}

#[test]
fn live_epoch_rejects_competitor_then_allows_reuse() {
    let p = Parameters::new(2).unwrap();
    let (pk, sk) = keys(p, 29);
    let size = p.signature_bytes();
    let s = Signer::new(p, &sk, 8, 1).unwrap();
    let rendezvous = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let mut signature = vec![0; size];
            let result = s.sign_with(
                b"owner",
                &[],
                None,
                &mut signature,
                |_| {},
                |_| {
                    rendezvous.wait();
                    rendezvous.wait();
                },
            );
            assert_eq!(result, Ok(size));
            assert!(verify_reference(p, &pk, b"owner", &[], &signature));
        });
        rendezvous.wait();
        let mut competitor = vec![0x6d; size];
        let outcome = s.sign(b"contender", &[], None, &mut competitor);
        rendezvous.wait();
        assert_eq!(outcome, Err(Status::Busy));
        assert!(competitor.iter().all(|&byte| byte == 0x6d));
        first.join().unwrap();
    });
    let mut next = vec![0; size];
    assert_eq!(s.sign(b"next", &[], None, &mut next), Ok(size));
    assert!(verify_reference(p, &pk, b"next", &[], &next));
    assert!(s.work.lock().unwrap().scrubbed());
}

#[test]
fn all_worker_counts_sign_fast_parameter_set() {
    let p = Parameters::new(2).unwrap();
    let (pk, sk) = keys(p, 57);
    let mut reference = vec![0; p.signature_bytes()];
    let mut out = vec![0; p.signature_bytes()];
    let msg = b"worker-count matrix";
    let rand = Some([0x36; 16]);
    assert!(sign_reference(
        p,
        &sk,
        msg,
        b"",
        rand.as_ref().map(|x| &x[..]),
        &mut reference
    ));
    for threads in 1..=18 {
        for depth in 0..=2 {
            let s = Signer::new(p, &sk, threads, depth).unwrap();
            out.fill(0xff);
            assert_eq!(
                s.sign(msg, b"", rand.as_ref().map(|x| &x[..]), &mut out),
                Ok(out.len())
            );
            assert_eq!(out, reference);
            assert!(verify_reference(p, &pk, msg, b"", &out));
        }
    }
}

#[test]
fn freeze_overwrites_roots_and_refuses_short_buffers() {
    for size in 0..=128 {
        let src: Vec<u8> = (0..size).map(|i| (i as u8) ^ 0x55).collect();
        for len in 0..=128 {
            let mut buf = vec![0xab; len];
            assert_eq!(slh_control::freeze(&mut buf, &src), len >= size);
            if len >= size {
                assert_eq!(&buf[..size], src);
                assert!(buf[size..].iter().all(|&x| x == 0));
            } else {
                assert_eq!(buf, vec![0xab; len]);
            }
            assert_eq!(slh_control::capacity(len, size), len.max(size));
        }
    }
}

#[test]
fn every_queue_record_is_claimed_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for threads in 1..=18 {
        let pool = Pool::new(threads).unwrap();
        for jobs in [0, 1, 2, 7, 8, 17, 18, 35, 144, 161, 768, 1040] {
            let mut v = vec![0usize; jobs * 3];
            let calls = AtomicUsize::new(0);
            assert!(pool.ranges(&mut v, 3, |i, r| {
                calls.fetch_add(1, Ordering::Relaxed);
                assert_eq!(r, [0, 0, 0]);
                r.fill(i + 1);
                true
            }));
            assert_eq!(calls.load(Ordering::Relaxed), jobs);
            assert!(v.chunks_exact(3).enumerate().all(|(i, r)| r == [i + 1; 3]));
            if jobs > 0 {
                assert!(!pool.ranges(&mut v, 3, |i, _| i != jobs / 2));
            }
        }
    }
}

#[test]
#[ignore = "long differential run over every set, cache depth and worker count"]
fn all_648_signing_schedules_match() {
    let mut count = 0;
    for set in 1..=12 {
        let p = Parameters::new(set).unwrap();
        let (pk, sk) = keys(p, 170 + set);
        let size = p.signature_bytes();
        let ctx = [set, 0xff, 0];
        let rand = vec![46 + set; p.geometry().n];
        let msg = b"ZenoPQ cross-schedule consistency";
        let mut signatures = [vec![0; size], vec![0; size]];
        for (i, rng) in [None, Some(rand.as_slice())].into_iter().enumerate() {
            assert!(sign_reference(p, &sk, msg, &ctx, rng, &mut signatures[i]));
            assert!(verify_reference(p, &pk, msg, &ctx, &signatures[i]));
        }
        for depth in 0..=2 {
            let mut live = Signer::new(p, &sk, 8, depth).unwrap();
            // Only the pool changes. A compact workspace has no per-worker
            // offsets. This deliberately exercises prepared key reuse.
            for threads in 1..=18 {
                live.pool = Pool::new(threads).unwrap();
                if cfg!(feature = "all-scopes") {
                    assert!(live.layout.single_scope(live.pool.threads()));
                }
                let mode = (threads + usize::from(depth) + usize::from(set)) % 2;
                let rng = (mode == 1).then_some(rand.as_slice());
                let mut out = vec![0xfa; size + 1];
                assert_eq!(live.sign(msg, &ctx, rng, &mut out), Ok(size));
                assert_eq!(out[size], 0xfa);
                assert_eq!(&out[..size], &signatures[mode]);
                assert!(verify_reference(p, &pk, msg, &ctx, &out[..size]));
                assert!(live.work.lock().unwrap().scrubbed());
                count += 1;
            }
        }
        eprintln!("set {set} matched 54 signing schedules");
    }
    assert_eq!(count, 648);
}

#[test]
fn team_unwind_during_handoff_joins_and_scrubs() {
    let p = Parameters::new(2).unwrap();
    let (_, sk) = keys(p, 73);
    let signer = Signer::new(p, &sk, 8, 0).unwrap();
    let size = p.signature_bytes();
    let mut output = vec![0x83; size + 1];
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = signer.sign_with(
            b"handoff",
            &[],
            None,
            &mut output,
            |_| panic!("interrupt before freeze"),
            |_| unreachable!(),
        );
    }));
    assert!(panic.is_err());
    assert!(output[..size].iter().all(|&b| b == 0));
    assert_eq!(output[size], 0x83);
    assert!(signer.work.lock().err().unwrap().into_inner().scrubbed());
    assert_eq!(
        signer.sign(b"next", &[], None, &mut output),
        Err(Status::ThreadError)
    );
}

#[test]
fn team_eligibility_matches_feature_matrix() {
    let mut enabled = 0;
    let mut original = 0;
    for set in 1..=12 {
        for cached in 0..=2 {
            let l = Layout::new(Parameters::new(set).unwrap(), cached).unwrap();
            for workers in 0..=19 {
                let narrow = (set, cached, workers) == (2, 0, 8);
                assert_eq!(l.original_scope(workers), narrow);
                let expected = (cfg!(feature = "all-scopes") && (1..=18).contains(&workers))
                    || (cfg!(feature = "single-scope") && narrow);
                assert_eq!(l.single_scope(workers), expected);
                original += usize::from(narrow);
                enabled += usize::from(l.single_scope(workers));
            }
        }
    }
    assert_eq!(original, 1);
    let count = if cfg!(feature = "all-scopes") {
        648
    } else {
        usize::from(cfg!(feature = "single-scope"))
    };
    assert_eq!(enabled, count);
}
