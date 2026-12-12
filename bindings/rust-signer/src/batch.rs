//! Bounded independent signing. The caller supplies profiles of whole batches.
//! See BATCH.md for the cost model, admission rules and failure semantics.
use crate::{Layout, Output, Parameters, Signer, Status, Workspace};
use std::thread;

/// One observation for a fixed request count on the target host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measurement {
    pub params: Parameters,
    pub requests: usize,
    pub signers: usize,
    pub threads_per_signer: usize,
    pub cached_layers: u8,
    pub batch_ns: u64,
    pub cpu_ns: u64,
    pub service_p95_ns: u64,
}

/// Limits on predicted resources, including one private key per signer.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub signing_threads: usize,
    pub retained_bytes: usize,
    pub service_p95_ns: u64,
    pub cpu_ns: u64,
}

/// Immutable result, obtained exclusively from [select].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    row: Measurement,
    bytes: usize,
    output: usize,
}
impl Plan {
    pub fn measurement(self) -> Measurement {
        self.row
    }
    pub fn tracked_bytes(self) -> usize {
        self.bytes
    }
    pub fn output_bytes(self) -> usize {
        self.output
    }
}

fn payload(l: Layout, count: usize) -> Option<usize> {
    count.checked_mul(4 * l.n + l.cache_bytes + Workspace::planned_bytes(l))
}

/// Tracked key, cache and workspace bytes. Excludes the pool and stacks.
pub fn signer_bytes(params: Parameters, cached_layers: u8) -> Option<usize> {
    payload(Layout::new(params, cached_layers).ok()?, 1)
}

/// Minimize the measured wall time. Earlier rows win ties. Zero costs,
/// overflows and profiles of a different workload are ineligible.
pub fn select(
    params: Parameters,
    requests: usize,
    limits: Limits,
    rows: &[Measurement],
) -> Option<Plan> {
    let output = params.signature_bytes().checked_mul(requests)?;
    if requests == 0 || output > isize::MAX as usize {
        return None;
    }
    let mut scores = Vec::new();
    scores.try_reserve_exact(rows.len()).ok()?;
    for row in rows {
        let bytes =
            signer_bytes(params, row.cached_layers).and_then(|x| x.checked_mul(row.signers));
        scores.push(match bytes {
            None => 0,
            Some(bytes) => slh_control::batch_score(
                params == row.params && row.requests == requests,
                requests,
                row.signers,
                row.threads_per_signer,
                row.cached_layers,
                limits.signing_threads,
                bytes,
                limits.retained_bytes,
                row.service_p95_ns,
                limits.service_p95_ns,
                row.cpu_ns,
                limits.cpu_ns,
                row.batch_ns,
            ),
        });
    }
    let row = rows[slh_control::batch_winner(&scores)?];
    let bytes = payload(Layout::new(params, row.cached_layers).ok()?, row.signers)?;
    Some(Plan { row, bytes, output })
}

/// All slices must be immutable during the call. Hedged requests supply
/// exactly n fresh random bytes, one independent draw for each request.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub message: &'a [u8],
    pub context: &'a [u8],
    pub randomness: Option<&'a [u8]>,
}

/// A fixed set of independent signers. A mutable borrow admits one batch.
pub struct BatchSigner {
    plan: Plan,
    signers: Vec<Signer>,
}
impl BatchSigner {
    pub fn new(plan: Plan, sk: &[u8]) -> Result<Self, Status> {
        let row = plan.row;
        if sk.len() != row.params.geometry().n * 4 {
            return Err(Status::BadArgument);
        }
        let mut signers = Vec::new();
        signers
            .try_reserve_exact(row.signers)
            .map_err(|_| Status::NoMemory)?;
        let mut payload = 0usize;
        for _ in 0..row.signers {
            let s = Signer::new(row.params, sk, row.threads_per_signer, row.cached_layers)?;
            payload = payload
                .checked_add(s.tracked_bytes())
                .ok_or(Status::NoMemory)?;
            if payload > plan.bytes {
                return Err(Status::NoMemory);
            }
            signers.push(s);
        }
        Ok(Self { plan, signers })
    }

    pub fn plan(&self) -> Plan {
        self.plan
    }

    /// Emit full, equal-size signature records in request order. On any
    /// error the available planned prefix is wiped, including prior successes.
    pub fn sign(&mut self, requests: &[Request<'_>], out: &mut [u8]) -> Result<usize, Status> {
        let row = self.plan.row;
        let needed = self.plan.output;
        let span = needed.min(out.len());
        let mut guard = Output::new(&mut out[..span]);
        let n = row.params.geometry().n;
        if span != needed
            || requests.len() != row.requests
            || requests
                .iter()
                .any(|r| r.context.len() > 255 || r.randomness.is_some_and(|b| b.len() != n))
        {
            return Err(Status::BadArgument);
        }
        let stride = row.params.signature_bytes();
        let run = |s: &Signer, reqs: &[Request<'_>], outputs: &mut [u8]| -> Result<(), Status> {
            if outputs.len() != reqs.len() * stride {
                return Err(Status::Fault);
            }
            for (r, dst) in reqs.iter().zip(outputs.chunks_exact_mut(stride)) {
                if s.sign(r.message, r.context, r.randomness, dst)? != stride {
                    return Err(Status::Fault);
                }
            }
            Ok(())
        };
        thread::scope(|scope| {
            let mut workers = Vec::new();
            workers
                .try_reserve_exact(row.signers - 1)
                .map_err(|_| Status::NoMemory)?;
            let mut tail = &mut *guard.bytes;
            let mut start = 0;
            let mut result = Ok(());
            for (i, s) in self.signers.iter().enumerate() {
                let end = slh_control::cut(row.requests, row.signers, i + 1);
                let chunk = &requests[start..end];
                let (dst, rest) = tail.split_at_mut(chunk.len() * stride);
                tail = rest;
                start = end;
                if i + 1 == row.signers {
                    result = run(s, chunk, dst);
                } else {
                    match thread::Builder::new().spawn_scoped(scope, move || run(s, chunk, dst)) {
                        Ok(h) => workers.push(h),
                        Err(_) => {
                            result = Err(Status::ThreadError);
                            break;
                        }
                    }
                }
            }
            for worker in workers {
                result = result.and(worker.join().unwrap_or(Err(Status::ThreadError)));
            }
            result?;
            if start != row.requests || !tail.is_empty() {
                return Err(Status::Fault);
            }
            Ok(())
        })?;
        guard.committed = true;
        Ok(needed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_native::{keygen, sign_reference, verify_reference};
    fn limits() -> Limits {
        Limits {
            signing_threads: 8,
            retained_bytes: usize::MAX,
            service_p95_ns: u64::MAX,
            cpu_ns: u64::MAX,
        }
    }
    fn measurement(params: Parameters) -> Measurement {
        Measurement {
            params,
            requests: 7,
            signers: 3,
            threads_per_signer: 2,
            cached_layers: 0,
            batch_ns: 100,
            cpu_ns: 400,
            service_p95_ns: 90,
        }
    }
    #[test]
    fn resource_limits_and_first_tie() {
        let p = Parameters::new(2).unwrap();
        let base = measurement(p);
        let rows = [
            base,
            Measurement {
                signers: 1,
                threads_per_signer: 8,
                service_p95_ns: 50,
                ..base
            },
            Measurement {
                batch_ns: 60,
                service_p95_ns: 100,
                cpu_ns: 600,
                signers: 4,
                ..base
            },
        ];
        let one = signer_bytes(p, 0).unwrap();
        let mut l = limits();
        assert_eq!(select(p, 7, l, &rows).unwrap().row, rows[2]);
        l.service_p95_ns = 99;
        assert_eq!(select(p, 7, l, &rows).unwrap().row, rows[0]);
        l.retained_bytes = one * 3 - 1;
        assert_eq!(select(p, 7, l, &rows).unwrap().row, rows[1]);
        l.signing_threads = 7;
        assert!(select(p, 7, l, &rows).is_none());
        assert!(select(p, 7, limits(), &[]).is_none());
        assert!(
            select(
                p,
                usize::MAX,
                limits(),
                &[Measurement {
                    requests: usize::MAX,
                    ..base
                }]
            )
            .is_none()
        );
        assert!(select(p, 0, limits(), &rows).is_none());
        assert!(select(p, 6, limits(), &rows).is_none());
        assert!(select(Parameters::new(8).unwrap(), 7, limits(), &rows).is_none());
        for bad in [
            Measurement {
                threads_per_signer: 0,
                ..base
            },
            Measurement {
                threads_per_signer: 19,
                ..base
            },
            Measurement { signers: 0, ..base },
            Measurement {
                signers: usize::MAX,
                ..base
            },
            Measurement {
                signers: 8,
                threads_per_signer: 1,
                ..base
            },
            Measurement { cpu_ns: 0, ..base },
            Measurement {
                batch_ns: 0,
                ..base
            },
            Measurement {
                service_p95_ns: 0,
                ..base
            },
            Measurement {
                cached_layers: 3,
                ..base
            },
        ] {
            assert!(select(p, 7, limits(), &[bad]).is_none());
        }
    }
    #[test]
    fn literal_frontier_for_all_sets() {
        for set in 1..=12 {
            let p = Parameters::new(set).unwrap();
            let mut rows = vec![];
            for signers in [1, 2, 3, 4, 8] {
                for threads_per_signer in [1, 2, 4, 8, 18] {
                    for cached_layers in 0..=2 {
                        let d = rows.len() as u64;
                        rows.push(Measurement {
                            signers,
                            threads_per_signer,
                            cached_layers,
                            batch_ns: 1 + (d * 13) % 17,
                            cpu_ns: d + 1,
                            service_p95_ns: 75 - d,
                            ..measurement(p)
                        });
                    }
                }
            }
            for threads in [1, 2, 7, 8, 18, 36] {
                for bytes in [
                    0,
                    signer_bytes(p, 0).unwrap(),
                    signer_bytes(p, 1).unwrap() * 3,
                    usize::MAX,
                ] {
                    for cap in [1, 40, 60, 75] {
                        let l = Limits {
                            signing_threads: threads,
                            retained_bytes: bytes,
                            service_p95_ns: cap,
                            cpu_ns: cap,
                        };
                        let want = rows
                            .iter()
                            .filter(|r| {
                                r.signers <= 7
                                    && r.signers * r.threads_per_signer <= threads
                                    && r.cpu_ns <= cap
                                    && r.service_p95_ns <= cap
                                    && r.signers * signer_bytes(p, r.cached_layers).unwrap()
                                        <= bytes
                            })
                            .min_by_key(|r| r.batch_ns)
                            .copied();
                        assert_eq!(select(p, 7, l, &rows).map(Plan::measurement), want);
                    }
                }
            }
        }
    }
    #[test]
    fn batch_order_failure_and_recovery() {
        let p = Parameters::new(2).unwrap();
        let (mut pk, mut sk) = ([0; 32], [0; 64]);
        assert!(keygen(
            p, &mut pk, &mut sk, &[19; 16], &[139; 16], &[75; 16]
        ));
        let messages: Vec<_> = (0..7).map(|n| vec![n as u8; n]).collect();
        let entropy: Vec<_> = (0..7).map(|n| [n; 16]).collect();
        let requests: Vec<_> = messages
            .iter()
            .enumerate()
            .map(|(i, m)| Request {
                message: m,
                context: b"ctx",
                randomness: (i % 2 == 1).then_some(entropy[i].as_slice()),
            })
            .collect();
        let size = p.signature_bytes();
        let mut expected = vec![0; size * 7];
        for (r, sig) in requests.iter().zip(expected.chunks_exact_mut(size)) {
            assert!(sign_reference(
                p,
                &sk,
                r.message,
                r.context,
                r.randomness,
                sig
            ));
            assert!(verify_reference(p, &pk, r.message, r.context, sig));
        }
        for (signers, depth) in [(1, 0), (3, 1), (4, 2)] {
            let row = Measurement {
                signers,
                cached_layers: depth,
                ..measurement(p)
            };
            let plan = select(p, 7, limits(), &[row]).unwrap();
            assert_eq!(plan.output_bytes(), expected.len());
            assert!(matches!(
                BatchSigner::new(plan, &sk[..63]),
                Err(Status::BadArgument)
            ));
            let mut batch = BatchSigner::new(plan, &sk).unwrap();
            let mut out = vec![0x56; expected.len() + 5];
            let end = expected.len();
            assert_eq!(
                batch.sign(&requests[..6], &mut out),
                Err(Status::BadArgument)
            );
            assert!(out[..end].iter().all(|&x| x == 0));
            out.fill(0x56);
            assert_eq!(
                batch.sign(&requests, &mut out[..end - 1]),
                Err(Status::BadArgument)
            );
            assert!(out[..end - 1].iter().all(|&x| x == 0));
            assert_eq!(out[end - 1], 0x56);
            let mut bad = requests.clone();
            bad[6].randomness = Some(&[0; 15]);
            out.fill(0x56);
            assert_eq!(batch.sign(&bad, &mut out), Err(Status::BadArgument));
            assert!(out[..end].iter().all(|&x| x == 0));
            assert_eq!(batch.sign(&requests, &mut out), Ok(end));
            assert_eq!(&out[..end], expected);
            // Force the last signer to refuse. Successful neighbors must not leak.
            let last = batch.signers.last().unwrap();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = last.work.lock().unwrap();
                panic!("intentional poison");
            }));
            out.fill(0x56);
            assert_eq!(batch.sign(&requests, &mut out), Err(Status::ThreadError));
            assert!(out[..end].iter().all(|&x| x == 0));
            assert_eq!(&out[end..], &[0x56; 5]);
        }
    }
}
