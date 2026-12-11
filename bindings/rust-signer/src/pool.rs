use crate::Status;
use rayon::{ThreadPool, ThreadPoolBuilder};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::{self, JoinHandle};

pub(crate) struct Pool {
    pool: Option<ThreadPool>,
    workers: Vec<JoinHandle<()>>,
    threads: usize,
}

impl Pool {
    pub(crate) fn new(threads: usize) -> Result<Self, Status> {
        if !(1..=18).contains(&threads) {
            return Err(Status::BadArgument);
        }
        let mut result = Self {
            pool: None,
            workers: Vec::new(),
            threads,
        };
        if threads > 1 {
            let pool = ThreadPoolBuilder::new()
                .num_threads(threads - 1)
                .spawn_handler(|worker| {
                    let name = format!("slhdsa-{}", worker.index());
                    result
                        .workers
                        .push(thread::Builder::new().name(name).spawn(|| worker.run())?);
                    Ok(())
                })
                .build()
                .map_err(|_| Status::ThreadError)?;
            result.pool = Some(pool);
        }
        Ok(result)
    }

    pub(crate) fn parallel(&self) -> bool {
        self.pool.is_some()
    }

    pub(crate) fn together<R>(&self, help: impl Fn() + Sync, lead: impl FnOnce() -> R) -> R {
        let Some(pool) = &self.pool else {
            return lead();
        };
        pool.in_place_scope(|scope| {
            for _ in 1..self.threads {
                scope.spawn(|_| help());
            }
            lead()
        })
    }

    /// The caller drains work and participates in the requested budget.
    pub(crate) fn ranges<T: Send>(
        &self,
        data: &mut [T],
        stride: usize,
        work: impl Fn(usize, &mut [T]) -> bool + Sync,
    ) -> bool {
        assert!(stride > 0 && data.len().is_multiple_of(stride));
        let jobs = data.len() / stride;
        let run = |first: usize, range: &mut [T]| {
            range
                .chunks_exact_mut(stride)
                .enumerate()
                .all(|(i, row)| work(first + i, row))
        };
        let Some(pool) = &self.pool else {
            return run(0, data);
        };
        if jobs <= 1 {
            return run(0, data);
        }

        let failed = AtomicBool::new(false);
        // Split ownership while holding the lock, run the CPU-heavy part
        // outside it. Slow lanes do not strand any of their later ranges.
        let lanes = self.threads.min(jobs);
        // One claimed row per dispatch. Every expensive operation runs
        // after the guard is released, including the primary path merge.
        let queue = Mutex::new((slh_control::Tickets::new(jobs), data));
        let drain = || {
            while !failed.load(Relaxed) {
                let (first, chunk) = {
                    let mut queue = queue.lock().unwrap();
                    let (tickets, rest) = &mut *queue;
                    let Some(first) = tickets.claim() else {
                        break;
                    };
                    let (chunk, tail) = std::mem::take(rest).split_at_mut(stride);
                    *rest = tail;
                    (first, chunk)
                };
                if !work(first, chunk) {
                    failed.store(true, Relaxed);
                    break;
                }
            }
        };
        pool.in_place_scope(|scope| {
            for _ in 1..lanes {
                scope.spawn(|_| drain());
            }
            drain();
        });
        !failed.load(Relaxed)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Rayon signals workers on pool drop. Explicit joins match the upstream
        // constructor rollback and teardown boundary before buffers are freed.
        drop(self.pool.take());
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}
