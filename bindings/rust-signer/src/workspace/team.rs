//! Scoped helpers may arrive late or leave between phases. The caller can
//! drain every queue alone. Each phase has a distinct cursor and lifetime.
use super::{Forest, Layout, Workspace};
use crate::Pool;
use pq_native::{DIGEST_BYTES, Kernel};
use slh_control::Gate;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

const PAUSES: usize = 8192;
// The original short-tree specialization. SHAKE-128f shares these sizes.
const N: usize = 16;
const PATH: usize = 7 * N;
const WOTS: usize = 35 * N;

struct Round<T> {
    data: RwLock<Option<T>>,
    posted: AtomicBool,
    next: AtomicUsize,
    writes: AtomicUsize,
    failed: AtomicBool,
    jobs: usize,
}

impl<T> Round<T> {
    fn new(jobs: usize) -> Self {
        Self {
            data: RwLock::new(None),
            posted: AtomicBool::new(false),
            next: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            jobs,
        }
    }

    fn post(&self, value: T) {
        let mut guard = self.data.write().unwrap();
        assert!(!self.posted.load(Relaxed));
        *guard = Some(value);
        self.posted.store(true, Release);
    }

    fn ready(&self) -> bool {
        for _ in 0..PAUSES {
            if self.posted.load(Acquire) {
                return true;
            }
            std::hint::spin_loop();
        }
        self.posted.load(Acquire)
    }

    fn drain(&self, work: &impl Fn(&T, usize) -> bool) {
        // This read lease covers both the claim and publication of its
        // result. A delayed helper sees None once the caller has closed.
        let guard = self.data.read().unwrap();
        let Some(data) = guard.as_ref() else { return };
        while !self.failed.load(Relaxed) {
            let Ok(i) = self
                .next
                .try_update(Relaxed, Relaxed, |i| slh_control::successor(i, self.jobs))
            else {
                break;
            };
            if !work(data, i) {
                self.failed.store(true, Relaxed);
                break;
            }
            self.writes.fetch_add(1, Relaxed);
        }
    }

    fn finish(&self, work: &impl Fn(&T, usize) -> bool) -> Option<T> {
        self.drain(work);
        // The exclusive lease joins all active writers. Relaxed counters
        // are read inside it. No helper can use the withdrawn state.
        let mut guard = self.data.write().unwrap();
        let value = guard.take()?;
        slh_control::phase_complete(
            self.next.load(Relaxed),
            self.writes.load(Relaxed),
            self.jobs,
            self.failed.load(Relaxed),
        )
        .then_some(value)
    }
}

struct View<'a> {
    digest: &'a [u8; DIGEST_BYTES],
    snapshot: &'a [u8],
    inputs: &'a [u8],
    diffs: Mutex<&'a mut [u8]>,
}

impl<'a> View<'a> {
    fn freeze(w: &'a mut Workspace, l: Layout) -> Option<Self> {
        if !slh_control::freeze(&mut w.sealed, &w.stage) {
            return None;
        }
        w.diffs.fill(1);
        Some(Self {
            digest: &w.digest,
            snapshot: &w.sealed[..l.sig_bytes],
            inputs: &w.inputs[..l.layers * l.n],
            diffs: Mutex::new(&mut w.diffs),
        })
    }

    fn check(&self, k: Kernel<'_>, slot: usize) -> bool {
        let mut diff = Zeroizing::new(1u8);
        if !k.verify(
            slot as u32,
            self.digest,
            self.snapshot,
            self.inputs,
            &mut diff,
        ) {
            return false;
        }
        self.diffs.lock().unwrap()[slot] = *diff;
        true
    }
}

#[cfg(feature = "staged-wots")]
mod pipeline;

impl Workspace {
    pub(crate) fn run_team(
        &mut self,
        pool: &Pool,
        l: Layout,
        k: Kernel<'_>,
        cache: &[u8],
        gate: Gate,
        before_verification: impl FnOnce(&mut Self),
    ) -> Option<Gate> {
        if !gate.ready(1) || !l.single_scope(pool.threads()) || cache.len() != l.cache_bytes {
            return None;
        }
        if l.original_scope(pool.threads()) {
            if !slh_control::team_geometry(l.n, l.fh, l.xh, l.wots_bytes) {
                return None;
            }
            #[cfg(feature = "staged-wots")]
            return pipeline::run(self, pool, l, k, cache, gate, before_verification);
        }
        // Select once, outside the worker loop. The caller and helpers share
        // this exact geometry for all three phases, including cached layers.
        let run = match (l.n, l.fh) {
            (16, 6) => Self::phases::<N, PATH, WOTS>,
            #[cfg(feature = "all-scopes")]
            (16, 10) => Self::phases::<16, 176, 560>,
            #[cfg(feature = "all-scopes")]
            (24, 8) => Self::phases::<24, 216, 1224>,
            #[cfg(feature = "all-scopes")]
            (24, 10) => Self::phases::<24, 264, 1224>,
            #[cfg(feature = "all-scopes")]
            (32, 9) => Self::phases::<32, 320, 2144>,
            #[cfg(feature = "all-scopes")]
            (32, 10) => Self::phases::<32, 352, 2144>,
            _ => return None,
        };
        run(self, pool, l, k, cache, gate, before_verification)
    }

    fn phases<const WIDTH: usize, const PATH_CAP: usize, const RECORD: usize>(
        &mut self,
        pool: &Pool,
        l: Layout,
        k: Kernel<'_>,
        cache: &[u8],
        gate: Gate,
        before_verification: impl FnOnce(&mut Self),
    ) -> Option<Gate> {
        if l.n != WIDTH
            || l.wots_bytes != RECORD
            || !slh_control::scope_geometry(WIDTH, l.fh, l.xh, RECORD, PATH_CAP)
        {
            return None;
        }
        let plan = Zeroizing::new(self.plan);
        let forest = Forest::new(l);
        let n = l.n;
        let trees = Round::new(forest.bytes / n);
        let signing = Round::new(l.wots_layers());
        let verifying = Round::new(l.layers + 1);
        let tile = |dst: &Mutex<&mut Self>, ticket| {
            let t = forest.task(l, ticket);
            let mut root = Zeroizing::new([0u8; WIDTH]);
            let mut private = Zeroizing::new([0u8; PATH_CAP]);
            let path = &mut private[..t.path_bytes(l)];
            if !k.tile(
                &plan,
                t.fors,
                t.height(l) as u32,
                t.index as u32,
                t.part as u32,
                t.twin,
                &mut root[..n],
                path,
            ) {
                return false;
            }
            let mut w = dst.lock().unwrap();
            w.sealed[ticket * n..(ticket + 1) * n].copy_from_slice(&root[..n]);
            if !t.twin {
                let off = t.path_offset(l);
                slh_control::combine(&mut w.stage[off..off + path.len()], path);
            }
            true
        };
        let sign = |dst: &Mutex<&mut Self>, layer: usize| {
            let mut input = Zeroizing::new([0u8; WIDTH]);
            input[..n].copy_from_slice(&dst.lock().unwrap().inputs[layer * n..(layer + 1) * n]);
            let mut record = Zeroizing::new([0u8; RECORD]);
            if !k.wots(
                &plan,
                layer as u32,
                &input[..n],
                &mut record[..l.wots_bytes],
            ) {
                return false;
            }
            let off = l.ht_offset + layer * l.layer_bytes;
            dst.lock().unwrap().stage[off..off + l.wots_bytes]
                .copy_from_slice(&record[..l.wots_bytes]);
            true
        };
        let verify = |view: &View<'_>, slot| view.check(k, slot);

        trees.post(Mutex::new(self));
        pool.together(
            || {
                trees.drain(&tile);
                if !signing.ready() {
                    return;
                }
                signing.drain(&sign);
                if verifying.ready() {
                    verifying.drain(&verify);
                }
            },
            || {
                let w = trees.finish(&tile)?.into_inner().unwrap();
                let gate = gate.advance(1, w.reduce(l, k, cache, forest));
                if !gate.ready(2) {
                    return None;
                }
                signing.post(Mutex::new(w));
                let w = signing.finish(&sign)?.into_inner().unwrap();
                let gate = gate.advance(2, true);
                if !gate.ready(3) {
                    return None;
                }
                before_verification(w);
                verifying.post(View::freeze(w, l)?);
                verifying.finish(&verify)?;
                Some(gate.advance(3, true))
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn team_private_array_budget() {
        let l = Layout::new(crate::Parameters::new(2).unwrap(), 0).unwrap();
        assert!(slh_control::team_geometry(l.n, l.fh, l.xh, l.wots_bytes));
        for bad in [
            (32, 6, 2, 560),
            (16, 7, 2, 560),
            (16, 6, 3, 560),
            (16, 6, 2, 561),
        ] {
            assert!(!slh_control::team_geometry(bad.0, bad.1, bad.2, bad.3));
        }
        let forest = Forest::new(l);
        let jobs = forest.bytes / l.n;
        let longest = (0..jobs)
            .map(|i| forest.task(l, i).path_bytes(l))
            .max()
            .unwrap();
        assert_eq!(
            (jobs, l.wots_layers(), l.n, longest, l.wots_bytes),
            (154, 22, N, PATH, WOTS)
        );
        let old = jobs * (32 + 352) + l.wots_layers() * (32 + 560);
        let new = jobs * (N + PATH) + l.wots_layers() * (N + WOTS);
        assert_eq!((old, new), (72160, 32384));
        assert!(2 * new <= old);
    }

    #[test]
    fn scope_private_arrays_fit_every_tile_and_record() {
        let mut covered = std::collections::BTreeSet::new();
        for set in 1..=12 {
            for cached in 0..=2 {
                let l = Layout::new(crate::Parameters::new(set).unwrap(), cached).unwrap();
                let forest = Forest::new(l);
                let path = (0..forest.bytes / l.n)
                    .map(|i| forest.task(l, i).path_bytes(l))
                    .max()
                    .unwrap();
                let fits =
                    |xh, record, cap| slh_control::scope_geometry(l.n, l.fh, xh, record, cap);
                assert!(fits(l.xh, l.wots_bytes, path));
                assert!(!fits(l.xh, l.wots_bytes, path - 1));
                assert!(!fits(l.xh, l.wots_bytes, path + 1));
                assert!(!fits(l.xh, l.wots_bytes - 1, path));
                assert!(!fits(l.xh, l.wots_bytes + 1, path));
                assert!(!fits(1, l.wots_bytes, path));
                assert!(!fits(6, l.wots_bytes, path));
                assert_eq!(l.wots_layers(), l.layers - usize::from(cached == 2));
                covered.insert((l.n, path, l.wots_bytes));
            }
        }
        assert_eq!(covered.len(), 6);
    }

    #[test]
    fn team_claim_boundaries_and_completions() {
        for jobs in [0, 1, 2, 23, 154, usize::MAX] {
            for i in [
                0,
                1,
                jobs.saturating_sub(1),
                jobs,
                jobs.saturating_add(1),
                usize::MAX,
            ] {
                assert_eq!(slh_control::successor(i, jobs), (i < jobs).then(|| i + 1));
                for written in [0, i, jobs, jobs.saturating_sub(1), usize::MAX] {
                    for failed in [true, false] {
                        assert_eq!(
                            slh_control::phase_complete(i, written, jobs, failed),
                            (i, written, failed) == (jobs, jobs, false)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn team_caller_alone_and_late_reader() {
        let round = Round::new(154);
        let writer = |counts: &Vec<AtomicUsize>, i: usize| {
            assert_eq!(counts[i].fetch_add(1, Relaxed), 0);
            true
        };
        round.drain(&writer);
        round.post((0..154).map(|_| AtomicUsize::new(0)).collect());
        let counts = round.finish(&writer).unwrap();
        round.drain(&writer);
        assert!(round.finish(&writer).is_none());
        assert!(counts.iter().all(|x| x.load(Relaxed) == 1));
    }

    #[test]
    fn team_each_ticket_once_under_contention() {
        for workers in [2, 8, 18] {
            let pool = Pool::new(workers).unwrap();
            for jobs in [0, 1, 7, 23, 154, 512] {
                let round = Round::new(jobs);
                round.post((0..jobs).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
                let work =
                    |counts: &Vec<AtomicUsize>, i: usize| counts[i].fetch_add(1, Relaxed) == 0;
                let counts = pool
                    .together(|| round.drain(&work), || round.finish(&work))
                    .unwrap();
                assert!(counts.iter().all(|x| x.load(Relaxed) == 1));
            }
        }
    }

    #[test]
    fn team_close_requires_the_last_write() {
        // A scoped OS thread is used here to force a particular interleaving.
        let sync = Barrier::new(2);
        let round = Round::new(1);
        round.post(());
        std::thread::scope(|scope| {
            scope.spawn(|| {
                round.drain(&|_, _| {
                    sync.wait();
                    false
                })
            });
            sync.wait();
            assert!(round.finish(&|_, _| panic!("duplicate claim")).is_none());
        });
        assert_eq!(round.next.load(Relaxed), 1);
        assert_eq!(round.writes.load(Relaxed), 0);
    }

    #[test]
    fn team_panicked_reader_cannot_close_successfully() {
        let round = Round::new(1);
        round.post(());
        let result = std::panic::catch_unwind(|| round.drain(&|_, _| panic!("interrupted")));
        assert!(result.is_err());
        assert!(round.finish(&|_, _| true).is_none());
    }
}
