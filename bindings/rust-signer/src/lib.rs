#![forbid(unsafe_code)]
//! A prototype scheduler for the existing Clever SLH-DSA kernels.

pub mod batch;
mod layout;
mod pool;
mod workspace;

pub use pq_native::{Parameters, Status};

use layout::Layout;
use pool::Pool;
use pq_native::{DIGEST_BYTES, Kernel, keygen, release};
use slh_control::{Gate, constructor, request};
use std::sync::{Mutex, TryLockError};
use subtle::ConstantTimeEq;
use workspace::{Epoch, Workspace, secret};
use zeroize::{Zeroize, Zeroizing};

pub struct Signer {
    // The pool field is dropped and its workers joined before key or cache destruction.
    pool: Pool,
    layout: Layout,
    sk: workspace::Secret,
    cache: workspace::Secret,
    work: Mutex<Workspace>,
}

impl Signer {
    pub fn new(params: Parameters, sk: &[u8], threads: usize, cached: u8) -> Result<Self, Status> {
        let layout = Layout::new(params, cached)?;
        if !constructor(layout.n, sk.len(), threads, cached) {
            return Err(Status::BadArgument);
        }
        let mut own_key = secret(sk.len())?;
        own_key.copy_from_slice(sk);
        let mut cache = secret(layout.cache_bytes)?;
        let pool = Pool::new(threads)?;
        let mut work = Workspace::new(layout)?;
        let valid = if cached == 0 && threads >= 8 && layout.xparts >= 8 {
            let mut epoch = Epoch(&mut work);
            epoch.check_top(
                &pool,
                layout,
                Kernel::new(params, &own_key).ok_or(Status::BadArgument)?,
            )
        } else {
            initialize_cache(&pool, layout, &own_key, &mut cache)
        };
        if !valid {
            return Err(Status::Fault);
        }
        Ok(Self {
            pool,
            layout,
            sk: own_key,
            cache,
            work: Mutex::new(work),
        })
    }

    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rand: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<usize, Status> {
        self.sign_with(msg, ctx, rand, output, |_| {}, |_| {})
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_with(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rand: Option<&[u8]>,
        output: &mut [u8],
        before_verification: impl FnOnce(&mut Workspace),
        before_release: impl FnOnce(&mut Workspace),
    ) -> Result<usize, Status> {
        let l = self.layout;
        let n = l.n;
        let (valid, span) = request(
            ctx.len(),
            rand.is_some(),
            rand.map_or(0, <[u8]>::len),
            n,
            output.len(),
            l.sig_bytes,
        );
        let output = &mut output[..span];
        if !valid {
            output.zeroize();
            return Err(Status::BadArgument);
        }
        let mut work = match self.work.try_lock() {
            Ok(work) => work,
            Err(TryLockError::WouldBlock) => return Err(Status::Busy),
            Err(TryLockError::Poisoned(_)) => {
                output.zeroize();
                return Err(Status::ThreadError);
            }
        };
        let mut epoch = Epoch(&mut work);
        let w = &mut *epoch;
        let zero = [0u8; 32];
        let randomness = rand.unwrap_or(&zero[..n]);
        let hedged = rand.is_some();
        let kernel = Kernel::new(l.params, &self.sk).unwrap();

        // A request that owns the workspace fails with a clean output even on unwind.
        let mut out = Output::new(output);
        let bound = (self.cache.is_empty()
            || bool::from(self.cache[..2 * n].ct_eq(&self.sk[2 * n..4 * n])))
            && kernel.prepare(l.cached, msg, ctx, randomness, hedged, &mut w.plan)
            && w.plan[2] == l.cached
            && {
                w.stage[..n].copy_from_slice(&w.plan[4..4 + n]);
                kernel.prepare_verification(
                    &w.plan,
                    msg,
                    ctx,
                    randomness,
                    hedged,
                    &w.stage,
                    &mut w.digest,
                )
            };
        let gate = Gate::start().advance(0, bound);
        let gate = if l.single_scope(self.pool.threads()) {
            w.run_team(
                &self.pool,
                l,
                kernel,
                &self.cache,
                gate,
                before_verification,
            )
            .ok_or(Status::Fault)?
        } else {
            let trees = gate.ready(1) && w.hash_trees(&self.pool, l, kernel, &self.cache);
            let gate = gate.advance(1, trees);
            let signed = gate.ready(2) && self.sign_wots(w, kernel);
            let gate = gate.advance(2, signed);
            if !gate.ready(3) {
                return Err(Status::Fault);
            }
            before_verification(w);
            if !slh_control::freeze(&mut w.sealed, &w.stage) {
                return Err(Status::Fault);
            }
            let gate = gate.advance(3, self.verify_slots(w, kernel));
            gate
        };
        if !gate.ready(4) {
            return Err(Status::Fault);
        }
        before_release(w);
        let mut rebound = Zeroizing::new([0u8; DIGEST_BYTES]);
        let rebound_ok = w.plan[2] == l.cached
            && kernel.prepare_verification(
                &w.plan,
                msg,
                ctx,
                randomness,
                hedged,
                &w.stage,
                &mut rebound,
            )
            && bool::from(w.digest.ct_eq(&*rebound));
        let permit = gate
            .authorize(
                rebound_ok,
                &w.diffs,
                l.layers,
                &w.stage,
                &w.sealed[..l.sig_bytes],
                l.sig_bytes,
            )
            .ok_or(Status::Fault)?;
        if !release(l.params, permit, out.bytes) {
            return Err(Status::Fault);
        }
        out.committed = true;
        Ok(l.sig_bytes)
    }

    fn sign_wots(&self, w: &mut Workspace, kernel: Kernel<'_>) -> bool {
        let l = self.layout;
        let plan = &w.plan;
        let inputs = &w.inputs;
        self.pool.ranges(
            &mut w.stage[l.ht_offset..l.ht_offset + l.wots_layers() * l.layer_bytes],
            l.layer_bytes,
            |layer, record| {
                let off = layer * l.n;
                kernel.wots(
                    plan,
                    layer as u32,
                    &inputs[off..off + l.n],
                    &mut record[..l.wots_bytes],
                )
            },
        )
    }

    fn verify_slots(&self, w: &mut Workspace, kernel: Kernel<'_>) -> bool {
        let stage = &w.sealed[..self.layout.sig_bytes];
        let digest = &w.digest;
        let l = self.layout;
        let inputs = &w.inputs[..l.layers * l.n];
        w.diffs.fill(1);
        self.pool.ranges(&mut w.diffs, 1, |slot, diff| {
            kernel.verify(slot as u32, digest, stage, inputs, &mut diff[0])
        })
    }

    /// Tracked Rust payload. Pool internals, allocator overhead and thread stacks
    /// are outside this count.
    pub fn tracked_bytes(&self) -> usize {
        self.sk.capacity()
            + self.cache.capacity()
            + self
                .work
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tracked_bytes()
    }
}

#[cfg(test)]
mod tests;

struct Output<'a> {
    bytes: &'a mut [u8],
    committed: bool,
}

impl<'a> Output<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            committed: false,
        }
    }
}

impl Drop for Output<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.bytes.zeroize();
        }
    }
}

fn initialize_cache(pool: &Pool, l: Layout, sk: &[u8], cache: &mut [u8]) -> bool {
    let n = l.n;
    if l.cached == 0 {
        let mut pk = Zeroizing::new([0u8; 64]);
        let mut regenerated = Zeroizing::new([0u8; 128]);
        return keygen(
            l.params,
            &mut pk[..2 * n],
            &mut regenerated[..4 * n],
            &sk[..n],
            &sk[n..2 * n],
            &sk[2 * n..3 * n],
        ) && bool::from(pk[..2 * n].ct_eq(&sk[2 * n..4 * n]));
    }

    let (tree_cache, links) = cache.split_at_mut(2 * n + l.trees * l.tree_bytes);
    tree_cache[..2 * n].copy_from_slice(&sk[2 * n..4 * n]);
    let trees = &mut tree_cache[2 * n..];
    let kernel = Kernel::new(l.params, sk).unwrap();
    if !pool.ranges(trees, l.tree_bytes, |entry, row| {
        kernel.cache_job(l.cached, 0, entry as u32, &[], row)
    }) || !bool::from(trees[..n].ct_eq(&sk[3 * n..4 * n]))
    {
        return false;
    }
    pool.ranges(links, l.wots_bytes, |entry, row| {
        let mut nodes = Zeroizing::new([0u8; 64]);
        let root = (1 + entry) * l.tree_bytes;
        let leaf = (l.leaves - 1 + entry) * n;
        nodes[..n].copy_from_slice(&trees[root..root + n]);
        nodes[n..2 * n].copy_from_slice(&trees[leaf..leaf + n]);
        kernel.cache_job(l.cached, 1, entry as u32, &nodes[..2 * n], row)
    })
}

/// Public measurement for one cache depth. Use representative workloads
/// from the same machine and parameter set for every available depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Construction and first complete signature, in nanoseconds.
    pub first_ns: u64,
    /// Incremental cost of another signature, in nanoseconds.
    pub warm_ns: u64,
}

/// Recommend a cache depth for the supplied number of signatures and
/// cache-only byte budget. The caller opts in by passing the returned depth
/// to Signer::new. No decision is returned if none of the measured profiles
/// fits, or if requests is zero. Ties favor the shallower cache.
pub fn plan_cache(
    params: Parameters,
    requests: u64,
    cache_budget: usize,
    profiles: [Option<Profile>; 3],
) -> Option<u8> {
    let [p0, p1, p2] = profiles.map(|p| p.map(|v| (v.first_ns, v.warm_ns)));
    let one = Layout::new(params, 1).ok()?.cache_bytes;
    let two = Layout::new(params, 2).ok()?.cache_bytes;
    slh_control::plan(requests, cache_budget, one, two, p0, p1, p2)
}
