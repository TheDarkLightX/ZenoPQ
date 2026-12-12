mod team;
use crate::{Layout, Pool, Status};
use pq_native::{DIGEST_BYTES, Kernel, PLAN_BYTES, wipe_buffer};
use std::{
    mem::size_of,
    ops::{Deref, DerefMut},
    sync::Mutex,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_PATH: usize = 11 * 32;

/// Fixed-size storage with no operation that can resize or reallocate it.
/// The original native, non-elidable wipe covers the entire initialized span.
pub(crate) struct Secret(Vec<u8>);
impl Secret {
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }
}
impl Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        wipe_buffer(&mut self.0);
    }
}

pub(crate) fn secret(bytes: usize) -> Result<Secret, Status> {
    let mut output = Vec::new();
    output
        .try_reserve_exact(bytes)
        .map_err(|_| Status::NoMemory)?;
    output.resize(bytes, 0);
    Ok(Secret(output))
}

#[derive(Clone, Copy)]
struct Task {
    fors: bool,
    index: usize,
    part: usize,
    twin: bool,
}

impl Task {
    fn height(self, l: Layout) -> usize {
        if self.fors { l.fh } else { l.xh }
    }
    fn path_bytes(self, l: Layout) -> usize {
        (self.height(l) + usize::from(self.fors)) * l.n
    }

    fn path_offset(self, l: Layout) -> usize {
        if self.fors {
            l.n * (1 + self.index * (1 + l.fa))
        } else {
            l.ht_offset + self.index * l.layer_bytes + l.wots_bytes
        }
    }
}

/// Tickets and storage use the same family order. This makes every
/// n-byte output a final reduction row, independent of completion order.
#[derive(Clone, Copy)]
struct Forest {
    first_fors: bool,
    first: usize,
    second: usize,
    split: usize,
    bytes: usize,
}

impl Forest {
    fn new(l: Layout) -> Self {
        let f = l.fparts * l.fors_trees;
        let x = l.xparts * l.fresh;
        let first_fors = (1 << l.fh) * 3 > (1 << l.xh) * (2 * l.n + 3) * 16;
        let (first, second) = if first_fors { (f, x) } else { (x, f) };
        let (split, bytes) = slh_control::root_layout(first, second, l.n);
        Self {
            first_fors,
            first,
            second,
            split,
            bytes,
        }
    }

    fn task(self, l: Layout, ticket: usize) -> Task {
        let (leading, piece, twin) = slh_control::decode(ticket, self.first, self.second);
        let fors = leading == self.first_fors;
        let parts = if fors { l.fparts } else { l.xparts };
        Task {
            fors,
            index: piece / parts,
            part: piece % parts,
            twin,
        }
    }

    /// All output writers have joined before the caller splits this view.
    fn families(self, roots: &mut [u8]) -> (&mut [u8], &mut [u8]) {
        let (first, second) = roots.split_at_mut(self.split);
        if self.first_fors {
            (first, second)
        } else {
            (second, first)
        }
    }
}

pub(crate) struct Workspace {
    pub(crate) plan: [u8; PLAN_BYTES],
    pub(crate) digest: [u8; DIGEST_BYTES],
    pub(crate) stage: Secret,
    // Holds independent pairs of roots, then the immutable verification
    // snapshot after the last reduction. Never aliases the live candidate.
    pub(crate) sealed: Secret,
    pub(crate) inputs: Secret,
    pub(crate) diffs: Secret,
}

impl Workspace {
    pub(crate) fn planned_bytes(l: Layout) -> usize {
        size_of::<Self>()
            + l.sig_bytes
            + slh_control::capacity(Forest::new(l).bytes, l.sig_bytes)
            + (l.layers + 1) * (l.n + 1)
    }
    pub(crate) fn new(l: Layout) -> Result<Self, Status> {
        let capacity = slh_control::capacity(Forest::new(l).bytes, l.sig_bytes);
        Ok(Self {
            plan: [0; PLAN_BYTES],
            digest: [0; DIGEST_BYTES],
            stage: secret(l.sig_bytes)?,
            sealed: secret(capacity)?,
            inputs: secret((l.layers + 1) * l.n)?,
            diffs: secret(l.layers + 1)?,
        })
    }

    /// Top-tree index is zero for every message. The plan is derived
    /// from public zeros. Both independent reductions check PK.root.
    pub(crate) fn check_top(&mut self, pool: &Pool, l: Layout, k: Kernel<'_>) -> bool {
        let zeros = [0u8; 128];
        let dummy = Kernel::new(l.params, &zeros[..4 * l.n]).unwrap();
        let roots = &mut self.sealed[..2 * l.xparts * l.n];
        dummy.prepare(0, &[], &[], &zeros[..l.n], false, &mut self.plan)
            && self.plan[2] == 0
            && pool.ranges(roots, l.n, |id, root| {
                let mut unused = Zeroizing::new([0u8; 5 * 32]);
                k.tile(
                    &self.plan,
                    false,
                    l.xh as u32,
                    (l.layers - 1) as u32,
                    (id / 2) as u32,
                    true,
                    root,
                    &mut unused[..l.xh * l.n],
                )
            })
            && k.reduce_slot(
                &self.plan,
                l.layers as u32,
                l.xh as u32,
                roots,
                &[],
                &mut self.inputs[..l.n],
                &mut self.stage,
            )
    }

    pub(crate) fn hash_trees(
        &mut self,
        pool: &Pool,
        l: Layout,
        k: Kernel<'_>,
        cache: &[u8],
    ) -> bool {
        let plan = &self.plan;
        let forest = Forest::new(l);
        let n = l.n;
        let roots = &mut self.sealed[..forest.bytes];
        {
            // The sole shared writer only merges a public-length path.
            // All hashing runs outside the lock. A twin never contributes.
            let stage = Mutex::new(&mut self.stage[..]);
            if !pool.ranges(roots, n, |ticket, root| {
                let t = forest.task(l, ticket);
                let mut private = Zeroizing::new([0u8; MAX_PATH]);
                let path = &mut private[..t.path_bytes(l)];
                if !k.tile(
                    plan,
                    t.fors,
                    t.height(l) as u32,
                    t.index as u32,
                    t.part as u32,
                    t.twin,
                    root,
                    path,
                ) {
                    return false;
                }
                if !t.twin {
                    let off = t.path_offset(l);
                    let Ok(mut dst) = stage.lock() else {
                        return false;
                    };
                    slh_control::combine(&mut dst[off..off + path.len()], path);
                }
                true
            }) {
                return false;
            }
        }
        self.reduce(l, k, cache, forest)
    }

    fn reduce(&mut self, l: Layout, k: Kernel<'_>, cache: &[u8], forest: Forest) -> bool {
        let n = l.n;
        let plan = &self.plan;
        let roots = &mut self.sealed[..forest.bytes];
        let (fors, xmss) = forest.families(roots);
        let mut pair = Zeroizing::new([0u8; 64]);
        for tree in 0..l.fors_trees {
            let begin = tree * 2 * n * l.fparts;
            let rows = &mut fors[begin..begin + 2 * n * l.fparts];
            if l.fparts > 1 {
                let path = (2 + tree * (1 + l.fa)) * n;
                if !k.reduce_fors(
                    plan,
                    tree as u32,
                    rows,
                    &mut pair[..2 * n],
                    &mut self.stage[path..path + l.fa * n],
                ) {
                    return false;
                }
                rows[..2 * n].copy_from_slice(&pair[..2 * n]);
            }
            if !bool::from(rows[..n].ct_eq(&rows[n..2 * n])) {
                return false;
            }
        }

        for slot in 0..=l.layers {
            let roots = if slot == 0 {
                &fors[..]
            } else if slot <= l.fresh {
                let bytes = 2 * n * l.xparts;
                &xmss[(slot - 1) * bytes..slot * bytes]
            } else {
                &[]
            };
            if !k.reduce_slot(
                plan,
                slot as u32,
                l.xh as u32,
                roots,
                cache,
                &mut self.inputs[slot * n..(slot + 1) * n],
                &mut self.stage,
            ) {
                return false;
            }
        }
        true
    }

    pub(crate) fn tracked_bytes(&self) -> usize {
        self.stage.capacity()
            + self.sealed.capacity()
            + self.inputs.capacity()
            + self.diffs.capacity()
            + size_of::<Self>()
    }

    #[cfg(test)]
    pub(crate) fn scrubbed(&self) -> bool {
        [
            &self.plan[..],
            &self.digest,
            &self.stage,
            &self.sealed,
            &self.inputs,
            &self.diffs,
        ]
        .into_iter()
        .all(|bytes| bytes.iter().all(|&byte| byte == 0))
    }
}

pub(crate) struct Epoch<'a>(pub(crate) &'a mut Workspace);

impl Deref for Epoch<'_> {
    type Target = Workspace;
    fn deref(&self) -> &Workspace {
        self.0
    }
}

impl DerefMut for Epoch<'_> {
    fn deref_mut(&mut self) -> &mut Workspace {
        self.0
    }
}

impl Drop for Epoch<'_> {
    fn drop(&mut self) {
        wipe_buffer(&mut self.plan);
        wipe_buffer(&mut self.digest);
        wipe_buffer(&mut self.stage);
        wipe_buffer(&mut self.sealed);
        wipe_buffer(&mut self.inputs);
        wipe_buffer(&mut self.diffs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Parameters;
    use std::collections::BTreeSet;

    fn scoped_size(l: Layout) -> usize {
        Workspace::new(l).unwrap().sealed.len()
    }

    #[test]
    fn all_schedules_cover_each_primary_and_twin_once() {
        let mut checked = 0;
        for set in 1..=12 {
            for cached in 0..=2 {
                let l = Layout::new(Parameters::new(set).unwrap(), cached).unwrap();
                let mut expected = BTreeSet::new();
                for (fors, trees, parts) in
                    [(true, l.fors_trees, l.fparts), (false, l.fresh, l.xparts)]
                {
                    for index in 0..trees {
                        for part in 0..parts {
                            expected.insert((fors, index, part, false));
                            expected.insert((fors, index, part, true));
                        }
                    }
                }
                for workers in 1..=18 {
                    let forest = Forest::new(l);
                    let jobs = expected.len();
                    let groups = if workers == 1 { 1 } else { jobs };
                    let mut actual = BTreeSet::new();
                    let mut offset = 0;
                    let mut storage = vec![0u8; forest.bytes];
                    let mut claims = slh_control::Tickets::new(groups);
                    for group in 0..groups {
                        assert_eq!(claims.claim(), Some(group));
                        let (start, bytes) = slh_control::take_records(jobs, groups, group, l.n);
                        assert_eq!(start * l.n, offset);
                        for ticket in start..start + bytes / l.n {
                            let task = forest.task(l, ticket);
                            assert!(actual.insert((task.fors, task.index, task.part, task.twin)));
                            assert!(task.path_offset(l) + task.path_bytes(l) <= l.sig_bytes);
                            assert!(task.path_bytes(l) <= MAX_PATH);
                            let row = 2
                                * (task.index * if task.fors { l.fparts } else { l.xparts }
                                    + task.part)
                                + usize::from(task.twin);
                            let (f, x) = forest.families(&mut storage);
                            let family = if task.fors { f } else { x };
                            family[row * l.n..(row + 1) * l.n].fill(1);
                            assert!(
                                storage[ticket * l.n..(ticket + 1) * l.n]
                                    .iter()
                                    .all(|&x| x == 1)
                            );
                        }
                        offset += bytes;
                    }
                    assert_eq!(claims.claim(), None);
                    assert_eq!(offset, forest.bytes);
                    assert_eq!(storage, vec![1; forest.bytes]);
                    assert_eq!(scoped_size(l), forest.bytes.max(l.sig_bytes));
                    if std::env::var_os("PQ_LAYOUT_REPORT").is_some() {
                        println!(
                            "LAYOUT {set} {cached} {workers} {} {} {} {}",
                            l.sig_bytes,
                            l.fors_trees * l.fparts,
                            l.fresh * l.xparts,
                            scoped_size(l)
                        );
                    }
                    assert_eq!(expected, actual);
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 648);
    }
}
