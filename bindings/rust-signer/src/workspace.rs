use crate::{Layout, Pool, Status};
use pq_native::{DIGEST_BYTES, Kernel, PLAN_BYTES, wipe_buffer};
use std::{
    mem::size_of,
    ops::{Deref, DerefMut},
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
    data: usize,
}

impl Task {
    fn count(self, l: Layout) -> usize {
        if self.fors { l.fparts } else { l.xparts }
    }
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

/// The high-cost family goes first. No per-job pointer or index table.
fn families(l: Layout) -> (bool, usize, usize) {
    let f = l.fparts * l.fors_trees;
    let x = l.xparts * l.fresh;
    let fors_heavy = (1 << l.fh) * 3 > (1 << l.xh) * (2 * l.n + 3) * 16;
    if fors_heavy {
        (true, f, x)
    } else {
        (false, x, f)
    }
}

fn tasks(l: Layout, start: usize, end: usize) -> impl Iterator<Item = Task> {
    let (first_fors, first, second) = families(l);
    let mut offset = 0;
    (start..end).map(move |ticket| {
        let (leading, piece, twin) = slh_control::decode(ticket, first, second);
        let fors = leading == first_fors;
        let parts = if fors { l.fparts } else { l.xparts };
        let task = Task {
            fors,
            index: piece / parts,
            part: piece % parts,
            twin,
            data: offset,
        };
        offset += l.n + if twin { 0 } else { task.path_bytes(l) };
        task
    })
}

struct Shard {
    start: usize,
    end: usize,
    output: Secret,
}

impl Shard {
    fn compute(&mut self, l: Layout, kernel: Kernel<'_>, plan: &[u8; PLAN_BYTES]) -> bool {
        let mut unused = Zeroizing::new([0u8; MAX_PATH]);
        for task in tasks(l, self.start, self.end) {
            let path_len = task.path_bytes(l);
            let (root, path) = self.output[task.data..].split_at_mut(l.n);
            let path = if task.twin {
                &mut unused[..path_len]
            } else {
                &mut path[..path_len]
            };
            if !kernel.tile(
                plan,
                task.fors,
                task.height(l) as u32,
                task.index as u32,
                task.part as u32,
                task.twin,
                root,
                path,
            ) {
                return false;
            }
        }
        true
    }
}

pub(crate) struct Workspace {
    pub(crate) plan: [u8; PLAN_BYTES],
    pub(crate) digest: [u8; DIGEST_BYTES],
    pub(crate) stage: Secret,
    pub(crate) sealed: Secret,
    pub(crate) inputs: Secret,
    pub(crate) diffs: Secret,
    fors: Secret,
    xmss: Secret,
    shards: Vec<Shard>,
}

impl Workspace {
    pub(crate) fn new(l: Layout, threads: usize) -> Result<Self, Status> {
        let shards = plan_shards(l, threads)?;
        Ok(Self {
            plan: [0; PLAN_BYTES],
            digest: [0; DIGEST_BYTES],
            stage: secret(l.sig_bytes)?,
            sealed: secret(l.sig_bytes)?,
            inputs: secret((l.layers + 1) * l.n)?,
            diffs: secret(l.layers + 1)?,
            fors: secret(2 * l.n * l.fparts * l.fors_trees)?,
            xmss: secret(2 * l.n * l.xparts * l.fresh)?,
            shards,
        })
    }

    /// Top-tree index is zero for every message. The plan is derived
    /// from public zeros. Both independent reductions check PK.root.
    pub(crate) fn check_top(&mut self, pool: &Pool, l: Layout, k: Kernel<'_>) -> bool {
        let zeros = [0u8; 128];
        let dummy = Kernel::new(l.params, &zeros[..4 * l.n]).unwrap();
        let roots = &mut self.xmss[..2 * l.xparts * l.n];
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
        if !pool.ranges(&mut self.shards, 1, |_, list| list[0].compute(l, k, plan)) {
            return false;
        }
        self.collect_tree_parts(l);
        let plan = &self.plan;

        let n = l.n;
        let mut pair = Zeroizing::new([0u8; 64]);
        for tree in 0..l.fors_trees {
            let begin = tree * 2 * n * l.fparts;
            let rows = &mut self.fors[begin..begin + 2 * n * l.fparts];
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
                &self.fors[..]
            } else if slot <= l.fresh {
                let bytes = 2 * n * l.xparts;
                &self.xmss[(slot - 1) * bytes..slot * bytes]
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

    fn collect_tree_parts(&mut self, l: Layout) {
        for shard in &self.shards {
            for task in tasks(l, shard.start, shard.end) {
                let roots = if task.fors {
                    &mut self.fors
                } else {
                    &mut self.xmss
                };
                let index = 2 * (task.index * task.count(l) + task.part) + usize::from(task.twin);
                let root = &shard.output[task.data..task.data + l.n];
                roots[index * l.n..(index + 1) * l.n].copy_from_slice(root);

                // At most one primary tile writes a path in the upstream kernel.
                // With freshly scrubbed, disjoint paths, OR reconstructs those bytes
                // without branching on the selected tile.
                if !task.twin {
                    let off = task.path_offset(l);
                    let bytes = task.path_bytes(l);
                    let path = &shard.output[task.data + l.n..task.data + l.n + bytes];
                    slh_control::combine(&mut self.stage[off..off + bytes], path);
                }
            }
        }
    }

    pub(crate) fn tracked_bytes(&self) -> usize {
        self.stage.capacity()
            + self.sealed.capacity()
            + self.inputs.capacity()
            + self.diffs.capacity()
            + self.fors.capacity()
            + self.xmss.capacity()
            + self.shards.capacity() * size_of::<Shard>()
            + size_of::<Self>()
            + self
                .shards
                .iter()
                .map(|s| s.output.capacity())
                .sum::<usize>()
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
            &self.fors,
            &self.xmss,
        ]
        .into_iter()
        .chain(self.shards.iter().map(|s| &s.output[..]))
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
        wipe_buffer(&mut self.fors);
        wipe_buffer(&mut self.xmss);
        for shard in &mut self.shards {
            wipe_buffer(&mut shard.output);
        }
    }
}

fn plan_shards(l: Layout, workers: usize) -> Result<Vec<Shard>, Status> {
    let (_, first, second) = families(l);
    let jobs = 2 * (first + second);
    // Enough independent ranges to redistribute slow lanes. For a single
    // caller one range avoids queue and allocation costs.
    let count = if workers == 1 {
        1
    } else {
        (workers * 8).min(jobs)
    };
    let mut shards = Vec::new();
    shards
        .try_reserve_exact(count)
        .map_err(|_| Status::NoMemory)?;
    for lane in 0..count {
        let start = slh_control::cut(jobs, count, lane);
        let end = slh_control::cut(jobs, count, lane + 1);
        let bytes = tasks(l, start, end)
            .map(|t| l.n + if t.twin { 0 } else { t.path_bytes(l) })
            .sum();
        shards.push(Shard {
            start,
            end,
            output: secret(bytes)?,
        });
    }
    Ok(shards)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Parameters;
    use std::collections::BTreeSet;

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
                    let shards = plan_shards(l, workers).unwrap();
                    let mut actual = BTreeSet::new();
                    for shard in shards {
                        let mut end = 0;
                        for task in tasks(l, shard.start, shard.end) {
                            assert!(actual.insert((task.fors, task.index, task.part, task.twin)));
                            assert_eq!(task.data, end);
                            assert!(task.path_offset(l) + task.path_bytes(l) <= l.sig_bytes);
                            end += l.n + if task.twin { 0 } else { task.path_bytes(l) };
                        }
                        assert_eq!(end, shard.output.len());
                    }
                    assert_eq!(expected, actual);
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 648);
    }
}
