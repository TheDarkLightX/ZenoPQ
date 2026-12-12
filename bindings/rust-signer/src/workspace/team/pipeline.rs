//! Private preparation of WOTS records after individual reductions.
//! Only the caller installs records after every writer has left.
use super::{Forest, Gate, Kernel, Layout, Mutex, Pool, Round, View, Workspace, Zeroizing};
use slh_control::{arrive, pipeline_row, prepared, record_offsets, slot_range};
use subtle::ConstantTimeEq;

const CUT: usize = 88;
const ROWS: usize = 154;
const LAYERS: usize = 22;
const N: usize = 16;
const WOTS: usize = 35 * N;
const _: () = assert!(CUT <= 88);

struct Pending<'a> {
    w: &'a mut Workspace,
    rows: [u8; ROWS],
    reduced: [u8; LAYERS + 1],
    records: [u8; LAYERS],
}

impl<'a> Pending<'a> {
    fn new(w: &'a mut Workspace) -> Self {
        Self {
            w,
            rows: [0; ROWS],
            reduced: [0; LAYERS + 1],
            records: [0; LAYERS],
        }
    }

    // Called only by the last successful writer of this slot under the
    // publication lock. Slot zero has all 33 primary/twin FORS pairs.
    fn reduce(&mut self, slot: usize, k: Kernel<'_>) -> bool {
        if self.reduced[slot] != 0 {
            return false;
        }
        let (first, end) = slot_range(slot);
        let w = &mut *self.w;
        let roots = &w.sealed[first * N..end * N];
        if slot == 0 {
            for pair in roots.chunks_exact(2 * N) {
                if !bool::from(pair[..N].ct_eq(&pair[N..])) {
                    return false;
                }
            }
        }
        if !k.reduce_slot(
            &w.plan,
            slot as u32,
            2,
            roots,
            &[],
            &mut w.inputs[slot * N..(slot + 1) * N],
            &mut w.stage,
        ) {
            return false;
        }
        self.reduced[slot] = 1;
        true
    }

    fn store(&mut self, layer: usize, record: &[u8; WOTS]) -> bool {
        if layer >= LAYERS || self.reduced[layer] != 1 || self.records[layer] != 0 {
            return false;
        }
        let (offset, _) = record_offsets(layer);
        self.w.sealed[offset..offset + WOTS].copy_from_slice(record);
        self.records[layer] = 1;
        true
    }

    fn install(self, gate: Gate) -> Option<(&'a mut Workspace, Gate)> {
        let gate = gate.advance(1, prepared(&self.rows, &self.reduced, &self.records));
        if !gate.ready(2) {
            return None;
        }
        let w = self.w;
        for layer in 0..LAYERS {
            let (src, dst) = record_offsets(layer);
            w.stage[dst..dst + WOTS].copy_from_slice(&w.sealed[src..src + WOTS]);
        }
        let gate = gate.advance(2, true);
        if !gate.ready(3) {
            return None;
        }
        Some((w, gate))
    }
}

pub(super) fn run(
    w: &mut Workspace,
    pool: &Pool,
    l: Layout,
    k: Kernel<'_>,
    cache: &[u8],
    gate: Gate,
    before_verification: impl FnOnce(&mut Workspace),
) -> Option<Gate> {
    let forest = Forest::new(l);
    if !cache.is_empty()
        || forest.first_fors
        || forest.first != 44
        || forest.second != 33
        || l.n != N
        || l.layers != LAYERS
        || l.xh != 2
        || l.fh != 6
        || l.ht_offset != 3712
        || l.layer_bytes != 608
        || l.wots_bytes != WOTS
        || w.sealed.len() != 17088
        || w.stage.len() != 17088
    {
        return None;
    }
    let plan = Zeroizing::new(w.plan);
    let trees = Round::new(ROWS);
    let verifying = Round::new(LAYERS + 1);
    #[cfg(test)]
    let cut = tests::ORDER.get();
    #[cfg(not(test))]
    let cut = CUT;
    let tile = |state: &Mutex<Pending<'_>>, i| {
        let row = pipeline_row(i, cut);
        let t = forest.task(l, row);
        let mut root = Zeroizing::new([0u8; N]);
        let mut temp = Zeroizing::new([0u8; 7 * N]);
        let path = &mut temp[..t.path_bytes(l)];
        if !k.tile(
            &plan,
            t.fors,
            t.height(l) as u32,
            t.index as u32,
            t.part as u32,
            t.twin,
            &mut *root,
            path,
        ) {
            return false;
        }

        let mut input = Zeroizing::new([0u8; N]);
        let slot = {
            let mut pending = state.lock().unwrap();
            pending.w.sealed[row * N..(row + 1) * N].copy_from_slice(&*root);
            if !t.twin {
                let off = t.path_offset(l);
                slh_control::combine(&mut pending.w.stage[off..off + path.len()], path);
            }
            let Some((slot, ready)) = arrive(&mut pending.rows, row) else {
                return false;
            };
            if !ready {
                return true;
            }
            if !pending.reduce(slot, k) {
                return false;
            }
            if slot == LAYERS {
                return true;
            }
            input.copy_from_slice(&pending.w.inputs[slot * N..(slot + 1) * N]);
            slot
        };
        // An in-flight WOTS job retains its tree read lease. The phase
        // cannot close until the private result is stored successfully.
        let mut record = Zeroizing::new([0u8; WOTS]);
        k.wots(&plan, slot as u32, &*input, &mut *record)
            && state.lock().unwrap().store(slot, &record)
    };
    let verify = |view: &View<'_>, slot| view.check(k, slot);
    trees.post(Mutex::new(Pending::new(w)));
    pool.together(
        || {
            trees.drain(&tile);
            if verifying.ready() {
                verifying.drain(&verify);
            }
        },
        || {
            let pending = trees.finish(&tile)?.into_inner().unwrap();
            let (w, gate) = pending.install(gate)?;
            before_verification(w);
            verifying.post(View::freeze(w, l)?);
            verifying.finish(&verify)?;
            Some(gate.advance(3, true))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Parameters, Signer};
    use pq_native::{keygen, sign_reference, verify_reference};
    use std::cell::Cell;
    thread_local! { pub(super) static ORDER: Cell<usize> = const { Cell::new(CUT) }; }

    #[test]
    fn pipeline_reference_for_every_block_position() {
        let p = Parameters::new(2).unwrap();
        let (mut pk, mut sk) = ([0; 32], [0; 64]);
        assert!(keygen(p, &mut pk, &mut sk, &[11; 16], &[22; 16], &[33; 16]));
        let signer = Signer::new(p, &sk, 8, 0).unwrap();
        let msg = b"independent scheduler check";
        let ctx = &[42; 255];
        let mut expected = vec![0; p.signature_bytes()];
        let mut output = vec![0; expected.len()];
        let seed = [55; 16];
        for rng in [None, Some(seed.as_slice())] {
            assert!(sign_reference(p, &sk, msg, ctx, rng, &mut expected));
            for cut in 0..=88 {
                ORDER.set(cut);
                assert_eq!(signer.sign(msg, ctx, rng, &mut output), Ok(expected.len()));
                assert_eq!(output, expected);
                assert!(verify_reference(p, &pk, msg, ctx, &output));
                assert!(signer.work.lock().unwrap().scrubbed());
            }
        }
        ORDER.set(CUT);
    }

    #[test]
    fn pipeline_omissions_leave_stage_intact() {
        let l = Layout::new(Parameters::new(2).unwrap(), 0).unwrap();
        let mut w = Workspace::new(l).unwrap();
        w.stage.fill(0x9b);
        w.sealed.fill(0x73);
        for missing in 0..199 {
            let mut state = Pending::new(&mut w);
            state.rows.fill(1);
            state.reduced.fill(1);
            state.records.fill(1);
            match missing {
                0..=153 => state.rows[missing] = 0,
                154..=176 => state.reduced[missing - 154] = 0,
                _ => state.records[missing - 177] = 0,
            }
            assert!(state.install(Gate::start().advance(0, true)).is_none());
            assert!(w.stage.iter().all(|&x| x == 0x9b));
        }
        let mut state = Pending::new(&mut w);
        assert!(!state.store(0, &[5; WOTS]));
        state.reduced.fill(1);
        state.rows.fill(1);
        assert!(!state.store(22, &[5; WOTS]));
        for layer in (0..22).rev() {
            assert!(state.store(layer, &[layer as u8; WOTS]));
            assert!(!state.store(layer, &[0x74; WOTS]));
        }
        assert!(state.w.sealed[..2464].iter().all(|&x| x == 0x73));
        assert!(state.w.sealed[14784..].iter().all(|&x| x == 0x73));
        let (w, gate) = state.install(Gate::start().advance(0, true)).unwrap();
        assert!(gate.ready(3));
        for (i, &b) in w.stage.iter().enumerate() {
            let value = if i < 3712 || (i - 3712) % 608 >= 560 {
                0x9b
            } else {
                ((i - 3712) / 608) as u8
            };
            assert_eq!(b, value);
        }
    }

    #[test]
    fn pipeline_readiness_under_permutation_and_duplicate_arrivals() {
        for cut in 0..=88 {
            let mut expected: Vec<_> = (0..88).collect();
            expected.splice(cut..cut, 88..154);
            let actual: Vec<_> = (0..154).map(|i| pipeline_row(i, cut)).collect();
            assert_eq!(actual, expected);
            for jump in [1, 17, 59, 153] {
                let mut seen = [0u8; 154];
                let mut remaining = [4u8; 23];
                remaining[0] = 66;
                for i in 0..154 {
                    let r = actual[(i * jump) % 154];
                    let slot = if r >= 88 { 0 } else { 1 + r / 4 };
                    remaining[slot] -= 1;
                    assert_eq!(arrive(&mut seen, r), Some((slot, remaining[slot] == 0)));
                    let before = seen;
                    assert_eq!(arrive(&mut seen, r), None);
                    assert_eq!(before, seen);
                }
                assert_eq!(remaining, [0; 23]);
                assert_eq!(seen, [1; 154]);
            }
        }
        for len in [0, 153, 154, 155] {
            let mut marks = vec![0; len];
            for id in [154, usize::MAX] {
                assert_eq!(arrive(&mut marks, id), None);
            }
            if len != 154 {
                assert_eq!(arrive(&mut marks, 0), None);
            }
            assert!(marks.iter().all(|&v| v == 0));
        }
    }
}
