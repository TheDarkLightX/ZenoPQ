//! Mathematical specification. No runtime handlers or native code.
use vstd::prelude::*;

verus! {
pub open spec fn valid_key(n: int, len: int, threads: int, cache: int) -> bool {
    (n == 16 || n == 24 || n == 32) && len == 4*n && 1 <= threads <= 18 && 0 <= cache <= 2
}

pub open spec fn accepts(ctx: int, hedged: bool, randomness: int, n: int,
                         capacity: int, size: int) -> bool {
    ctx <= 255 && (!hedged || randomness == n) && capacity >= size
}

pub open spec fn prefix(capacity: int, size: int) -> int {
    if capacity < size { capacity } else { size }
}

pub open spec fn signature(n: int, d: int, h: int, a: int, k: int) -> int {
    n * (1 + k * (1+a) + d * (2*n + 3 + h))
}

// Adjacent ranges share a cut. They split the remainder over the first lanes.
pub open spec fn boundary(jobs: int, lanes: int, i: int) -> int {
    i * (jobs / lanes) + if i < jobs % lanes { i } else { jobs % lanes }
}

pub open spec fn row(piece: int, twin: bool) -> int {
    2 * piece + if twin { 1int } else { 0int }
}

// State is the number of successful steps. Code 255 is terminal refusal.
// Steps 0..4 bind, reduce, sign, verify and rebind. Step 5 publishes.
pub open spec fn transition(state: int, step: int, ok: bool) -> int {
    if ok && state == step && 0 <= step < 6 { step + 1 } else { 255 }
}

pub open spec fn clean(diffs: Seq<u8>, d: int) -> bool {
    1 <= d <= 22 && diffs.len() == d+1 &&
        forall|i:int| 0 <= i < diffs.len() ==> diffs[i] == 0u8
}

pub open spec fn may_publish(state: int, rebound: bool, diffs: Seq<u8>, d: int,
                            stage: Seq<u8>, snapshot: Seq<u8>, size: int) -> bool {
    state == 4 && rebound && clean(diffs,d) &&
        0 < size && stage.len() == size && stage == snapshot
}
}
