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

verus! {
/// Table in the specification is independent of the arithmetic used to
/// compute actual buffer sizes.
pub open spec fn standard(set: int) -> (int, int, int, int, int, int) {
    if set == 1 || set == 7 { (16, 7, 9, 12, 14, 7856) }
    else if set == 2 || set == 8 { (16, 22, 3, 6, 33, 17088) }
    else if set == 3 || set == 9 { (24, 7, 9, 14, 17, 16224) }
    else if set == 4 || set == 10 { (24, 22, 3, 8, 33, 35664) }
    else if set == 5 || set == 11 { (32, 8, 8, 14, 22, 29792) }
    else if set == 6 || set == 12 { (32, 17, 4, 9, 35, 49856) }
    else { (0,0,0,0,0,0) }
}

pub open spec fn cache_size(c: int, n: int, leaves: int) -> int {
    let tree = (2*leaves-1)*n;
    if c == 0 { 0 }
    else if c == 1 { 2*n+tree }
    else { 2*n + (1+leaves)*tree + leaves*(2*n+3)*n }
}
}

verus! {
pub open spec fn tariff(first:int, warm:int, q:int) -> int {
    first + (q-1)*warm
}

pub open spec fn feasible(profile:Option<(u64,u64)>, bytes:int, cap:int, q:int) -> bool {
    q > 0 && profile.is_some() && bytes <= cap
}

pub open spec fn price(profile:Option<(u64,u64)>, q:int) -> int {
    match profile {
        Some((first,warm)) => tariff(first as int,warm as int,q),
        None => 0,
    }
}
}

verus! {
/// Root storage and snapshot have disjoint lifetimes. The live candidate
/// always has its own allocation.
pub open spec fn fits(capacity: int, roots: int, signature: int) -> bool {
    capacity >= roots && capacity >= signature
}

pub open spec fn image(bytes: Seq<u8>, candidate: Seq<u8>) -> bool {
    bytes.len() >= candidate.len() &&
    (forall |i:int| 0 <= i < candidate.len() ==> #[trigger] bytes[i] == candidate[i]) &&
    (forall |i:int| candidate.len() <= i < bytes.len() ==> #[trigger] bytes[i] == 0)
}
}

verus! {
pub open spec fn complete(claims: int, writes: int, required: int, failed: bool) -> bool {
    !failed && claims == required && writes == required
}
}

verus! {
/// Row order and slot dependencies for the uncached SHA2-128f pipeline.
pub open spec fn canonical(i: int, cut: int) -> int {
    if i < cut { i } else if i < cut + 66 { 88 + i - cut } else { i - 66 }
}
pub open spec fn position_of(row: int, cut: int) -> int {
    if row < cut { row } else if row < 88 { row + 66 } else { cut + row - 88 }
}
pub open spec fn owner(row: int) -> int { if row < 88 { 1 + row / 4 } else { 0 } }
pub open spec fn start_of(slot:int) -> int { if slot == 0 { 88 } else { 4*(slot-1) } }
pub open spec fn end_of(slot:int) -> int { if slot == 0 { 154 } else { 4*slot } }
pub open spec fn present(marks:Seq<u8>, lo:int, hi:int) -> bool {
    forall |i:int| lo <= i < hi ==> #[trigger] marks[i] == 1u8
}
}
