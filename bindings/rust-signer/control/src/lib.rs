#![forbid(unsafe_code)]
//! The checked control functions are used directly by the Rust signer.
use vstd::prelude::*;
pub mod contract;
#[allow(unused_imports)]
use contract::*;

verus! {
pub fn constructor(n: usize, len: usize, threads: usize, cache: u8) -> (ok: bool)
    ensures ok == valid_key(n as int, len as int, threads as int, cache as int),
{
    (n == 16 || n == 24 || n == 32) && len == 4*n && threads > 0 && threads <= 18 && cache <= 2
}
}

verus! {

/// Returns the admission decision and the only prefix that may be changed.
pub fn request(ctx: usize, hedged: bool, randomness: usize, n: usize,
               capacity: usize, size: usize) -> (result: (bool, usize))
    ensures
        result.0 == accepts(ctx as int, hedged, randomness as int, n as int, capacity as int, size as int),
        result.1 == prefix(capacity as int, size as int),
        result.1 <= capacity,
        result.0 ==> result.1 == size,
{
    (ctx <= 255 && (!hedged || randomness == n) && capacity >= size,
     if capacity < size { capacity } else { size })
}

pub fn signature_bytes(n: usize, d: usize, h: usize, a: usize, k: usize) -> (r: usize)
    requires 1 <= n <= 32, 1 <= d <= 22, 1 <= h <= 9, 1 <= a <= 14, 1 <= k <= 35,
    ensures r == signature(n as int,d as int,h as int,a as int,k as int), 0 < r <= 70336,
{
    assert(1 <= k * (1+a) <= 525) by (nonlinear_arith)
        requires 1 <= k <= 35, 1 <= a <= 14;
    assert(1 <= d * (2*n+3+h) <= 1672) by (nonlinear_arith)
        requires 1 <= d <= 22, 1 <= n <= 32, 1 <= h <= 9;
    let words = 1 + k * (1+a) + d * (2*n+3+h);
    assert(1 <= n * words <= 70336) by (nonlinear_arith)
        requires 1 <= n <= 32, 1 <= words <= 2198;
    n * words
}

proof fn cut_bounds(jobs: int, lanes: int, i: int)
    requires jobs >= 0, 0 < lanes, 0 <= i <= lanes,
    ensures
        0 <= i * (jobs / lanes) <= boundary(jobs,lanes,i) <= jobs,
        i == 0 ==> boundary(jobs,lanes,i) == 0,
        i == lanes ==> boundary(jobs,lanes,i) == jobs,
        i < lanes ==> boundary(jobs,lanes,i) <= boundary(jobs,lanes,i+1),
        i < lanes ==> jobs/lanes <= boundary(jobs,lanes,i+1)-boundary(jobs,lanes,i) <= jobs/lanes+1,
{
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(jobs,lanes);
    vstd::arithmetic::div_mod::lemma_mod_bound(jobs,lanes);
    let q = jobs / lanes;
    assert(q >= 0);
    vstd::arithmetic::mul::lemma_mul_inequality(0,i,q);
    vstd::arithmetic::mul::lemma_mul_inequality(i,lanes,q);
    assert((i+1)*q == i*q+q) by (nonlinear_arith);
}

/// Computed over records, never byte offsets. The same cut ends one range
/// and begins the next. Endpoints include zero-length batches.
pub fn cut(jobs: usize, lanes: usize, i: usize) -> (r: usize)
    requires 0 < lanes, i <= lanes,
    ensures
        r == boundary(jobs as int, lanes as int, i as int),
        r <= jobs,
        i == 0 ==> r == 0,
        i == lanes ==> r == jobs,
        i < lanes ==> r <= boundary(jobs as int, lanes as int, i+1),
{
    proof { cut_bounds(jobs as int, lanes as int, i as int); }
    let tail = jobs % lanes;
    i * (jobs / lanes) + if i < tail { i } else { tail }
}

proof fn locate(jobs:int, lanes:int, job:int, from:int) -> (i:int)
    requires 0 <= job < jobs, 0 < lanes, 0 <= from <= lanes, boundary(jobs,lanes,from) <= job,
    ensures 0 <= i < lanes, boundary(jobs,lanes,i) <= job < boundary(jobs,lanes,i+1),
    decreases lanes-from,
{
    cut_bounds(jobs,lanes,lanes);
    if job < boundary(jobs,lanes,from+1) { from }
    else { locate(jobs,lanes,job,from+1) }
}

pub proof fn one_owner(jobs: int, lanes: int, job: int) -> (i: int)
    requires 0 <= job < jobs, 0 < lanes,
    ensures
        0 <= i < lanes,
        boundary(jobs, lanes, i) <= job < boundary(jobs, lanes, i+1),
        forall|j:int| 0 <= j < lanes &&
            #[trigger] boundary(jobs,lanes,j) <= job < boundary(jobs,lanes,j+1) ==> i == j,
{
    cut_bounds(jobs,lanes,0);
    cut_bounds(jobs,lanes,lanes);
    let i = locate(jobs,lanes,job,0);
    assert forall|j:int| 0 <= j < lanes &&
            #[trigger] boundary(jobs,lanes,j) <= job < boundary(jobs,lanes,j+1) implies i == j by {
        if i < j { monotone(jobs,lanes,i+1,j); }
        if j < i { monotone(jobs,lanes,j+1,i); }
    }
    i
}

proof fn monotone(jobs:int, lanes:int, i:int, j:int)
    requires jobs >= 0, lanes > 0, 0 <= i <= j <= lanes,
    ensures boundary(jobs,lanes,i) <= boundary(jobs,lanes,j),
{
    assert(jobs/lanes >= 0);
    vstd::arithmetic::mul::lemma_mul_inequality(i,j,jobs/lanes);
}

/// Tickets for the first family precede those for the second family.
/// Return (belongs to first family, local piece, twin).
pub fn decode(ticket: usize, first: usize, _second: usize) -> (r: (bool, usize, bool))
    requires ticket < 2*(first+_second),
    ensures
        r.0 == (ticket < 2*first),
        r.0 ==> r.1 < first && row(r.1 as int,r.2) == ticket,
        !r.0 ==> r.1 < _second && 2*first + row(r.1 as int,r.2) == ticket,
{
    let tile = ticket / 2;
    let twin = ticket % 2 == 1;
    if tile < first { (true,tile,twin) } else { (false,tile-first,twin) }
}

pub proof fn inverse(first:int, second:int, family:bool, piece:int, twin:bool)
    requires first >= 0, second >= 0, 0 <= piece < (if family {first} else {second}),
    ensures
        ({
            let ticket = row(piece,twin) + if family {0int} else {2*first};
            &&& 0 <= ticket < 2*(first+second)
            &&& (ticket / 2 < first) == family
            &&& ticket / 2 == piece + if family {0int} else {first}
            &&& (ticket % 2 == 1) == twin
        }),
{}

}

verus! {

proof fn or_zero(a: u8, b: u8)
    ensures (a | b == 0u8) == (a == 0u8 && b == 0u8),
            a | 0u8 == a, 0u8 | a == a, (a ^ b == 0u8) == (a == b),
{
    assert((a | b == 0u8) == (a == 0u8 && b == 0u8)) by (bit_vector);
    assert(a | 0u8 == a) by (bit_vector);
    assert(0u8 | a == a) by (bit_vector);
    assert((a ^ b == 0u8) == (a == b)) by (bit_vector);
}

/// A tile may contribute only to its own path. This lemma and the loop
/// postcondition cover either order when at most one input is nonzero.
pub fn combine(dst: &mut [u8], src: &[u8])
    requires old(dst)@.len() == src@.len(),
    ensures
        final(dst)@.len() == src@.len(),
        forall|i:int| 0 <= i < src@.len() ==>
            #[trigger] final(dst)@[i] == (old(dst)@[i] | src@[i]),
        forall|i:int| 0 <= i < src@.len() && src@[i] == 0 ==>
            #[trigger] final(dst)@[i] == old(dst)@[i],
        forall|i:int| 0 <= i < src@.len() && old(dst)@[i] == 0 ==>
            #[trigger] final(dst)@[i] == src@[i],
{
    let mut i = 0usize;
    while i < src.len()
        invariant
            i <= src@.len(), dst@.len() == src@.len(), old(dst)@.len() == src@.len(),
            forall|j:int| 0 <= j < i ==> #[trigger] dst@[j] == (old(dst)@[j] | src@[j]),
            forall|j:int| 0 <= j < i && src@[j] == 0 ==> #[trigger] dst@[j] == old(dst)@[j],
            forall|j:int| 0 <= j < i && old(dst)@[j] == 0 ==> #[trigger] dst@[j] == src@[j],
            forall|j:int| i <= j < src@.len() ==> #[trigger] dst@[j] == old(dst)@[j],
        decreases src.len() - i,
    {
        proof {
            assert(dst@[i as int] == old(dst)@[i as int]);
            or_zero(dst@[i as int],src@[i as int]);
            or_zero(src@[i as int],dst@[i as int]);
        }
        dst[i] = dst[i] | src[i];
        i += 1;
    }
}

/// Public lengths may fail early. All bytes of equal-length inputs are read.
pub fn equal(a: &[u8], b: &[u8]) -> (r: bool)
    ensures r == (a@ == b@),
{
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len()
        invariant
            i <= a@.len() == b@.len(),
            (diff == 0) == (forall|j:int| 0 <= j < i ==> a@[j] == b@[j]),
        decreases a.len() - i,
    {
        proof {
            or_zero(a@[i as int],b@[i as int]);
            or_zero(diff, a@[i as int] ^ b@[i as int]);
        }
        diff = diff | (a[i] ^ b[i]);
        i += 1;
    }
    if diff == 0 { assert(a@ =~= b@); }
    diff == 0
}

pub fn all_verified(diffs: &[u8], d: usize) -> (r: bool)
    ensures r == clean(diffs@, d as int),
{
    if d == 0 || d > 22 || diffs.len() != d+1 { return false; }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < diffs.len()
        invariant
            i <= diffs@.len(),
            (diff == 0) == (forall|j:int| 0 <= j < i ==> diffs@[j] == 0),
        decreases diffs.len() - i,
    {
        proof { or_zero(diff, diffs@[i as int]); }
        diff = diff | diffs[i];
        i += 1;
    }
    diff == 0
}

pub struct Gate { state: u8 }
/// This non-cloneable capability can only be constructed by authorize.
pub struct Permit<'a> { gate: Gate, snapshot: &'a [u8], diffs: &'a [u8] }

impl Gate {
    pub closed spec fn position(&self) -> int { self.state as int }

    pub fn start() -> (r: Self)
        ensures r.position() == 0,
    { Self { state: 0 } }

    pub fn ready(&self, step: u8) -> (r: bool)
        ensures r == (self.position() == step && step <= 4),
    { self.state == step && step <= 4 }

    pub fn advance(self, step: u8, ok: bool) -> (r: Self)
        requires step <= 3,
        ensures
            r.position() == transition(self.position(),step as int,ok),
            r.position() == step+1 <==> self.position() == step && ok,
            (!ok || self.position() == 255) ==> r.position() == 255,
    {
        Self { state: if self.state == step && ok { step + 1 } else { 255 } }
    }

    pub fn authorize<'a>(self, rebound: bool, diffs: &'a [u8], d: usize,
                     stage: &[u8], snapshot: &'a [u8], size: usize) -> (r: Option<Permit<'a>>)
        ensures
            r.is_some() == may_publish(self.position(), rebound, diffs@, d as int,
                                       stage@, snapshot@, size as int),
            r.is_some() ==> r.unwrap().valid() && r.unwrap().bytes() == stage@ &&
                              r.unwrap().checks() == diffs@,
    {
        let matched = equal(stage,snapshot);
        let checked = all_verified(diffs,d);
        if self.state == 4 && rebound && size > 0 && stage.len() == size && matched && checked {
            Some(Permit { gate: Self { state: 5 }, snapshot, diffs })
        } else {
            None
        }
    }
}

impl<'a> Permit<'a> {
    pub closed spec fn bytes(&self) -> Seq<u8> { self.snapshot@ }
    pub closed spec fn checks(&self) -> Seq<u8> { self.diffs@ }

    pub fn snapshot(&self) -> (r: &[u8])
        ensures r@ == self.bytes(),
    { self.snapshot }

    pub fn diffs(&self) -> (r: &[u8])
        ensures r@ == self.checks(),
    { self.diffs }

    pub closed spec fn valid(&self) -> bool { self.gate.state == 5 }

    pub fn finish(self, released: bool, output: &[u8]) -> (r: bool)
        ensures r == (self.valid() && released && output@ == self.bytes()),
    {
        let matched = equal(output, self.snapshot);
        self.gate.state == 5 && released && matched
    }
}

pub proof fn sequence(bind: bool, trees: bool, sign: bool, verify: bool, rebind: bool,
                      diffs: Seq<u8>, d: int, stage: Seq<u8>, snapshot: Seq<u8>, size: int)
    ensures
        ({
            let a = transition(0,0,bind);
            let b = transition(a,1,trees);
            let c = transition(b,2,sign);
            let e = transition(c,3,verify);
            may_publish(e,rebind,diffs,d,stage,snapshot,size) ==
                (bind && trees && sign && verify && rebind && clean(diffs,d) &&
                 size > 0 && stage.len() == size && stage == snapshot)
        }),
{}
}

verus! {
pub fn geometry(set: u8) -> (r:(usize,usize,usize,usize,usize,usize))
    ensures
        (r.0 as int,r.1 as int,r.2 as int,r.3 as int,r.4 as int,r.5 as int) == standard(set as int),
        (1 <= set <= 12) == (r.5 != 0),
        1 <= set <= 12 ==> r.5 == signature(r.0 as int,r.1 as int,r.2 as int,r.3 as int,r.4 as int),
{
    if set == 0 || set > 12 { return (0,0,0,0,0,0); }
    let shape = if set > 6 { set - 6 } else { set };
    let (n,d,h,a,k):(usize,usize,usize,usize,usize) =
        match shape {
            1 => (16,7,9,12,14),
            2 => (16,22,3,6,33),
            3 => (24,7,9,14,17),
            4 => (24,22,3,8,33),
            5 => (32,8,8,14,22),
            _ => (32,17,4,9,35),
        };
    let size = signature_bytes(n,d,h,a,k);
    // Split the nonlinear size calculation into the six public geometries.
    proof {
        if shape == 1 { assert(size == 7856); }
        else if shape == 2 { assert(size == 17088); }
        else if shape == 3 { assert(size == 16224); }
        else if shape == 4 { assert(size == 35664); }
        else if shape == 5 { assert(size == 29792); }
        else { assert(shape == 6 && size == 49856); }
    }
    (n,d,h,a,k,size)
}

/// Tree count, one full tree, WOTS width, complete cache.
pub fn cache_layout(c:u8,n:usize,leaves:usize) -> (r:(usize,usize,usize,usize))
    requires c <= 2, 1 <= n <= 32, 1 <= leaves <= 512,
    ensures
        r.0 == (if c == 2 { 1+leaves } else { c as int }),
        r.1 == (2*leaves-1)*n,
        r.2 == (2*n+3)*n,
        r.3 == cache_size(c as int,n as int,leaves as int),
        r.3 <= 17891360,
{
    let trees = if c == 2 { 1+leaves } else { c as usize };
    assert(1 <= (2*leaves-1)*n <= 32736) by (nonlinear_arith)
        requires 1 <= leaves <= 512, 1 <= n <= 32;
    let tree = (2*leaves-1)*n;
    assert((2*n+3)*n <= 2144) by (nonlinear_arith) requires 1 <= n <= 32;
    let wots = (2*n+3)*n;
    assert(trees*tree <= 16793568) by (nonlinear_arith)
        requires trees <= 513, tree <= 32736;
    assert(leaves*wots <= 1097728) by (nonlinear_arith)
        requires leaves <= 512, wots <= 2144;
    assert(leaves * ((2*n+3)*n) == leaves * (2*n+3)*n) by (nonlinear_arith);
    let bytes = if c == 0 { 0 } else {
        2*n + trees*tree + if c == 2 { leaves*wots } else { 0 }
    };
    if c == 1 { assert(trees == 1); assert(trees*tree == tree) by (nonlinear_arith) requires trees == 1; }
    if c == 2 { assert(trees*tree == (1+leaves)*((2*leaves-1)*n));
        assert(leaves*wots == leaves*(2*n+3)*n); }
    (trees,tree,wots,bytes)
}

/// A disjoint, in-bounds record range. Used to split the shared job queue.
pub fn take_records(jobs:usize, groups:usize, group:usize, stride:usize) -> (r:(usize,usize))
    requires
        0 < groups, group < groups, 0 < stride, jobs * stride <= usize::MAX,
    ensures
        r.0 == boundary(jobs as int,groups as int,group as int),
        r.0 <= jobs,
        r.1 == (boundary(jobs as int,groups as int,group+1)-r.0)*stride,
        r.1 <= (jobs-r.0)*stride,
{
    let first = cut(jobs,groups,group);
    let end = cut(jobs,groups,group+1);
    proof {
        vstd::arithmetic::mul::lemma_mul_inequality(end-first,jobs-first,stride as int);
        vstd::arithmetic::mul::lemma_mul_inequality(jobs-first,jobs as int,stride as int);
    }
    (first,(end-first)*stride)
}
}

verus! {
fn score(p:Option<(u64,u64)>,bytes:usize,cap:usize,q:u64) -> (s:u128)
    ensures
        feasible(p,bytes as int,cap as int,q as int) == (s < u128::MAX),
        s < u128::MAX ==> s == price(p,q as int),
{
    if bytes > cap || q == 0 { return u128::MAX; }
    match p {
        None => u128::MAX,
        Some((first,warm)) => {
            assert(0 <= (q-1)*warm <= 18446744073709551614int * 18446744073709551615int)
                by (nonlinear_arith) requires 1 <= q <= u64::MAX, 0 <= warm <= u64::MAX;
            (first as u128) + ((q-1) as u128)*(warm as u128)
        },
    }
}

/// Overflow-free minimum for three optional profiles. Missing measurements
/// cannot win, and the sentinel is strictly beyond every feasible price.
pub fn plan(q:u64, cap:usize, bytes1:usize, bytes2:usize, p0:Option<(u64,u64)>,
            p1:Option<(u64,u64)>, p2:Option<(u64,u64)>) -> (choice:Option<u8>)
    ensures
        ({
            let a = feasible(p0,0,cap as int,q as int);
            let b = feasible(p1,bytes1 as int,cap as int,q as int);
            let c = feasible(p2,bytes2 as int,cap as int,q as int);
            let x = price(p0,q as int);
            let y = price(p1,q as int);
            let z = price(p2,q as int);
            &&& choice.is_some() == (a || b || c)
            &&& (choice == Some(0u8)) == (a && (!b || x <= y) && (!c || x <= z))
            &&& (choice == Some(1u8)) == (b && (!a || y < x) && (!c || y <= z))
            &&& (choice == Some(2u8)) == (c && (!a || z < x) && (!b || z < y))
            &&& (choice.is_some() ==> choice.unwrap() <= 2)
        }),
{
    let x = score(p0,0,cap,q);
    let y = score(p1,bytes1,cap,q);
    let z = score(p2,bytes2,cap,q);
    if x <= y && x <= z {
        if x == u128::MAX { None } else { Some(0) }
    } else if y <= z { Some(1) }
    else { Some(2) }
}
}

verus! {
/// Minimal common capacity for two non-overlapping phases.
/// The live candidate is always stored separately.
pub fn capacity(roots:usize, size:usize) -> (r:usize)
    ensures
        fits(r as int,roots as int,size as int),
        forall |k:int| #[trigger] fits(k,roots as int,size as int) ==> k >= r,
        r == roots || r == size,
{
    if roots > size { roots } else { size }
}

/// The largest public family has at most 35 * 16 pieces, with two
/// independently computed roots per piece and at most 32 bytes per root.
pub fn root_layout(first:usize, second:usize, n:usize) -> (r:(usize,usize))
    requires first <= 560, second <= 560, 1 <= n <= 32,
    ensures
        r.0 == 2*first*n,
        r.1 == 2*(first+second)*n,
        r.0 <= r.1 <= 71680,
        r.1 - r.0 == 2*second*n,
{
    assert(0 <= 2*first*n <= 35840) by (nonlinear_arith) requires first <= 560, 1 <= n <= 32;
    assert(0 <= 2*second*n <= 35840) by (nonlinear_arith) requires second <= 560, 1 <= n <= 32;
    assert(2*first*n + 2*second*n == 2*(first+second)*n) by (nonlinear_arith);
    let left=2*first*n;
    (left,left+2*second*n)
}

/// A successful freeze overwrites all earlier root bytes, including
/// bytes outside the public signature span. On refusal nothing changes.
pub fn freeze(dst:&mut [u8], candidate:&[u8]) -> (ok:bool)
    ensures
        final(dst)@.len() == old(dst)@.len(),
        ok == (candidate@.len() <= old(dst)@.len()),
        ok ==> image(final(dst)@,candidate@),
        !ok ==> final(dst)@ == old(dst)@,
{
    if dst.len() < candidate.len() { return false; }
    let mut i=0usize;
    while i < candidate.len()
        invariant
            dst@.len() == old(dst)@.len(),
            i <= candidate@.len() <= dst@.len(),
            forall |j:int| 0 <= j < i ==> #[trigger] dst@[j] == candidate@[j],
        decreases candidate.len()-i,
    {
        dst[i]=candidate[i];
        i+=1;
    }
    while i < dst.len()
        invariant
            dst@.len() == old(dst)@.len(),
            candidate@.len() <= i <= dst@.len(),
            forall |j:int| 0 <= j < candidate@.len() ==> #[trigger] dst@[j] == candidate@[j],
            forall |j:int| candidate@.len() <= j < i ==> #[trigger] dst@[j] == 0u8,
        decreases dst.len()-i,
    {
        dst[i]=0;
        i+=1;
    }
    true
}
}

verus! {
/// Owned by the request queue. All claims run under the queue's mutex.
/// u denotes the index of the next unclaimed record.
pub struct Tickets { u: usize, limit: usize }
impl Tickets {
    pub closed spec fn issued(&self) -> int { self.u as int }
    pub closed spec fn total(&self) -> int { self.limit as int }

    pub fn new(jobs: usize) -> (r:Self)
        ensures r.issued() == 0, r.total() == jobs,
    { Self {u:0,limit:jobs} }

    pub fn claim(&mut self) -> (r:Option<usize>)
        ensures
            final(self).total() == old(self).total(),
            r.is_some() == (old(self).issued() < old(self).total()),
            r.is_some() ==> r.unwrap() == old(self).issued() && r.unwrap() < old(self).total(),
            r.is_some() ==> final(self).issued() == old(self).issued()+1,
            r.is_none() ==> final(self).issued() == old(self).issued(),
            old(self).issued() <= old(self).total() ==> final(self).issued() <= final(self).total(),
    {
        if self.u >= self.limit { return None; }
        let ticket=self.u;
        self.u += 1;
        Some(ticket)
    }
}
}

verus! {
/// The update supplied to the atomic cursor. A failed compare-exchange
/// retries with a new value, and contributes no ticket.
pub fn successor(i: usize, jobs: usize) -> (next: Option<usize>)
    ensures
        next.is_some() == (i < jobs),
        next.is_some() ==> next.unwrap() == i + 1 && next.unwrap() <= jobs,
{
    if i < jobs { Some(i + 1) } else { None }
}

/// Called under exclusive access after the caller has drained the queue.
pub fn phase_complete(claims: usize, writes: usize, jobs: usize, failed: bool) -> (ok: bool)
    ensures ok == complete(claims as int, writes as int, jobs as int, failed),
{
    !failed && claims == jobs && writes == jobs
}
}

verus! {
/// Place all FORS jobs after exactly cut XMSS jobs without changing the
/// canonical destination of any primary or twin.
pub fn pipeline_row(i:usize, cut:usize) -> (r:usize)
    requires i < 154, cut <= 88,
    ensures r == canonical(i as int, cut as int), r < 154,
            position_of(r as int,cut as int) == i,
{
    if i < cut { i } else if i < cut + 66 { 88 + i - cut } else { i - 66 }
}

pub proof fn pipeline_inverse(row:int, cut:int)
    requires 0 <= row < 154, 0 <= cut <= 88,
    ensures 0 <= position_of(row,cut) < 154,
            canonical(position_of(row,cut),cut) == row,
{}

pub fn slot_range(slot:usize) -> (r:(usize,usize))
    requires slot < 23,
    ensures r.0 == start_of(slot as int), r.1 == end_of(slot as int),
            r.0 < r.1 <= 154,
{
    if slot == 0 { (88,154) } else { (4*(slot-1),4*slot) }
}

pub proof fn slot_partition(row:int, slot:int)
    requires 0 <= row < 154, 0 <= slot < 23,
    ensures (start_of(slot) <= row < end_of(slot)) == (owner(row) == slot),
{}

pub fn marked(marks:&[u8], lo:usize, hi:usize) -> (ok:bool)
    requires lo <= hi <= marks.len(),
    ensures ok == present(marks@,lo as int,hi as int),
{
    let mut i=lo;
    while i < hi
        invariant lo <= i <= hi <= marks.len(), present(marks@,lo as int,i as int),
        decreases hi-i,
    {
        if marks[i] != 1 { return false; }
        i += 1;
    }
    true
}

/// Validate a successful publication. A previously absent row must be
/// within its own dependency interval. A duplicate can never fire twice.
pub fn arrive(marks:&mut [u8], row:usize) -> (r:Option<(usize,bool)>)
    ensures
        r.is_some() == (old(marks)@.len() == 154 && row < 154 && old(marks)@[row as int] == 0u8),
        r.is_none() ==> final(marks)@ == old(marks)@,
        r.is_some() ==> final(marks)@ == old(marks)@.update(row as int,1u8),
        r.is_some() ==> r.unwrap().0 == owner(row as int) && r.unwrap().0 < 23,
        r.is_some() ==> !present(old(marks)@,start_of(owner(row as int)),end_of(owner(row as int))),
        r.is_some() ==> r.unwrap().1 == present(final(marks)@,start_of(owner(row as int)),end_of(owner(row as int))),
{
    if marks.len() != 154 || row >= 154 || marks[row] != 0 { return None; }
    let slot=if row < 88 { 1 + row/4 } else { 0 };
    let (lo,hi) = slot_range(slot);
    proof { slot_partition(row as int,slot as int); }
    assert(lo <= row < hi);
    marks[row]=1;
    Some((slot,marked(marks,lo,hi)))
}

pub fn record_offsets(i:usize) -> (r:(usize,usize))
    requires i < 22,
    ensures r.0 == 2464 + 560*i, r.1 == 3712 + 608*i,
            2464 <= r.0, r.0 + 560 <= 14784,
            3712 <= r.1, r.1 + 560 + 48 <= 17088,
{
    (2464 + i*560,3712 + i*608)
}

pub fn prepared(rows:&[u8], reduced:&[u8], records:&[u8]) -> (ok:bool)
    ensures ok == (rows@.len()==154 && reduced@.len()==23 && records@.len()==22 &&
        present(rows@,0,154) && present(reduced@,0,23) && present(records@,0,22)),
{
    rows.len()==154 && reduced.len()==23 && records.len()==22 &&
        marked(rows,0,154) && marked(reduced,0,23) && marked(records,0,22)
}
}

verus! {
/// The only geometry admitted by the specialized single-scope signer.
/// On success the two common capacities are sufficient and minimal.
pub fn team_geometry(n:usize, fh:usize, xh:usize, wots:usize) -> (ok:bool)
    ensures ok == (n == 16 && fh == 6 && xh == 2 && wots == 560),
            ok ==> n * (fh + 1) == 112 && n * xh == 32 && (2*n + 3)*n == wots,
            ok ==> (forall |cap:int| #[trigger] fits(cap, n*(fh+1), n*xh) == (cap >= 112)),
{
    n == 16 && fh == 6 && xh == 2 && wots == 560
}
}

verus! {
/// Validate the six fixed array sizes used by full-coverage dispatch.
pub fn scope_geometry(n:usize, fh:usize, xh:usize, wots:usize, path:usize) -> (ok:bool)
    ensures
        ok == ((n == 16 || n == 24 || n == 32) &&
          (fh == 10 || (n == 16 && fh == 6) || (n == 24 && fh == 8) || (n == 32 && fh == 9))
          && 2 <= xh <= 5 && wots == (2*n+3)*n && path == (fh+1)*n),
        ok ==> n * xh <= path && path == n * (fh + 1) && (2*n + 3)*n == wots,
        ok ==> (forall |cap:int| #[trigger] fits(cap, n*(fh+1), n*xh) == (cap >= path)),
{
    2 <= xh && xh <= 5 && (
        (n == 16 && wots == 560 && ((fh == 6 && path == 112) || (fh == 10 && path == 176))) ||
        (n == 24 && wots == 1224 && ((fh == 8 && path == 216) || (fh == 10 && path == 264))) ||
        (n == 32 && wots == 2144 && ((fh == 9 && path == 320) || (fh == 10 && path == 352))))
}
}

verus! {
/// A zero cost always means unavailable. The shell computes layout bytes,
/// identifies matching sets and rejects overflowing buffers before scoring.
pub fn batch_score(
    same:bool, requests:usize, lanes:usize, threads:usize, cached:u8,
    thread_limit:usize, bytes:usize, byte_limit:usize,
    service:u64, service_limit:u64, cpu:u64, cpu_limit:u64, wall:u64,
) -> (r:u64)
    ensures r == if same && 0 < lanes <= requests && 0 < threads <= 18 &&
        cached <= 2 && lanes * threads <= thread_limit && bytes <= byte_limit &&
        0 < service <= service_limit && 0 < cpu <= cpu_limit { wall } else { 0 },
{
    if !same || lanes == 0 || lanes > requests || threads == 0 || threads > 18 ||
       cached > 2 || bytes > byte_limit || service == 0 || service > service_limit ||
       cpu == 0 || cpu > cpu_limit {
        return 0;
    }
    match lanes.checked_mul(threads) {
        Some(total) => if total <= thread_limit { wall } else { 0 },
        None => 0,
    }
}

pub open spec fn cheapest(costs:Seq<u64>, n:int, pos:int) -> bool {
    &&& 0 <= pos < n
    &&& costs[pos] > 0
    &&& forall |j:int| 0 <= j < n && #[trigger] costs[j] > 0 ==>
          costs[pos] < costs[j] || (costs[pos] == costs[j] && pos <= j)
}

/// Select the first minimum positive measured cost among any number of rows.
pub fn batch_winner(costs:&[u64]) -> (r:Option<usize>)
    ensures
        r.is_none() == (forall |j:int| 0 <= j < costs@.len() ==> #[trigger] costs@[j] == 0),
        r.is_some() ==> cheapest(costs@,costs@.len() as int,r.unwrap() as int),
{
    let mut best:Option<usize>=None;
    let mut i=0;
    while i < costs.len()
        invariant
          i <= costs.len(),
          best.is_none() ==> forall |j:int| 0 <= j < i ==> #[trigger] costs@[j] == 0,
          best.is_some() ==> cheapest(costs@,i as int,best.unwrap() as int),
        decreases costs.len()-i,
    {
        if costs[i] > 0 {
            match best {
                None => best=Some(i),
                Some(old) => if costs[i] < costs[old] { best=Some(i); }
            }
        }
        i+=1;
    }
    best
}
}
