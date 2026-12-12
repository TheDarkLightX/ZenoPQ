use vstd::prelude::*;

verus! {
// FIPS 202 equations in (x, y) coordinates, with x varying fastest.
spec fn col(a: &[u64; 25], x: int) -> u64 {
    a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
}

spec fn theta(a: &[u64; 25], x: int, y: int) -> u64 {
    a[x+5*y] ^ (col(a,(x+4)%5) ^ col(a,(x+1)%5).rotate_left(1))
}

spec fn rho(x:int, y:int) -> u32 {
    let offsets: [u32;25] = [
        0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14
    ];
    offsets[x + 5*y]
}

spec fn pi(a: &[u64; 25], x:int, y:int) -> u64 {
    let u=(x+3*y)%5;
    let v=x;
    if u==0 && v==0 { theta(a,u,v) }
    else { theta(a,u,v).rotate_left(rho(u,v)) }
}

#[verifier::opaque]
spec fn next(a: &[u64; 25], rc: u64, x:int, y:int) -> u64 {
    let b = pi(a,x,y) ^ (!pi(a,(x+1)%5,y) & pi(a,(x+2)%5,y));
    if x==0 && y==0 { b ^ rc } else { b }
}

#[verifier::opaque]
spec fn model(a:&[u64;25], rc:u64) -> [u64;25] {
    [
        next(a,rc,0,0), next(a,rc,1,0), next(a,rc,2,0), next(a,rc,3,0), next(a,rc,4,0),
        next(a,rc,0,1), next(a,rc,1,1), next(a,rc,2,1), next(a,rc,3,1), next(a,rc,4,1),
        next(a,rc,0,2), next(a,rc,1,2), next(a,rc,2,2), next(a,rc,3,2), next(a,rc,4,2),
        next(a,rc,0,3), next(a,rc,1,3), next(a,rc,2,3), next(a,rc,3,3), next(a,rc,4,3),
        next(a,rc,0,4), next(a,rc,1,4), next(a,rc,2,4), next(a,rc,3,4), next(a,rc,4,4),
    ]
}

// The replay script supplies IOTA from the FIPS 202 feedback polynomial.

spec fn rounds(a:[u64;25], n:int) -> [u64;25]
    decreases n,
{
    if n <= 0 { a }
    else { model(&rounds(a,n-1), IOTA[n-1]) }
}

}
