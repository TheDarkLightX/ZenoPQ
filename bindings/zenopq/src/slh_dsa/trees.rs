//! Iterative tree hashing with one pending node per height.
use super::Shape;
use super::hash::{Address, Domain, Hasher};
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

const MAX_HEIGHT: usize = 14;
const MAX_CHAINS: usize = 67;

fn digits(message: &[u8]) -> Zeroizing<[u8; MAX_CHAINS]> {
    let mut out = Zeroizing::new([0u8; MAX_CHAINS]);
    let mut checksum = 0u16;
    for (i, &v) in message.iter().enumerate() {
        out[2 * i] = v >> 4;
        out[2 * i + 1] = v & 15;
        checksum += 30 - u16::from(v >> 4) - u16::from(v & 15);
    }
    let end = 2 * message.len();
    out[end] = (checksum >> 8) as u8;
    out[end + 1] = ((checksum >> 4) & 15) as u8;
    out[end + 2] = (checksum & 15) as u8;
    out
}

fn fors_index(digest: &[u8], i: usize, width: usize) -> u32 {
    let mut value = 0;
    for bit in i * width..(i + 1) * width {
        value = (value << 1) | u32::from((digest[bit / 8] >> (7 - bit % 8)) & 1);
    }
    value
}

#[derive(Clone, Copy)]
struct Tree {
    address: Address,
    domain: Domain,
    height: usize,
    first: u32,
    target: u32,
}

impl Tree {
    fn xmss(address: Address, height: usize) -> Self {
        Self {
            address,
            domain: Domain::Tree,
            height,
            first: 0,
            target: address.pair,
        }
    }

    fn fors(address: Address, height: usize, index: usize, digest: &[u8]) -> Self {
        let first = (index as u32) << height;
        Self {
            address,
            domain: Domain::ForsTree,
            height,
            first,
            target: first + fors_index(digest, index, height),
        }
    }

    fn root<const N: usize>(
        self,
        hash: &Hasher<'_, N>,
        mut path: Option<&mut [u8]>,
        mut make_leaf: impl FnMut(u32) -> [u8; N],
    ) -> [u8; N] {
        // At the beginning of leaf i, each set bit j of i - first denotes
        // one completed left subtree at height j awaiting its right sibling.
        let mut stack = [[0u8; N]; MAX_HEIGHT];
        let width = 1u32 << self.height;
        for i in self.first..self.first + width {
            let mut node = make_leaf(i);
            let mut index = i;
            for j in 0..self.height {
                if index == ((self.target >> j) ^ 1) {
                    if let Some(dest) = path.as_deref_mut() {
                        dest[j * N..(j + 1) * N].copy_from_slice(&node);
                    }
                }
                if index & 1 == 0 {
                    stack[j] = node;
                    break;
                }
                index >>= 1;
                node = hash.tweak(
                    self.address,
                    self.domain,
                    (j + 1) as u32,
                    index,
                    &stack[j],
                    &node,
                );
                if j + 1 == self.height {
                    debug_assert_eq!(i, self.first + width - 1);
                    return node;
                }
            }
        }
        unreachable!("All supported tree heights are positive")
    }

    fn recover<const N: usize>(
        self,
        hash: &Hasher<'_, N>,
        mut node: [u8; N],
        path: &[u8],
    ) -> [u8; N] {
        debug_assert_eq!(path.len(), self.height * N);
        let mut index = self.target;
        for (j, sibling) in path.chunks_exact(N).enumerate() {
            let (left, right) = if index & 1 == 0 {
                (&node[..], sibling)
            } else {
                (sibling, &node[..])
            };
            index >>= 1;
            node = hash.tweak(
                self.address,
                self.domain,
                (j + 1) as u32,
                index,
                left,
                right,
            );
        }
        node
    }
}

impl<const N: usize> Hasher<'_, N> {
    fn wots_pk(&self, seed: &[u8], a: Address, mut capture: Option<(&[u8], &mut [u8])>) -> [u8; N] {
        let mut pk = [[0u8; N]; MAX_CHAINS];
        let pk = &mut pk[..2 * N + 3];
        for (i, endpoint) in pk.iter_mut().enumerate() {
            let mut x = self.tweak(a, Domain::WotsPrf, i as u32, 0, seed, &[]);
            if let Some((digits, out)) = capture.as_mut() {
                let selected = &mut out[i * N..(i + 1) * N];
                // The selected digit influences only masks. Evaluate exactly
                // 15 chain steps even for a digit of zero or fifteen.
                selected.copy_from_slice(&x);
                for step in 1..=15u8 {
                    x = self.tweak(a, Domain::WotsHash, i as u32, u32::from(step - 1), &x, &[]);
                    let take = digits[i].ct_eq(&step);
                    for (dst, v) in selected.iter_mut().zip(x.iter()) {
                        dst.conditional_assign(v, take);
                    }
                }
            } else {
                for step in 0..15 {
                    x = self.tweak(a, Domain::WotsHash, i as u32, step, &x, &[]);
                }
            }
            *endpoint = x;
        }
        self.tweak(a, Domain::WotsPk, 0, 0, pk.as_flattened(), &[])
    }

    pub(super) fn xmss(
        &self,
        seed: &[u8],
        a: Address,
        height: usize,
        record: Option<(&[u8; N], &mut [u8])>,
    ) -> [u8; N] {
        let mut signature = None;
        let mut path = None;
        if let Some((message, record)) = record {
            let (wots, auth) = record.split_at_mut((2 * N + 3) * N);
            signature = Some((digits(message), wots));
            path = Some(auth);
        }
        Tree::xmss(a, height).root(self, path, |pair| {
            let capture = if pair == a.pair {
                signature.as_mut().map(|(d, s)| (&d[..], &mut s[..]))
            } else {
                None
            };
            self.wots_pk(seed, Address { pair, ..a }, capture)
        })
    }

    pub(super) fn recover_xmss(
        &self,
        a: Address,
        height: usize,
        message: &[u8; N],
        record: &[u8],
    ) -> [u8; N] {
        let digits = digits(message);
        let (wots, path) = record.split_at((2 * N + 3) * N);
        let mut pk = [[0u8; N]; MAX_CHAINS];
        let pk = &mut pk[..2 * N + 3];
        for (i, (chain, end)) in wots.chunks_exact(N).zip(pk.iter_mut()).enumerate() {
            end.copy_from_slice(chain);
            for step in 0..15u8 {
                let next = self.tweak(a, Domain::WotsHash, i as u32, u32::from(step), end, &[]);
                let take = !step.ct_lt(&digits[i]);
                for (dst, v) in end.iter_mut().zip(next.iter()) {
                    dst.conditional_assign(v, take);
                }
            }
        }
        let node = self.tweak(a, Domain::WotsPk, 0, 0, pk.as_flattened(), &[]);
        Tree::xmss(a, height).recover(self, node, path)
    }

    pub(super) fn fors(
        &self,
        p: Shape,
        seed: &[u8],
        a: Address,
        digest: &[u8],
        mut records: Option<&mut [u8]>,
    ) -> [u8; N] {
        let mut roots = [[0u8; N]; 35];
        let roots = &mut roots[..p.k];
        for (i, root) in roots.iter_mut().enumerate() {
            let tree = Tree::fors(a, p.a, i, digest);
            let width = N * (1 + p.a);
            let mut secret = None;
            let mut path = None;
            if let Some(out) = records.as_deref_mut() {
                let (key, auth) = out[width * i..width * (i + 1)].split_at_mut(N);
                secret = Some(key);
                path = Some(auth);
            }
            *root = tree.root(self, path, |index| {
                let mut value = self.tweak(a, Domain::ForsPrf, 0, index, seed, &[]);
                if index == tree.target {
                    if let Some(dst) = secret.as_deref_mut() {
                        dst.copy_from_slice(&value);
                    }
                }
                let leaf = self.tweak(a, Domain::ForsTree, 0, index, &value, &[]);
                value.zeroize();
                leaf
            });
        }
        self.tweak(a, Domain::ForsRoots, 0, 0, roots.as_flattened(), &[])
    }

    pub(super) fn recover_fors(
        &self,
        p: Shape,
        a: Address,
        digest: &[u8],
        records: &[u8],
    ) -> [u8; N] {
        let mut roots = [[0u8; N]; 35];
        let roots = &mut roots[..p.k];
        for (i, (record, root)) in records
            .chunks_exact((1 + p.a) * N)
            .zip(roots.iter_mut())
            .enumerate()
        {
            let tree = Tree::fors(a, p.a, i, digest);
            let (secret, path) = record.split_at(N);
            let leaf = self.tweak(a, Domain::ForsTree, 0, tree.target, secret, &[]);
            *root = tree.recover(self, leaf, path);
        }
        self.tweak(a, Domain::ForsRoots, 0, 0, roots.as_flattened(), &[])
    }
}
