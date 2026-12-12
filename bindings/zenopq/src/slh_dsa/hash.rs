//! Domain separation, message processing and address-bound hash functions.
use super::{PreHash, SlhDsaParam};
use crate::sponge::{sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use std::borrow::Cow;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy)]
pub(super) enum Mode<'a> {
    Internal,
    Pure(&'a [u8]),
    Prehashed(&'a [u8], PreHash),
}

impl<'a> Mode<'a> {
    pub(super) fn context(self) -> &'a [u8] {
        match self {
            Self::Internal => &[],
            Self::Pure(c) | Self::Prehashed(c, _) => c,
        }
    }
}

pub(super) struct Message<'a> {
    header: Vec<u8>,
    body: Cow<'a, [u8]>,
}

impl<'a> Message<'a> {
    pub(super) fn new(mode: Mode<'_>, msg: &'a [u8]) -> Self {
        let mut header = Vec::new();
        let mut body = Cow::Borrowed(msg);
        if !matches!(mode, Mode::Internal) {
            let ctx = mode.context();
            header.extend_from_slice(&[
                u8::from(matches!(mode, Mode::Prehashed(..))),
                ctx.len() as u8,
            ]);
            header.extend_from_slice(ctx);
            if let Mode::Prehashed(_, ph) = mode {
                let arc = [1, 3, 11, 12, 4, 2, 5, 6, 7, 8, 9, 10][ph.id() as usize - 1];
                header.extend_from_slice(&[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, arc]);
                body = Cow::Owned(ph.digest(msg));
            }
        }
        Self { header, body }
    }
}

impl PreHash {
    fn digest(self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha2_224 => Sha224::digest(msg).to_vec(),
            Self::Sha2_256 => Sha256::digest(msg).to_vec(),
            Self::Sha2_384 => Sha384::digest(msg).to_vec(),
            Self::Sha2_512 => Sha512::digest(msg).to_vec(),
            Self::Sha2_512_224 => Sha512_224::digest(msg).to_vec(),
            Self::Sha2_512_256 => Sha512_256::digest(msg).to_vec(),
            Self::Sha3_224 => sha3_224(&[msg]).to_vec(),
            Self::Sha3_256 => sha3_256(&[msg]).to_vec(),
            Self::Sha3_384 => sha3_384(&[msg]).to_vec(),
            Self::Sha3_512 => sha3_512(&[msg]).to_vec(),
            Self::Shake128 => {
                let mut out = vec![0; 32];
                shake128(&[msg]).read(&mut out);
                out
            }
            Self::Shake256 => {
                let mut out = vec![0; 64];
                shake256(&[msg]).read(&mut out);
                out
            }
        }
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Domain {
    WotsHash = 0,
    WotsPk = 1,
    Tree = 2,
    ForsTree = 3,
    ForsRoots = 4,
    WotsPrf = 5,
    ForsPrf = 6,
}

#[derive(Clone, Copy)]
pub(super) struct Address {
    pub layer: u8,
    pub tree: u64,
    pub pair: u32,
}

impl Address {
    #[inline]
    fn encode(self, domain: Domain, height: u32, index: u32, shake: bool) -> [u8; 32] {
        let mut a = [0u8; 32];
        if shake {
            a[3] = self.layer;
            a[8..16].copy_from_slice(&self.tree.to_be_bytes());
            a[19] = domain as u8;
        } else {
            // Right-align ADRS^c so that the three trailing fields share offsets.
            a[10] = self.layer;
            a[11..19].copy_from_slice(&self.tree.to_be_bytes());
            a[19] = domain as u8;
        }
        if !matches!(domain, Domain::Tree) {
            a[20..24].copy_from_slice(&self.pair.to_be_bytes());
        }
        a[24..28].copy_from_slice(&height.to_be_bytes());
        a[28..32].copy_from_slice(&index.to_be_bytes());
        a
    }
}

/// Precompute the fixed padded public seed block for SHA2 variants.
pub(super) struct Hasher<'a, const N: usize> {
    seed: &'a [u8],
    shake: bool,
    sha256: Sha256,
    sha512: Sha512,
}

impl<'a, const N: usize> Hasher<'a, N> {
    pub fn new(p: SlhDsaParam, seed: &'a [u8]) -> Self {
        debug_assert_eq!((p.n(), seed.len()), (N, N));
        let shake = p as usize >= 6;
        let mut sha256 = Sha256::new();
        let mut sha512 = Sha512::new();
        if !shake {
            let mut block = [0u8; 128];
            block[..N].copy_from_slice(seed);
            sha256.update(&block[..64]);
            if N > 16 {
                sha512.update(block);
            }
        }
        Self {
            seed,
            shake,
            sha256,
            sha512,
        }
    }

    #[inline]
    pub fn tweak(
        &self,
        a: Address,
        domain: Domain,
        height: u32,
        index: u32,
        x: &[u8],
        y: &[u8],
    ) -> [u8; N] {
        let address = a.encode(domain, height, index, self.shake);
        let mut out = [0u8; N];
        if self.shake {
            shake256(&[self.seed, &address, x, y]).read(&mut out);
        } else if N == 16 || (x.len() == N && y.is_empty()) {
            let mut h = self.sha256.clone();
            h.update(&address[10..]);
            h.update(x);
            h.update(y);
            out.copy_from_slice(&h.finalize()[..N]);
        } else {
            let mut h = self.sha512.clone();
            h.update(&address[10..]);
            h.update(x);
            h.update(y);
            out.copy_from_slice(&h.finalize()[..N]);
        }
        out
    }

    pub fn prf_msg(&self, key: &[u8], opt: &[u8], m: &Message<'_>) -> [u8; N] {
        let mut out = [0u8; N];
        if self.shake {
            shake256(&[key, opt, &m.header, &m.body]).read(&mut out);
        } else if N == 16 {
            hmac::<Sha256, 64>(key, opt, m, &mut out);
        } else {
            hmac::<Sha512, 128>(key, opt, m, &mut out);
        }
        out
    }

    pub fn digest(&self, r: &[u8], root: &[u8], m: &Message<'_>, out: &mut [u8]) {
        if self.shake {
            shake256(&[r, self.seed, root, &m.header, &m.body]).read(out);
        } else if N == 16 {
            hash_mgf::<Sha256>(r, self.seed, root, m, out);
        } else {
            hash_mgf::<Sha512>(r, self.seed, root, m, out);
        }
    }
}

fn hmac<D: Digest, const BLOCK: usize>(key: &[u8], opt: &[u8], m: &Message<'_>, out: &mut [u8]) {
    // SK.prf is always shorter than one hash block.
    let mut pad = Zeroizing::new([0x36u8; BLOCK]);
    for (p, k) in pad.iter_mut().zip(key) {
        *p ^= k;
    }
    let mut inner = D::new()
        .chain_update(&pad[..])
        .chain_update(opt)
        .chain_update(&m.header)
        .chain_update(&m.body)
        .finalize();
    for p in pad.iter_mut() {
        *p ^= 0x36 ^ 0x5c;
    }
    let mut mac = D::new()
        .chain_update(&pad[..])
        .chain_update(&inner[..])
        .finalize();
    out.copy_from_slice(&mac[..out.len()]);
    inner[..].zeroize();
    mac[..].zeroize();
}

fn hash_mgf<D: Digest>(r: &[u8], seed: &[u8], root: &[u8], m: &Message<'_>, out: &mut [u8]) {
    let inner = D::new()
        .chain_update(r)
        .chain_update(seed)
        .chain_update(root)
        .chain_update(&m.header)
        .chain_update(&m.body)
        .finalize();
    for (i, block) in out.chunks_mut(inner.len()).enumerate() {
        let value = D::new()
            .chain_update(r)
            .chain_update(seed)
            .chain_update(&inner[..])
            .chain_update((i as u32).to_be_bytes())
            .finalize();
        block.copy_from_slice(&value[..block.len()]);
    }
}
