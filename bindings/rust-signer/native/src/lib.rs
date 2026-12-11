#![deny(unsafe_op_in_unsafe_fn)]
//! The only project-owned unsafe boundary. Private kernel calls borrow valid
//! slices exclusively for the call. They retain no Rust references or pointers.

mod raw;

use std::{
    ffi::c_void,
    ptr::{self, NonNull},
};

pub const PLAN_BYTES: usize = 96;
pub const DIGEST_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters(u8);

#[derive(Clone, Copy)]
pub struct Geometry {
    pub n: usize,
    pub layers: usize,
    pub xmss_height: usize,
    pub fors_height: usize,
    pub fors_trees: usize,
}

impl Parameters {
    pub fn new(set: u8) -> Option<Self> {
        (1..=12).contains(&set).then_some(Self(set))
    }

    pub fn geometry(self) -> Geometry {
        let (n, layers, xmss_height, fors_height, fors_trees, _) = slh_control::geometry(self.0);
        Geometry {
            n,
            layers,
            xmss_height,
            fors_height,
            fors_trees,
        }
    }

    pub fn tile_heights(self) -> (usize, usize) {
        let g = self.geometry();
        let xmss = match (self.0, g.xmss_height) {
            (1..=6, 3..=4) => 2,
            (11, _) => 4,
            (_, h) => h.min(5),
        };
        (g.fors_height.min(10), xmss)
    }

    pub fn signature_bytes(self) -> usize {
        slh_control::geometry(self.0).5
    }
}

#[derive(Clone, Copy)]
pub struct Kernel<'a> {
    params: Parameters,
    sk: &'a [u8],
}

impl<'a> Kernel<'a> {
    pub fn new(params: Parameters, sk: &'a [u8]) -> Option<Self> {
        (sk.len() == 4 * params.geometry().n).then_some(Self { params, sk })
    }

    pub fn prepare(
        self,
        layers: u8,
        msg: &[u8],
        ctx: &[u8],
        rand: &[u8],
        hedged: bool,
        plan: &mut [u8; PLAN_BYTES],
    ) -> bool {
        // The private kernel checks set-dependent sizes and populates this fixed-size plan.
        unsafe {
            raw::slhdsa_prepare(
                self.params.0,
                layers,
                hedged,
                self.sk.as_ptr(),
                len(self.sk),
                msg.as_ptr(),
                len(msg),
                ctx.as_ptr(),
                len(ctx),
                rand.as_ptr(),
                len(rand),
                plan.as_mut_ptr(),
                PLAN_BYTES as u64,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tile(
        self,
        plan: &[u8; PLAN_BYTES],
        fors: bool,
        height: u32,
        tree: u32,
        part: u32,
        twin: bool,
        root: &mut [u8],
        path: &mut [u8],
    ) -> bool {
        // The mutable spans are disjoint and owned by this job. The kernel checks their lengths.
        unsafe {
            raw::slhdsa_packed_tree(
                self.params.0,
                fors,
                height,
                tree,
                part,
                twin,
                false,
                self.sk.as_ptr(),
                len(self.sk),
                plan.as_ptr(),
                PLAN_BYTES as u64,
                root.as_mut_ptr(),
                len(root),
                path.as_mut_ptr(),
                len(path),
            )
        }
    }

    pub fn reduce_fors(
        self,
        plan: &[u8; PLAN_BYTES],
        tree: u32,
        roots: &[u8],
        pair: &mut [u8],
        path: &mut [u8],
    ) -> bool {
        unsafe {
            raw::slhdsa_reduce_fors_tree(
                self.params.0,
                tree,
                self.sk.as_ptr(),
                len(self.sk),
                plan.as_ptr(),
                PLAN_BYTES as u64,
                roots.as_ptr(),
                len(roots),
                pair.as_mut_ptr(),
                len(pair),
                path.as_mut_ptr(),
                len(path),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reduce_slot(
        self,
        plan: &[u8; PLAN_BYTES],
        slot: u32,
        height: u32,
        roots: &[u8],
        cache: &[u8],
        root: &mut [u8],
        stage: &mut [u8],
    ) -> bool {
        unsafe {
            raw::slhdsa_reduce_slot(
                self.params.0,
                slot,
                height,
                self.sk.as_ptr(),
                len(self.sk),
                plan.as_ptr(),
                PLAN_BYTES as u64,
                roots.as_ptr(),
                len(roots),
                cache.as_ptr(),
                len(cache),
                root.as_mut_ptr(),
                len(root),
                stage.as_mut_ptr(),
                len(stage),
            )
        }
    }

    pub fn wots(self, plan: &[u8; PLAN_BYTES], layer: u32, input: &[u8], slot: &mut [u8]) -> bool {
        unsafe {
            raw::slhdsa_xmss_job(
                self.params.0,
                1,
                self.sk.as_ptr(),
                len(self.sk),
                plan.as_ptr(),
                PLAN_BYTES as u64,
                layer,
                0,
                input.as_ptr(),
                len(input),
                slot.as_mut_ptr(),
                len(slot),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_verification(
        self,
        plan: &[u8; PLAN_BYTES],
        msg: &[u8],
        ctx: &[u8],
        rand: &[u8],
        hedged: bool,
        stage: &[u8],
        digest: &mut [u8; DIGEST_BYTES],
    ) -> bool {
        // The C ABI takes a fixed 64-byte digest pointer with no additional length.
        unsafe {
            raw::slhdsa_verify_prepare(
                self.params.0,
                hedged,
                self.sk.as_ptr(),
                len(self.sk),
                msg.as_ptr(),
                len(msg),
                ctx.as_ptr(),
                len(ctx),
                rand.as_ptr(),
                len(rand),
                plan.as_ptr(),
                PLAN_BYTES as u64,
                stage.as_ptr(),
                len(stage),
                digest.as_mut_ptr(),
            )
        }
    }

    pub fn verify(
        self,
        slot: u32,
        digest: &[u8; DIGEST_BYTES],
        stage: &[u8],
        inputs: &[u8],
        diff: &mut u8,
    ) -> bool {
        // The difference byte is a unique output, even when other slots verify concurrently.
        unsafe {
            raw::slhdsa_verify_slot(
                self.params.0,
                slot,
                self.sk.as_ptr(),
                len(self.sk),
                digest.as_ptr(),
                stage.as_ptr(),
                len(stage),
                inputs.as_ptr(),
                len(inputs),
                diff,
            )
        }
    }

    pub fn cache_job(
        self,
        layers: u8,
        phase: u8,
        entry: u32,
        nodes: &[u8],
        row: &mut [u8],
    ) -> bool {
        unsafe {
            raw::slhdsa_cache_build_job(
                self.params.0,
                layers,
                phase,
                self.sk.as_ptr(),
                len(self.sk),
                entry,
                nodes.as_ptr(),
                len(nodes),
                row.as_mut_ptr(),
                len(row),
            )
        }
    }
}

/// Takes ownership of the proof-checked authorization. Its private fields
/// keep the exact verified snapshot and slot bytes borrowed until completion.
pub fn release(params: Parameters, permit: slh_control::Permit<'_>, sig: &mut [u8]) -> bool {
    let stage = permit.snapshot();
    let diffs = permit.diffs();
    if stage.len() != params.signature_bytes()
        || sig.len() != stage.len()
        || diffs.len() != params.geometry().layers + 1
    {
        return false;
    }
    let released = unsafe {
        raw::slhdsa_release(
            params.0,
            diffs.as_ptr(),
            len(diffs),
            stage.as_ptr(),
            len(stage),
            sig.as_mut_ptr(),
            len(sig),
        )
    };
    permit.finish(released, sig)
}

pub fn wipe_buffer(buffer: &mut [u8]) {
    // Use the same observable wipe as upstream for every byte of this exclusive span.
    unsafe { raw::proto_wipe(buffer.as_mut_ptr(), buffer.len()) }
}

pub fn keygen(
    params: Parameters,
    pk: &mut [u8],
    sk: &mut [u8],
    seed: &[u8],
    prf: &[u8],
    public_seed: &[u8],
) -> bool {
    let n = params.geometry().n;
    if pk.len() != 2 * n
        || sk.len() != 4 * n
        || [seed, prf, public_seed].iter().any(|s| s.len() != n)
    {
        return false;
    }
    // The generated public keygen expects fixed-width key and seed buffers.
    unsafe {
        raw::proto_reference_keygen(
            params.0,
            pk.as_mut_ptr(),
            sk.as_mut_ptr(),
            seed.as_ptr(),
            prf.as_ptr(),
            public_seed.as_ptr(),
        )
    }
}

pub fn sign_reference(
    params: Parameters,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rand: Option<&[u8]>,
    sig: &mut [u8],
) -> bool {
    let n = params.geometry().n;
    let randomness = [0; 32];
    let bytes = rand.unwrap_or(&randomness[..n]);
    if ctx.len() > 255
        || sk.len() != 4 * n
        || sig.len() != params.signature_bytes()
        || bytes.len() != n
    {
        return false;
    }
    unsafe {
        raw::proto_reference_sign(
            params.0,
            sig.as_mut_ptr(),
            sk.as_ptr(),
            msg.as_ptr(),
            len(msg),
            ctx.as_ptr(),
            len(ctx),
            bytes.as_ptr(),
            rand.is_some(),
        )
    }
}

pub fn verify_reference(params: Parameters, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > 255
        || pk.len() != 2 * params.geometry().n
        || sig.len() != params.signature_bytes()
    {
        return false;
    }
    unsafe {
        raw::proto_reference_verify(
            params.0,
            pk.as_ptr(),
            msg.as_ptr(),
            len(msg),
            ctx.as_ptr(),
            len(ctx),
            sig.as_ptr(),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    BadArgument,
    Busy,
    NoMemory,
    ThreadError,
    Fault,
}

fn status(code: i32) -> Result<(), Status> {
    match code {
        0 => Ok(()),
        -1 => Err(Status::BadArgument),
        -2 => Err(Status::Busy),
        -3 => Err(Status::NoMemory),
        -4 => Err(Status::ThreadError),
        _ => Err(Status::Fault),
    }
}

/// Owns an upstream C handle for reference qualification and paired timing.
pub struct Upstream(NonNull<c_void>);

impl Upstream {
    pub fn new(params: Parameters, sk: &[u8], threads: u32, layers: u8) -> Result<Self, Status> {
        let mut handle = ptr::null_mut();
        let code = unsafe {
            raw::clever_slhdsa_signer_new(
                &mut handle,
                params.0,
                sk.as_ptr(),
                sk.len(),
                threads,
                u32::from(layers),
            )
        };
        status(code)?;
        NonNull::new(handle).map(Self).ok_or(Status::Fault)
    }

    pub fn bytes(params: Parameters, layers: u8) -> usize {
        unsafe { raw::clever_slhdsa_signer_bytes(params.0, layers) }
    }

    #[doc(hidden)]
    pub fn cache_matches(&self, cache: &[u8]) -> bool {
        unsafe { raw::proto_reference_cache_matches(self.0.as_ptr(), cache.as_ptr(), cache.len()) }
    }

    pub fn sign(
        &mut self,
        msg: &[u8],
        ctx: &[u8],
        rand: Option<&[u8]>,
        sig: &mut [u8],
    ) -> Result<usize, Status> {
        let mut count = 0;
        let (rand, rand_len) = rand.map_or((ptr::null(), 0), |r| (r.as_ptr(), r.len()));
        let code = unsafe {
            raw::clever_slhdsa_signer_sign(
                self.0.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                rand,
                rand_len,
                sig.as_mut_ptr(),
                sig.len(),
                &mut count,
            )
        };
        status(code)?;
        Ok(count)
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        unsafe { raw::clever_slhdsa_signer_free(self.0.as_ptr()) }
    }
}

fn len(bytes: &[u8]) -> u64 {
    bytes.len() as u64
}
