use std::ffi::c_void;

unsafe extern "C" {
    pub fn slhdsa_prepare(
        s: u8,
        l: u8,
        h: bool,
        k: *const u8,
        kn: u64,
        m: *const u8,
        mn: u64,
        c: *const u8,
        cn: u64,
        r: *const u8,
        rn: u64,
        p: *mut u8,
        pn: u64,
    ) -> bool;
    pub fn slhdsa_packed_tree(
        s: u8,
        f: bool,
        h: u32,
        i: u32,
        b: u32,
        t: bool,
        x: bool,
        k: *const u8,
        kn: u64,
        p: *const u8,
        pn: u64,
        r: *mut u8,
        rn: u64,
        a: *mut u8,
        an: u64,
    ) -> bool;
    pub fn slhdsa_reduce_fors_tree(
        s: u8,
        t: u32,
        k: *const u8,
        kn: u64,
        p: *const u8,
        pn: u64,
        r: *const u8,
        rn: u64,
        o: *mut u8,
        on: u64,
        a: *mut u8,
        an: u64,
    ) -> bool;
    pub fn slhdsa_reduce_slot(
        s: u8,
        t: u32,
        h: u32,
        k: *const u8,
        kn: u64,
        p: *const u8,
        pn: u64,
        r: *const u8,
        rn: u64,
        c: *const u8,
        cn: u64,
        o: *mut u8,
        on: u64,
        g: *mut u8,
        gn: u64,
    ) -> bool;
    pub fn slhdsa_xmss_job(
        s: u8,
        h: u8,
        k: *const u8,
        kn: u64,
        p: *const u8,
        pn: u64,
        l: u32,
        b: u32,
        i: *const u8,
        inlen: u64,
        r: *mut u8,
        rn: u64,
    ) -> bool;
    pub fn slhdsa_verify_prepare(
        s: u8,
        h: bool,
        k: *const u8,
        kn: u64,
        m: *const u8,
        mn: u64,
        c: *const u8,
        cn: u64,
        r: *const u8,
        rn: u64,
        p: *const u8,
        pn: u64,
        g: *const u8,
        gn: u64,
        d: *mut u8,
    ) -> bool;
    pub fn slhdsa_verify_slot(
        s: u8,
        t: u32,
        k: *const u8,
        kn: u64,
        d: *const u8,
        g: *const u8,
        gn: u64,
        i: *const u8,
        inlen: u64,
        o: *mut u8,
    ) -> bool;
    pub fn slhdsa_cache_build_job(
        s: u8,
        l: u8,
        h: u8,
        k: *const u8,
        kn: u64,
        i: u32,
        n: *const u8,
        nn: u64,
        r: *mut u8,
        rn: u64,
    ) -> bool;
    pub fn slhdsa_release(
        s: u8,
        d: *const u8,
        dn: u64,
        g: *const u8,
        gn: u64,
        o: *mut u8,
        on: u64,
    ) -> bool;

    pub fn proto_reference_keygen(
        s: u8,
        p: *mut u8,
        k: *mut u8,
        a: *const u8,
        b: *const u8,
        c: *const u8,
    ) -> bool;
    pub fn proto_reference_sign(
        s: u8,
        o: *mut u8,
        k: *const u8,
        m: *const u8,
        mn: u64,
        c: *const u8,
        cn: u64,
        r: *const u8,
        h: bool,
    ) -> bool;
    pub fn proto_reference_verify(
        s: u8,
        p: *const u8,
        m: *const u8,
        mn: u64,
        c: *const u8,
        cn: u64,
        o: *const u8,
    ) -> bool;
    pub fn proto_reference_cache_matches(s: *const c_void, c: *const u8, n: usize) -> bool;
    pub fn proto_wipe(data: *mut u8, n: usize);

    pub fn clever_slhdsa_signer_bytes(s: u8, l: u8) -> usize;
    pub fn clever_slhdsa_signer_new(
        o: *mut *mut c_void,
        s: u8,
        k: *const u8,
        kn: usize,
        t: u32,
        l: u32,
    ) -> i32;
    pub fn clever_slhdsa_signer_sign(
        s: *mut c_void,
        m: *const u8,
        mn: usize,
        c: *const u8,
        cn: usize,
        r: *const u8,
        rn: usize,
        o: *mut u8,
        on: usize,
        w: *mut usize,
    ) -> i32;
    pub fn clever_slhdsa_signer_free(s: *mut c_void);
}
