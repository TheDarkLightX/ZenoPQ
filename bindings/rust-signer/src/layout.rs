use crate::{Parameters, Status};

#[derive(Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) params: Parameters,
    pub(crate) cached: u8,
    pub(crate) n: usize,
    pub(crate) layers: usize,
    pub(crate) fors_trees: usize,
    pub(crate) fh: usize,
    pub(crate) xh: usize,
    pub(crate) fa: usize,
    pub(crate) fparts: usize,
    pub(crate) xparts: usize,
    pub(crate) fresh: usize,
    pub(crate) leaves: usize,
    pub(crate) trees: usize,
    pub(crate) tree_bytes: usize,
    pub(crate) cache_bytes: usize,
    pub(crate) wots_bytes: usize,
    pub(crate) layer_bytes: usize,
    pub(crate) ht_offset: usize,
    pub(crate) sig_bytes: usize,
}

impl Layout {
    pub(crate) fn new(params: Parameters, cached: u8) -> Result<Self, Status> {
        if cached > 2 {
            return Err(Status::BadArgument);
        }
        let g = params.geometry();
        let (fh, xh) = params.tile_heights();
        let n = g.n;
        let leaves = 1 << g.xmss_height;
        let (trees, tree_bytes, wots_bytes, cache_bytes) =
            slh_control::cache_layout(cached, n, leaves);
        Ok(Self {
            params,
            cached,
            n,
            layers: g.layers,
            fors_trees: g.fors_trees,
            fh,
            xh,
            fa: g.fors_height,
            fparts: 1 << (g.fors_height - fh),
            xparts: 1 << (g.xmss_height - xh),
            fresh: g.layers - usize::from(cached),
            leaves,
            trees,
            tree_bytes,
            cache_bytes,
            wots_bytes,
            layer_bytes: wots_bytes + g.xmss_height * n,
            ht_offset: n * (1 + g.fors_trees * (1 + g.fors_height)),
            sig_bytes: params.signature_bytes(),
        })
    }

    /// Only this public configuration is eligible for the single-scope
    /// path. Its WOTS record holds exactly 35 16-byte chains.
    pub(crate) fn single_scope(self, threads: usize) -> bool {
        cfg!(feature = "single-scope")
            && Some(self.params) == Parameters::new(2)
            && self.cached == 0
            && threads == 8
    }

    pub(crate) fn wots_layers(self) -> usize {
        self.layers - usize::from(self.cached == 2)
    }
}
