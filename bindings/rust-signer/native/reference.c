#include "clever_pq_signer.c"

bool proto_reference_cache_matches(const Signer *signer, const uint8_t *cache, size_t bytes) {
  return signer && signer->l.cache_bytes == bytes &&
         (bytes == 0 || memcmp(signer->cache, cache, bytes) == 0);
}

void proto_wipe(uint8_t *data, size_t bytes) {
  if (bytes != 0) wipe(data, bytes);
}

typedef void Keygen(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, const uint8_t *);
typedef bool Sign(uint8_t *, const uint8_t *, const uint8_t *, uint64_t,
                  const uint8_t *, uint64_t, const uint8_t *, bool);
typedef bool Verify(const uint8_t *, const uint8_t *, uint64_t,
                    const uint8_t *, uint64_t, const uint8_t *);

#define OPS(tag) {pq_slhdsa_##tag##_keygen_internal, pq_slhdsa_##tag##_sign_hardened, pq_slhdsa_##tag##_verify}
static const struct { Keygen *keygen; Sign *sign; Verify *verify; } ops[] = {
  OPS(sha2_128s), OPS(sha2_128f), OPS(sha2_192s), OPS(sha2_192f),
  OPS(sha2_256s), OPS(sha2_256f), OPS(shake_128s), OPS(shake_128f),
  OPS(shake_192s), OPS(shake_192f), OPS(shake_256s), OPS(shake_256f)
};
#undef OPS

bool proto_reference_keygen(uint8_t set, uint8_t *pk, uint8_t *sk, const uint8_t *seed,
                            const uint8_t *prf, const uint8_t *public_seed) {
  if (set == 0 || set > sizeof ops / sizeof ops[0]) return false;
  ops[set - 1].keygen(pk, sk, seed, prf, public_seed);
  return true;
}

bool proto_reference_sign(uint8_t set, uint8_t *sig, const uint8_t *sk, const uint8_t *msg,
                          uint64_t msg_len, const uint8_t *ctx, uint64_t ctx_len,
                          const uint8_t *rand, bool hedged) {
  if (set == 0 || set > sizeof ops / sizeof ops[0]) return false;
  return ops[set - 1].sign(sig, sk, msg, msg_len, ctx, ctx_len, rand, hedged);
}

bool proto_reference_verify(uint8_t set, const uint8_t *pk, const uint8_t *msg,
                            uint64_t msg_len, const uint8_t *ctx, uint64_t ctx_len,
                            const uint8_t *sig) {
  if (set == 0 || set > sizeof ops / sizeof ops[0]) return false;
  return ops[set - 1].verify(pk, msg, msg_len, ctx, ctx_len, sig);
}
