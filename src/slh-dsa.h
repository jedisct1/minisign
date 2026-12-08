/*
 * SLH-DSA-SHA2-128s signatures (FIPS 205)
 * https://github.com/jedisct1/slh-dsa.h
 *
 * ISC License
 *
 * Copyright (c) 2026
 * Frank Denis <github [at] pureftpd.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
 * DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
 * PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
 * ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
 * THIS SOFTWARE.
 */
#ifndef slhdsa_H
#define slhdsa_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__clang__) || defined(__GNUC__)
#    define SLHDSA_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#else
#    define SLHDSA_WARN_UNUSED_RESULT
#endif

#define slhdsa_PUBLICKEYBYTES   32U
#define slhdsa_SECRETKEYBYTES   64U
#define slhdsa_SEEDBYTES        48U
#define slhdsa_RNDBYTES         16U
#define slhdsa_BYTES            7856U
#define slhdsa_CONTEXTBYTES_MAX 255U
#define slhdsa_PASSES_DEFAULT   2U
#define slhdsa_PASSES_MAX       16U
#define slhdsa_PRIMITIVE        "SLH-DSA-SHA2-128s"

/*
 * Detects SHA-256 CPU instructions.
 * Multithreaded programs should call it before starting threads.
 */
void slhdsa_init(void);

int slhdsa_seed_keypair(uint8_t       pk[slhdsa_PUBLICKEYBYTES],
                        uint8_t       sk[slhdsa_SECRETKEYBYTES],
                        const uint8_t seed[slhdsa_SEEDBYTES]) SLHDSA_WARN_UNUSED_RESULT;

void slhdsa_sk_to_pk(uint8_t pk[slhdsa_PUBLICKEYBYTES], const uint8_t sk[slhdsa_SECRETKEYBYTES]);

int slhdsa_sign_detached(uint8_t       sig[slhdsa_BYTES],
                         const void   *m,
                         size_t        mlen,
                         const uint8_t sk[slhdsa_SECRETKEYBYTES],
                         const uint8_t rnd[slhdsa_RNDBYTES]) SLHDSA_WARN_UNUSED_RESULT;

int slhdsa_sign_detached_ctx(uint8_t       sig[slhdsa_BYTES],
                             const void   *m,
                             size_t        mlen,
                             const void   *ctx,
                             size_t        ctxlen,
                             const uint8_t sk[slhdsa_SECRETKEYBYTES],
                             const uint8_t rnd[slhdsa_RNDBYTES]) SLHDSA_WARN_UNUSED_RESULT;

int slhdsa_sign_detached_passes(uint8_t       sig[slhdsa_BYTES],
                                const void   *m,
                                size_t        mlen,
                                const void   *ctx,
                                size_t        ctxlen,
                                const uint8_t sk[slhdsa_SECRETKEYBYTES],
                                const uint8_t rnd[slhdsa_RNDBYTES],
                                size_t        passes) SLHDSA_WARN_UNUSED_RESULT;

int slhdsa_verify_detached(const uint8_t *sig,
                           size_t         siglen,
                           const void    *m,
                           size_t         mlen,
                           const uint8_t  pk[slhdsa_PUBLICKEYBYTES]) SLHDSA_WARN_UNUSED_RESULT;

int slhdsa_verify_detached_ctx(const uint8_t *sig,
                               size_t         siglen,
                               const void    *m,
                               size_t         mlen,
                               const void    *ctx,
                               size_t         ctxlen,
                               const uint8_t  pk[slhdsa_PUBLICKEYBYTES]) SLHDSA_WARN_UNUSED_RESULT;

#ifdef __cplusplus
}
#endif

#endif

#ifdef SLHDSA_IMPLEMENTATION
#ifndef slhdsa_IMPLEMENTATION_H
#    define slhdsa_IMPLEMENTATION_H

#    include <string.h>

#    if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#        define SLHDSA_INLINE static inline
#    elif defined(__clang__) || defined(__GNUC__)
#        define SLHDSA_INLINE static __inline__
#    elif defined(_MSC_VER)
#        define SLHDSA_INLINE static __inline
#    else
#        define SLHDSA_INLINE static
#    endif

#    if defined(__clang__) || defined(__GNUC__)
#        define SLHDSA_NOINLINE static __attribute__((noinline))
#    elif defined(_MSC_VER)
#        define SLHDSA_NOINLINE static __declspec(noinline)
#    else
#        define SLHDSA_NOINLINE static
#    endif

SLHDSA_INLINE void
slhdsa_store32_be(uint8_t dst[4], uint32_t w)
{
    dst[3] = (uint8_t) w;
    w >>= 8;
    dst[2] = (uint8_t) w;
    w >>= 8;
    dst[1] = (uint8_t) w;
    w >>= 8;
    dst[0] = (uint8_t) w;
}

SLHDSA_INLINE void
slhdsa_store64_be(uint8_t dst[8], uint64_t w)
{
    slhdsa_store32_be(dst, (uint32_t) (w >> 32));
    slhdsa_store32_be(dst + 4U, (uint32_t) w);
}

SLHDSA_INLINE uint32_t
slhdsa_load32_be(const uint8_t src[4])
{
    uint32_t w = (uint32_t) src[3];
    w |= (uint32_t) src[2] << 8;
    w |= (uint32_t) src[1] << 16;
    w |= (uint32_t) src[0] << 24;
    return w;
}

/*
 * To use your own SHA-256 implementation, define SLHDSA_SHA256_CUSTOM and, before including this
 * file, provide a `slhdsa_sha256_state` type and these functions. Copying a state with `=` must
 * create an independent copy.
 *
 * void slhdsa_sha256_init(slhdsa_sha256_state *st);
 * void slhdsa_sha256_update(slhdsa_sha256_state *st, const uint8_t *in, size_t inlen);
 * void slhdsa_sha256_final(slhdsa_sha256_state *st, uint8_t out[32]);
 */
#    if defined(SLHDSA_SHA256_PORTABLE) + defined(SLHDSA_SHA256_ARM64) +    \
            defined(SLHDSA_SHA256_X86_64) + defined(SLHDSA_SHA256_CUSTOM) > \
        1
#        error \
            "Define at most one of SLHDSA_SHA256_PORTABLE, SLHDSA_SHA256_ARM64, SLHDSA_SHA256_X86_64 and SLHDSA_SHA256_CUSTOM."
#    endif

#    if !defined(__TINYC__) && !defined(__COMPCERT__) && !defined(__PCC__) &&      \
        !defined(__NWCC__) && !defined(__KEFIRCC__) && !defined(__EMSCRIPTEN__) && \
        !defined(_M_ARM64EC) && !defined(__arm64ec__)

#        if (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__AARCH64EB__) && \
            !defined(__BIG_ENDIAN__) &&                                               \
            (defined(__AARCH64EL__) || defined(_M_ARM64) ||                           \
             (defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) &&          \
              (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)))
#            if !defined(__clang__) && defined(_MSC_VER) && _MSC_VER >= 1920
#                define SLHDSA_CAN_SHA256_ARM64
#            elif defined(__ARM_NEON) && defined(__has_include) &&                    \
                ((defined(__clang__) && __clang_major__ >= 16) ||                     \
                 (!defined(__clang__) && !defined(__NVCOMPILER) && !defined(__PGI) && \
                  defined(__GNUC__) && __GNUC__ >= 6))
#                if __has_include(<arm_neon.h>)
#                    define SLHDSA_CAN_SHA256_ARM64
#                endif
#            endif
#        endif

#        if defined(__x86_64__) || defined(__amd64__) || defined(_M_X64)
#            if !defined(__clang__) && !defined(__INTEL_COMPILER) && defined(_MSC_VER) && \
                _MSC_VER >= 1920
#                define SLHDSA_CAN_SHA256_X86_64
#            elif defined(__SSE2__) && defined(__has_include) && defined(__STDC_HOSTED__) && \
                __STDC_HOSTED__ && !defined(__clang__) && !defined(__INTEL_COMPILER) &&      \
                !defined(__NVCOMPILER) && !defined(__PGI) && defined(__GNUC__) && __GNUC__ >= 5
#                if __has_include(<immintrin.h>)
#                    define SLHDSA_CAN_SHA256_X86_64
#                endif
#            elif defined(__SSE2__) && defined(__has_include) && defined(__STDC_HOSTED__) && \
                __STDC_HOSTED__ && !defined(__SCE__) && defined(__clang__) &&                \
                __clang_major__ >= (defined(_MSC_VER) ? 19 : 9)
#                if __has_include(<immintrin.h>) && __has_extension(gnu_asm)
#                    define SLHDSA_CAN_SHA256_X86_64
#                endif
#            endif
#        endif

#    endif

#    if defined(SLHDSA_SHA256_ARM64)
#        ifndef SLHDSA_CAN_SHA256_ARM64
#            error \
                "SLHDSA_SHA256_ARM64 needs little-endian AArch64 and GCC 6, Clang 16 or MSVC 2019 or later."
#        endif
#    elif defined(SLHDSA_SHA256_X86_64)
#        ifndef SLHDSA_CAN_SHA256_X86_64
#            error "SLHDSA_SHA256_X86_64 needs x86_64 and GCC 5, Clang 9 or MSVC 2019 or later."
#        endif
#    elif !defined(SLHDSA_SHA256_PORTABLE) && !defined(SLHDSA_SHA256_CUSTOM)
#        if defined(SLHDSA_CAN_SHA256_ARM64)
/* Already enabled, or on Apple, where all 64-bit CPUs have them */
#            if defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO) ||       \
                (defined(__APPLE__) && defined(__STDC_HOSTED__) && __STDC_HOSTED__ && \
                 (defined(__ENVIRONMENT_OS_VERSION_MIN_REQUIRED__) ||                 \
                  defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__)))
#                define SLHDSA_SHA256_ARM64
#            elif defined(__linux__) && !defined(__UCLIBC__) && defined(__STDC_HOSTED__) && \
                __STDC_HOSTED__ && defined(__has_include)
#                if __has_include(<sys/auxv.h>)
#                    include <sys/auxv.h>
#                    define SLHDSA_SHA256_ARM64
#                    define SLHDSA_SHA256_DISPATCH
#                endif
#            endif
#        elif defined(SLHDSA_CAN_SHA256_X86_64)
#            define SLHDSA_SHA256_X86_64
#            if !defined(__SHA__) || !defined(__SSSE3__)
#                define SLHDSA_SHA256_DISPATCH
#            endif
#        endif
#    endif

#    undef SLHDSA_CAN_SHA256_X86_64
#    undef SLHDSA_CAN_SHA256_ARM64

#    if defined(SLHDSA_SHA256_ARM64)
#        if !defined(__clang__) && defined(_MSC_VER)
#            include <arm64_neon.h>
#        else
#            include <arm_neon.h>
#        endif
#    elif defined(SLHDSA_SHA256_X86_64)
#        if defined(SLHDSA_SHA256_DISPATCH) && !defined(__clang__) && defined(_MSC_VER)
#            include <intrin.h>
#        endif
#        include <immintrin.h>
#    endif

#    ifndef SLHDSA_SHA256_CUSTOM

typedef struct slhdsa_sha256_state {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buf[64];
    size_t   buf_len;
} slhdsa_sha256_state;

static const uint32_t slhdsa_sha256_iv[8] = { 0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                                              0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U };

static const uint32_t slhdsa_sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
    0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
    0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
    0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
    0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
    0xc67178f2U
};

#        if defined(SLHDSA_SHA256_ARM64)

#            ifdef __clang__
#                pragma clang attribute push(__attribute__((target("neon,sha2"))), \
                                             apply_to = function)
#            elif defined(__GNUC__)
#                pragma GCC push_options
#                pragma GCC target("+crypto")
#            endif

#            define SLHDSA_ARM_SHA256_QUAD(s0, s1, m, kptr)           \
                do {                                                  \
                    uint32x4_t t0_ = vaddq_u32((m), vld1q_u32(kptr)); \
                    uint32x4_t t1_ = (s0);                            \
                    (s0)           = vsha256hq_u32((s0), (s1), t0_);  \
                    (s1)           = vsha256h2q_u32((s1), t1_, t0_);  \
                } while (0)
#            define SLHDSA_ARM_SHA256_SCHED(m0, m1, m2, m3)   \
                do {                                          \
                    (m0) = vsha256su0q_u32((m0), (m1));       \
                    (m0) = vsha256su1q_u32((m0), (m2), (m3)); \
                } while (0)

SLHDSA_NOINLINE void
slhdsa_sha256_transform_hw(uint32_t state[8], const uint8_t block[64])
{
    uint32x4_t s0, s1, s0_save, s1_save;
    uint32x4_t m0, m1, m2, m3;

    s0      = vld1q_u32(&state[0]);
    s1      = vld1q_u32(&state[4]);
    s0_save = s0;
    s1_save = s1;

    m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[0])));
    m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[16])));
    m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[32])));
    m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(&block[48])));

    SLHDSA_ARM_SHA256_QUAD(s0, s1, m0, &slhdsa_sha256_k[0]);
    SLHDSA_ARM_SHA256_SCHED(m0, m1, m2, m3);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m1, &slhdsa_sha256_k[4]);
    SLHDSA_ARM_SHA256_SCHED(m1, m2, m3, m0);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m2, &slhdsa_sha256_k[8]);
    SLHDSA_ARM_SHA256_SCHED(m2, m3, m0, m1);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m3, &slhdsa_sha256_k[12]);
    SLHDSA_ARM_SHA256_SCHED(m3, m0, m1, m2);

    SLHDSA_ARM_SHA256_QUAD(s0, s1, m0, &slhdsa_sha256_k[16]);
    SLHDSA_ARM_SHA256_SCHED(m0, m1, m2, m3);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m1, &slhdsa_sha256_k[20]);
    SLHDSA_ARM_SHA256_SCHED(m1, m2, m3, m0);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m2, &slhdsa_sha256_k[24]);
    SLHDSA_ARM_SHA256_SCHED(m2, m3, m0, m1);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m3, &slhdsa_sha256_k[28]);
    SLHDSA_ARM_SHA256_SCHED(m3, m0, m1, m2);

    SLHDSA_ARM_SHA256_QUAD(s0, s1, m0, &slhdsa_sha256_k[32]);
    SLHDSA_ARM_SHA256_SCHED(m0, m1, m2, m3);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m1, &slhdsa_sha256_k[36]);
    SLHDSA_ARM_SHA256_SCHED(m1, m2, m3, m0);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m2, &slhdsa_sha256_k[40]);
    SLHDSA_ARM_SHA256_SCHED(m2, m3, m0, m1);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m3, &slhdsa_sha256_k[44]);
    SLHDSA_ARM_SHA256_SCHED(m3, m0, m1, m2);

    SLHDSA_ARM_SHA256_QUAD(s0, s1, m0, &slhdsa_sha256_k[48]);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m1, &slhdsa_sha256_k[52]);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m2, &slhdsa_sha256_k[56]);
    SLHDSA_ARM_SHA256_QUAD(s0, s1, m3, &slhdsa_sha256_k[60]);

    vst1q_u32(&state[0], vaddq_u32(s0, s0_save));
    vst1q_u32(&state[4], vaddq_u32(s1, s1_save));
}

#            undef SLHDSA_ARM_SHA256_SCHED
#            undef SLHDSA_ARM_SHA256_QUAD
#            ifdef __clang__
#                pragma clang attribute pop
#            elif defined(__GNUC__)
#                pragma GCC pop_options
#            endif

#        elif defined(SLHDSA_SHA256_X86_64)

#            ifdef __clang__
#                pragma clang attribute push(__attribute__((target("sha,ssse3"))), \
                                             apply_to = function)
#            elif defined(__GNUC__)
#                pragma GCC push_options
#                pragma GCC target("sha,ssse3")
#            endif

#            define SLHDSA_X86_SHA256_QUAD(abef, cdgh, m, kptr)          \
                do {                                                     \
                    __m128i kv_;                                         \
                    __m128i wk_;                                         \
                    memcpy(&kv_, (kptr), 16U);                           \
                    wk_    = _mm_add_epi32((m), kv_);                    \
                    (cdgh) = _mm_sha256rnds2_epu32((cdgh), (abef), wk_); \
                    wk_    = _mm_srli_si128(wk_, 8);                     \
                    (abef) = _mm_sha256rnds2_epu32((abef), (cdgh), wk_); \
                } while (0)
#            define SLHDSA_X86_SHA256_SCHED(m0, m1, m2, m3)                \
                do {                                                       \
                    (m0) = _mm_add_epi32(_mm_sha256msg1_epu32((m0), (m1)), \
                                         _mm_alignr_epi8((m3), (m2), 4));  \
                    (m0) = _mm_sha256msg2_epu32((m0), (m3));               \
                } while (0)

SLHDSA_NOINLINE void
slhdsa_sha256_transform_hw(uint32_t state[8], const uint8_t block[64])
{
    const __m128i bswap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    __m128i       s0, s1, abef, cdgh, abef_save, cdgh_save;
    __m128i       m0, m1, m2, m3;

    memcpy(&s0, &state[0], 16U);
    memcpy(&s1, &state[4], 16U);
    s0        = _mm_shuffle_epi32(s0, 0xb1);
    s1        = _mm_shuffle_epi32(s1, 0xb1);
    abef      = _mm_unpacklo_epi64(s1, s0);
    cdgh      = _mm_unpackhi_epi64(s1, s0);
    abef_save = abef;
    cdgh_save = cdgh;

    memcpy(&m0, &block[0], 16U);
    memcpy(&m1, &block[16], 16U);
    memcpy(&m2, &block[32], 16U);
    memcpy(&m3, &block[48], 16U);
    m0 = _mm_shuffle_epi8(m0, bswap);
    m1 = _mm_shuffle_epi8(m1, bswap);
    m2 = _mm_shuffle_epi8(m2, bswap);
    m3 = _mm_shuffle_epi8(m3, bswap);

    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m0, &slhdsa_sha256_k[0]);
    SLHDSA_X86_SHA256_SCHED(m0, m1, m2, m3);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m1, &slhdsa_sha256_k[4]);
    SLHDSA_X86_SHA256_SCHED(m1, m2, m3, m0);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m2, &slhdsa_sha256_k[8]);
    SLHDSA_X86_SHA256_SCHED(m2, m3, m0, m1);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m3, &slhdsa_sha256_k[12]);
    SLHDSA_X86_SHA256_SCHED(m3, m0, m1, m2);

    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m0, &slhdsa_sha256_k[16]);
    SLHDSA_X86_SHA256_SCHED(m0, m1, m2, m3);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m1, &slhdsa_sha256_k[20]);
    SLHDSA_X86_SHA256_SCHED(m1, m2, m3, m0);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m2, &slhdsa_sha256_k[24]);
    SLHDSA_X86_SHA256_SCHED(m2, m3, m0, m1);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m3, &slhdsa_sha256_k[28]);
    SLHDSA_X86_SHA256_SCHED(m3, m0, m1, m2);

    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m0, &slhdsa_sha256_k[32]);
    SLHDSA_X86_SHA256_SCHED(m0, m1, m2, m3);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m1, &slhdsa_sha256_k[36]);
    SLHDSA_X86_SHA256_SCHED(m1, m2, m3, m0);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m2, &slhdsa_sha256_k[40]);
    SLHDSA_X86_SHA256_SCHED(m2, m3, m0, m1);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m3, &slhdsa_sha256_k[44]);
    SLHDSA_X86_SHA256_SCHED(m3, m0, m1, m2);

    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m0, &slhdsa_sha256_k[48]);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m1, &slhdsa_sha256_k[52]);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m2, &slhdsa_sha256_k[56]);
    SLHDSA_X86_SHA256_QUAD(abef, cdgh, m3, &slhdsa_sha256_k[60]);

    abef = _mm_add_epi32(abef, abef_save);
    cdgh = _mm_add_epi32(cdgh, cdgh_save);
    s0   = _mm_shuffle_epi32(_mm_unpackhi_epi64(abef, cdgh), 0xb1);
    s1   = _mm_shuffle_epi32(_mm_unpacklo_epi64(abef, cdgh), 0xb1);
    memcpy(&state[0], &s0, 16U);
    memcpy(&state[4], &s1, 16U);
}

#            undef SLHDSA_X86_SHA256_SCHED
#            undef SLHDSA_X86_SHA256_QUAD
#            ifdef __clang__
#                pragma clang attribute pop
#            elif defined(__GNUC__)
#                pragma GCC pop_options
#            endif

#        endif

#        if (!defined(SLHDSA_SHA256_ARM64) && !defined(SLHDSA_SHA256_X86_64)) || \
            defined(SLHDSA_SHA256_DISPATCH)

#            define SLHDSA_ROTR32(x, b) (((x) >> (b)) | ((x) << (32U - (b))))
#            define SLHDSA_S0(x) \
                (SLHDSA_ROTR32((x), 2U) ^ SLHDSA_ROTR32((x), 13U) ^ SLHDSA_ROTR32((x), 22U))
#            define SLHDSA_S1(x) \
                (SLHDSA_ROTR32((x), 6U) ^ SLHDSA_ROTR32((x), 11U) ^ SLHDSA_ROTR32((x), 25U))
#            define SLHDSA_s0(x) (SLHDSA_ROTR32((x), 7U) ^ SLHDSA_ROTR32((x), 18U) ^ ((x) >> 3))
#            define SLHDSA_s1(x) (SLHDSA_ROTR32((x), 17U) ^ SLHDSA_ROTR32((x), 19U) ^ ((x) >> 10))
#            define SLHDSA_SHA256_RND(a, b, c, d, e, f, g, h, wj, kj)                              \
                do {                                                                               \
                    uint32_t t1_ = (h) + SLHDSA_S1(e) + (((e) & ((f) ^ (g))) ^ (g)) + (kj) + (wj); \
                    (d) += t1_;                                                                    \
                    (h) = t1_ + SLHDSA_S0(a) + (((a) & ((b) | (c))) | ((b) & (c)));                \
                } while (0)
#            define SLHDSA_SHA256_SCH(w0, w1, w9, w14) \
                ((w0) += SLHDSA_s1(w14) + (w9) + SLHDSA_s0(w1))

SLHDSA_NOINLINE void
slhdsa_sha256_transform_portable(uint32_t state[8], const uint8_t block[64])
{
    uint32_t     w0, w1, w2, w3, w4, w5, w6, w7;
    uint32_t     w8, w9, w10, w11, w12, w13, w14, w15;
    uint32_t     a, b, c, d, e, f, g, h;
    unsigned int i;

    w0  = slhdsa_load32_be(block + 0U);
    w1  = slhdsa_load32_be(block + 4U);
    w2  = slhdsa_load32_be(block + 8U);
    w3  = slhdsa_load32_be(block + 12U);
    w4  = slhdsa_load32_be(block + 16U);
    w5  = slhdsa_load32_be(block + 20U);
    w6  = slhdsa_load32_be(block + 24U);
    w7  = slhdsa_load32_be(block + 28U);
    w8  = slhdsa_load32_be(block + 32U);
    w9  = slhdsa_load32_be(block + 36U);
    w10 = slhdsa_load32_be(block + 40U);
    w11 = slhdsa_load32_be(block + 44U);
    w12 = slhdsa_load32_be(block + 48U);
    w13 = slhdsa_load32_be(block + 52U);
    w14 = slhdsa_load32_be(block + 56U);
    w15 = slhdsa_load32_be(block + 60U);

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    for (i = 0U; i < 64U; i += 16U) {
        SLHDSA_SHA256_RND(a, b, c, d, e, f, g, h, w0, slhdsa_sha256_k[i + 0U]);
        SLHDSA_SHA256_RND(h, a, b, c, d, e, f, g, w1, slhdsa_sha256_k[i + 1U]);
        SLHDSA_SHA256_RND(g, h, a, b, c, d, e, f, w2, slhdsa_sha256_k[i + 2U]);
        SLHDSA_SHA256_RND(f, g, h, a, b, c, d, e, w3, slhdsa_sha256_k[i + 3U]);
        SLHDSA_SHA256_RND(e, f, g, h, a, b, c, d, w4, slhdsa_sha256_k[i + 4U]);
        SLHDSA_SHA256_RND(d, e, f, g, h, a, b, c, w5, slhdsa_sha256_k[i + 5U]);
        SLHDSA_SHA256_RND(c, d, e, f, g, h, a, b, w6, slhdsa_sha256_k[i + 6U]);
        SLHDSA_SHA256_RND(b, c, d, e, f, g, h, a, w7, slhdsa_sha256_k[i + 7U]);
        SLHDSA_SHA256_RND(a, b, c, d, e, f, g, h, w8, slhdsa_sha256_k[i + 8U]);
        SLHDSA_SHA256_RND(h, a, b, c, d, e, f, g, w9, slhdsa_sha256_k[i + 9U]);
        SLHDSA_SHA256_RND(g, h, a, b, c, d, e, f, w10, slhdsa_sha256_k[i + 10U]);
        SLHDSA_SHA256_RND(f, g, h, a, b, c, d, e, w11, slhdsa_sha256_k[i + 11U]);
        SLHDSA_SHA256_RND(e, f, g, h, a, b, c, d, w12, slhdsa_sha256_k[i + 12U]);
        SLHDSA_SHA256_RND(d, e, f, g, h, a, b, c, w13, slhdsa_sha256_k[i + 13U]);
        SLHDSA_SHA256_RND(c, d, e, f, g, h, a, b, w14, slhdsa_sha256_k[i + 14U]);
        SLHDSA_SHA256_RND(b, c, d, e, f, g, h, a, w15, slhdsa_sha256_k[i + 15U]);
        if (i == 48U) {
            break;
        }
        SLHDSA_SHA256_SCH(w0, w1, w9, w14);
        SLHDSA_SHA256_SCH(w1, w2, w10, w15);
        SLHDSA_SHA256_SCH(w2, w3, w11, w0);
        SLHDSA_SHA256_SCH(w3, w4, w12, w1);
        SLHDSA_SHA256_SCH(w4, w5, w13, w2);
        SLHDSA_SHA256_SCH(w5, w6, w14, w3);
        SLHDSA_SHA256_SCH(w6, w7, w15, w4);
        SLHDSA_SHA256_SCH(w7, w8, w0, w5);
        SLHDSA_SHA256_SCH(w8, w9, w1, w6);
        SLHDSA_SHA256_SCH(w9, w10, w2, w7);
        SLHDSA_SHA256_SCH(w10, w11, w3, w8);
        SLHDSA_SHA256_SCH(w11, w12, w4, w9);
        SLHDSA_SHA256_SCH(w12, w13, w5, w10);
        SLHDSA_SHA256_SCH(w13, w14, w6, w11);
        SLHDSA_SHA256_SCH(w14, w15, w7, w12);
        SLHDSA_SHA256_SCH(w15, w0, w8, w13);
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

#            undef SLHDSA_SHA256_SCH
#            undef SLHDSA_SHA256_RND
#            undef SLHDSA_s1
#            undef SLHDSA_s0
#            undef SLHDSA_S1
#            undef SLHDSA_S0
#            undef SLHDSA_ROTR32

#        endif

#        if defined(SLHDSA_SHA256_DISPATCH)

static int slhdsa_sha256_hw = -1;

#            ifdef SLHDSA_SHA256_X86_64
static uint32_t
slhdsa_cpuid(uint32_t leaf, unsigned int reg)
{
    uint32_t r[4];

#                if !defined(__clang__) && defined(_MSC_VER)
    __cpuidex((int *) r, (int) leaf, 0);
#                else
    __asm__ __volatile__("cpuid"
                         : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                         : "0"(leaf), "2"(0U));
#                endif
    return r[reg];
}
#            endif

SLHDSA_NOINLINE int
slhdsa_sha256_detect(void)
{
    if (slhdsa_sha256_hw >= 0) {
        return slhdsa_sha256_hw;
    }
#            if defined(SLHDSA_SHA256_X86_64)
    /* SSSE3 and SHA */
    slhdsa_sha256_hw = slhdsa_cpuid(0U, 0U) >= 7U &&
                       ((slhdsa_cpuid(1U, 2U) >> 9) & (slhdsa_cpuid(7U, 1U) >> 29) & 1U) != 0U;
#            else
    slhdsa_sha256_hw = (getauxval(AT_HWCAP) & (1UL << 6)) != 0U; /* HWCAP_SHA2 */
#            endif
    return slhdsa_sha256_hw;
}

SLHDSA_NOINLINE void
slhdsa_sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    int hw = slhdsa_sha256_hw;

    if (hw < 0) {
        hw = slhdsa_sha256_detect();
    }
    if (hw == 1) {
        slhdsa_sha256_transform_hw(state, block);
    } else {
        slhdsa_sha256_transform_portable(state, block);
    }
}

#        elif defined(SLHDSA_SHA256_ARM64) || defined(SLHDSA_SHA256_X86_64)
#            define slhdsa_sha256_transform slhdsa_sha256_transform_hw
#        else
#            define slhdsa_sha256_transform slhdsa_sha256_transform_portable
#        endif

static void
slhdsa_sha256_init(slhdsa_sha256_state *st)
{
    memcpy(st->state, slhdsa_sha256_iv, sizeof st->state);
    st->count   = 0U;
    st->buf_len = 0U;
}

static void
slhdsa_sha256_update(slhdsa_sha256_state *st, const uint8_t *in, size_t inlen)
{
    size_t take;

    if (inlen == 0U) {
        return;
    }
    st->count += (uint64_t) inlen << 3;
    if (st->buf_len > 0U) {
        take = 64U - st->buf_len;
        if (take > inlen) {
            take = inlen;
        }
        memcpy(st->buf + st->buf_len, in, take);
        st->buf_len += take;
        in += take;
        inlen -= take;
        if (st->buf_len == 64U) {
            slhdsa_sha256_transform(st->state, st->buf);
            st->buf_len = 0U;
        }
    }
    while (inlen >= 64U) {
        slhdsa_sha256_transform(st->state, in);
        in += 64U;
        inlen -= 64U;
    }
    if (inlen > 0U) {
        memcpy(st->buf, in, inlen);
        st->buf_len = inlen;
    }
}

static void
slhdsa_sha256_final_words(slhdsa_sha256_state *st, uint8_t *out, unsigned int words)
{
    unsigned int i;

    st->buf[st->buf_len++] = 0x80U;
    if (st->buf_len > 56U) {
        if (st->buf_len < 64U) {
            memset(st->buf + st->buf_len, 0, 64U - st->buf_len);
        }
        slhdsa_sha256_transform(st->state, st->buf);
        st->buf_len = 0U;
    }
    if (st->buf_len < 56U) {
        memset(st->buf + st->buf_len, 0, 56U - st->buf_len);
    }
    slhdsa_store64_be(st->buf + 56U, st->count);
    slhdsa_sha256_transform(st->state, st->buf);

    for (i = 0U; i < words; i++) {
        slhdsa_store32_be(out + i * 4U, st->state[i]);
    }
}

#    else

static void
slhdsa_sha256_final_words(slhdsa_sha256_state *st, uint8_t *out, unsigned int words)
{
    uint8_t digest[32];

    slhdsa_sha256_final(st, digest);
    memcpy(out, digest, words * 4U);
}

#    endif

void
slhdsa_init(void)
{
#    ifdef SLHDSA_SHA256_DISPATCH
    slhdsa_sha256_detect();
#    endif
}

#    ifdef __cplusplus
extern "C" {
#    endif

#    define SLHDSA_COMPILER_ASSERT(X) (void) sizeof(char[(X) ? 1 : -1])

#    define SLHDSA_N              16U
#    define SLHDSA_D              7U
#    define SLHDSA_XMSS_HEIGHT    9U
#    define SLHDSA_XMSS_LEAF_MASK ((1U << SLHDSA_XMSS_HEIGHT) - 1U)
#    define SLHDSA_TREE_MASK      (((uint64_t) 1U << ((SLHDSA_D - 1U) * SLHDSA_XMSS_HEIGHT)) - 1U)
#    define SLHDSA_FORS_TREES     14U
#    define SLHDSA_FORS_HEIGHT    12U
#    define SLHDSA_WOTS_CHAINS    35U
#    define SLHDSA_WOTS_MAX_DIGIT 15U
#    define SLHDSA_ADRS_BYTES     22U
#    define SLHDSA_FORS_SIGBYTES  ((1U + SLHDSA_FORS_HEIGHT) * SLHDSA_N)
#    define SLHDSA_XMSS_SIGBYTES  ((SLHDSA_WOTS_CHAINS + SLHDSA_XMSS_HEIGHT) * SLHDSA_N)

#    define SLHDSA_ADRS_WOTS_HASH  0U
#    define SLHDSA_ADRS_WOTS_PK    1U
#    define SLHDSA_ADRS_TREE       2U
#    define SLHDSA_ADRS_FORS_TREE  3U
#    define SLHDSA_ADRS_FORS_ROOTS 4U
#    define SLHDSA_ADRS_WOTS_PRF   5U
#    define SLHDSA_ADRS_FORS_PRF   6U

static volatile uint32_t slhdsa_optblocker_u32;

static void
slhdsa_mem_zero(void *pnt, size_t len)
{
    volatile unsigned char *pnt_ = (volatile unsigned char *) pnt;
    size_t                  i    = 0U;

    while (i < len) {
        pnt_[i++] = 0U;
    }
#    if defined(__clang__) || defined(__GNUC__)
    __asm__ __volatile__("" : : "r"(pnt) : "memory");
#    endif
}

static int
slhdsa_ct_verify(const uint8_t *b1_, const uint8_t *b2_, size_t len)
{
    const volatile uint8_t *b1 = (const volatile uint8_t *) b1_;
    const volatile uint8_t *b2 = (const volatile uint8_t *) b2_;
    uint32_t                d  = 0U;
    size_t                  i;

    for (i = 0U; i < len; i++) {
        d |= (uint32_t) (b1[i] ^ b2[i]);
    }
    d |= slhdsa_optblocker_u32;
#    if defined(__clang__) || defined(__GNUC__)
    __asm__ __volatile__("" : "+r"(d) :);
#    endif

    return (d == 0U) ? 0 : -1;
}

static void
slhdsa_sha256_update_pure_msg(slhdsa_sha256_state *st, const uint8_t *ctx, size_t ctxlen,
                              const uint8_t *m, size_t mlen)
{
    uint8_t hdr[2];

    hdr[0] = 0U;
    hdr[1] = (uint8_t) ctxlen;
    slhdsa_sha256_update(st, hdr, 2U);
    if (ctxlen > 0U) {
        slhdsa_sha256_update(st, ctx, ctxlen);
    }
    if (mlen > 0U) {
        slhdsa_sha256_update(st, m, mlen);
    }
}

typedef struct slhdsa_ctx {
    slhdsa_sha256_state seeded;
    slhdsa_sha256_state st;
#    ifdef SLHDSA_SHA256_CUSTOM
    uint8_t digest[32];
#    endif
} slhdsa_ctx;

static void
slhdsa_ctx_init(slhdsa_ctx *hctx, const uint8_t pk_seed[SLHDSA_N])
{
    uint8_t block[64];

    memset(block, 0, sizeof block);
    memcpy(block, pk_seed, SLHDSA_N);
    slhdsa_sha256_init(&hctx->seeded);
    slhdsa_sha256_update(&hctx->seeded, block, sizeof block);
}

SLHDSA_INLINE void
slhdsa_thash_init(slhdsa_sha256_state *st,
                  const slhdsa_ctx    *hctx,
                  const uint8_t        adrs[SLHDSA_ADRS_BYTES])
{
#    ifdef SLHDSA_SHA256_CUSTOM
    *st = hctx->seeded;
    slhdsa_sha256_update(st, adrs, SLHDSA_ADRS_BYTES);
#    else
    memcpy(st->state, hctx->seeded.state, sizeof st->state);
    st->count = (uint64_t) (64U + SLHDSA_ADRS_BYTES) << 3;
    memcpy(st->buf, adrs, SLHDSA_ADRS_BYTES);
    st->buf_len = SLHDSA_ADRS_BYTES;
#    endif
}

/* word1 and word2 are the last two ADRS words. */
SLHDSA_INLINE void
slhdsa_thash(uint8_t        out[SLHDSA_N],
             slhdsa_ctx    *hctx,
             const uint8_t  adrs[SLHDSA_ADRS_BYTES],
             uint32_t       word1,
             uint32_t       word2,
             const uint8_t *in,
             size_t         inlen)
{
#    ifdef SLHDSA_SHA256_CUSTOM
    uint8_t full_adrs[SLHDSA_ADRS_BYTES];

    memcpy(full_adrs, adrs, 14U);
    slhdsa_store32_be(full_adrs + 14U, word1);
    slhdsa_store32_be(full_adrs + 18U, word2);
    slhdsa_thash_init(&hctx->st, hctx, full_adrs);
    slhdsa_sha256_update(&hctx->st, in, inlen);
    slhdsa_sha256_final(&hctx->st, hctx->digest);
    memcpy(out, hctx->digest, SLHDSA_N);
#    else
    slhdsa_sha256_state *st  = &hctx->st;
    size_t               len = SLHDSA_ADRS_BYTES + inlen;
    unsigned int         i;
    uint8_t              words[8];

    memcpy(st->state, hctx->seeded.state, sizeof st->state);
    memcpy(st->buf, adrs, 14U);
    slhdsa_store32_be(words, word1);
    slhdsa_store32_be(words + 4U, word2);
    memcpy(st->buf + 14U, words, 8U);
    if (inlen > 2U * SLHDSA_N) {
        st->count   = (uint64_t) (64U + SLHDSA_ADRS_BYTES) << 3;
        st->buf_len = SLHDSA_ADRS_BYTES;
        slhdsa_sha256_update(st, in, inlen);
        slhdsa_sha256_final_words(st, out, 4U);
        return;
    }
    memcpy(st->buf + SLHDSA_ADRS_BYTES, in, inlen);
    st->buf[len] = 0x80U;
    memset(st->buf + len + 1U, 0, 55U - len);
    slhdsa_store64_be(st->buf + 56U, (uint64_t) (64U + len) << 3);
    slhdsa_sha256_transform(st->state, st->buf);
    for (i = 0U; i < 4U; i++) {
        slhdsa_store32_be(out + i * 4U, st->state[i]);
    }
#    endif
}

SLHDSA_INLINE void
slhdsa_adrs_set_layer_tree(uint8_t adrs[SLHDSA_ADRS_BYTES], uint8_t layer, uint64_t tree)
{
    adrs[0] = layer;
    slhdsa_store64_be(adrs + 1U, tree);
    memset(adrs + 9U, 0, SLHDSA_ADRS_BYTES - 9U);
}

SLHDSA_INLINE void
slhdsa_adrs_init(uint8_t       adrs[SLHDSA_ADRS_BYTES],
                 const uint8_t base[SLHDSA_ADRS_BYTES],
                 uint8_t       type,
                 uint32_t      key_pair)
{
    memcpy(adrs, base, SLHDSA_ADRS_BYTES);
    adrs[9] = type;
    slhdsa_store32_be(adrs + 10U, key_pair);
    memset(adrs + 14U, 0, SLHDSA_ADRS_BYTES - 14U);
}

static void
slhdsa_hmac_init(slhdsa_sha256_state *st, uint8_t masked_key[SLHDSA_N], const volatile uint8_t *key,
                 uint8_t pad)
{
    uint8_t      padding[64U - SLHDSA_N];
    unsigned int i;

    for (i = 0U; i < SLHDSA_N; i++) {
        masked_key[i] = key[i] ^ pad;
    }
    memset(padding, pad, sizeof padding);
    slhdsa_sha256_init(st);
    slhdsa_sha256_update(st, masked_key, SLHDSA_N);
    slhdsa_sha256_update(st, padding, sizeof padding);
}

static void
slhdsa_select_keys(uint32_t       fors_leaves[SLHDSA_FORS_TREES],
                   uint64_t      *tree,
                   uint32_t      *key_pair,
                   const uint8_t  r[SLHDSA_N],
                   const uint8_t  pk[slhdsa_PUBLICKEYBYTES],
                   const uint8_t *ctx,
                   size_t         ctxlen,
                   const uint8_t *m,
                   size_t         mlen)
{
    static const uint8_t ctr_zero[4] = { 0U, 0U, 0U, 0U };
    slhdsa_sha256_state  st;
    uint8_t              digest[32];
    const uint8_t       *d = digest;
    uint32_t             i;

    slhdsa_sha256_init(&st);
    slhdsa_sha256_update(&st, r, SLHDSA_N);
    slhdsa_sha256_update(&st, pk, slhdsa_PUBLICKEYBYTES);
    slhdsa_sha256_update_pure_msg(&st, ctx, ctxlen, m, mlen);
    slhdsa_sha256_final_words(&st, digest, 8U);

    slhdsa_sha256_init(&st);
    slhdsa_sha256_update(&st, r, SLHDSA_N);
    slhdsa_sha256_update(&st, pk, SLHDSA_N);
    slhdsa_sha256_update(&st, digest, 32U);
    slhdsa_sha256_update(&st, ctr_zero, 4U);
    slhdsa_sha256_final_words(&st, digest, 8U);

    for (i = 0U; i < SLHDSA_FORS_TREES; i += 2U) {
        fors_leaves[i]      = (i << SLHDSA_FORS_HEIGHT) | ((uint32_t) d[0] << 4) | (d[1] >> 4);
        fors_leaves[i + 1U] = ((i + 1U) << SLHDSA_FORS_HEIGHT) | ((d[1] & 0x0fU) << 8) | d[2];
        d += 3;
    }

    *tree = (((uint64_t) slhdsa_load32_be(digest + 20U) << 32) | slhdsa_load32_be(digest + 24U)) &
            SLHDSA_TREE_MASK;
    *key_pair = (((uint32_t) digest[28] << 8) | (uint32_t) digest[29]) & SLHDSA_XMSS_LEAF_MASK;
}

static void
slhdsa_wots_digits(uint32_t digits[SLHDSA_WOTS_CHAINS], const uint8_t msg[SLHDSA_N])
{
    uint32_t     csum = 0U;
    unsigned int i;

    for (i = 0U; i < SLHDSA_N; i++) {
        digits[2U * i]      = (uint32_t) (msg[i] >> 4);
        digits[2U * i + 1U] = (uint32_t) (msg[i] & 0x0fU);
        csum += SLHDSA_WOTS_MAX_DIGIT - digits[2U * i];
        csum += SLHDSA_WOTS_MAX_DIGIT - digits[2U * i + 1U];
    }
    digits[32] = (csum >> 8) & 0x0fU;
    digits[33] = (csum >> 4) & 0x0fU;
    digits[34] = csum & 0x0fU;
}

static void
slhdsa_wots_pk(uint8_t        pk_out[SLHDSA_N],
               uint8_t        nodes[SLHDSA_WOTS_CHAINS * SLHDSA_N],
               slhdsa_ctx    *hctx,
               const uint8_t  base_adrs[SLHDSA_ADRS_BYTES],
               uint32_t       key_pair,
               const uint32_t digits[SLHDSA_WOTS_CHAINS])
{
    uint8_t  adrs[SLHDSA_ADRS_BYTES];
    uint32_t i;
    uint32_t step;

    slhdsa_adrs_init(adrs, base_adrs, SLHDSA_ADRS_WOTS_HASH, key_pair);
    for (step = 0U; step < SLHDSA_WOTS_MAX_DIGIT; step++) {
        for (i = 0U; i < SLHDSA_WOTS_CHAINS; i++) {
            if (step >= digits[i]) {
                slhdsa_thash(nodes + i * SLHDSA_N, hctx, adrs, i, step, nodes + i * SLHDSA_N,
                             SLHDSA_N);
            }
        }
    }
    slhdsa_adrs_init(adrs, base_adrs, SLHDSA_ADRS_WOTS_PK, key_pair);
    slhdsa_thash(pk_out, hctx, adrs, 0U, 0U, nodes, SLHDSA_WOTS_CHAINS * SLHDSA_N);
}

typedef struct slhdsa_sig_writer {
    uint8_t *sig;
    size_t   pos;
    uint32_t diff;
    int      compare_only;
    int      err;
} slhdsa_sig_writer;

static void
slhdsa_sig_write(slhdsa_sig_writer *w, const uint8_t *chunk, size_t len)
{
    const volatile uint8_t *s;
    size_t                  i;

    if (w->err != 0 || w->pos > slhdsa_BYTES || len > slhdsa_BYTES - w->pos) {
        w->err = 1;
        return;
    }
    if (w->compare_only == 0) {
        memcpy(w->sig + w->pos, chunk, len);
    } else {
        s = (const volatile uint8_t *) (w->sig + w->pos);
        for (i = 0U; i < len; i++) {
            w->diff |= (uint32_t) (s[i] ^ chunk[i]);
        }
    }
    w->pos += len;
}

static void
slhdsa_treehash(uint8_t            root[SLHDSA_N],
                slhdsa_sig_writer *writer,
                slhdsa_ctx        *hctx,
                const uint8_t      sk_seed[SLHDSA_N],
                const uint8_t      base_adrs[SLHDSA_ADRS_BYTES],
                uint32_t           key_pair,
                uint32_t           signed_leaf,
                int                is_fors)
{
    static const uint32_t no_digits[SLHDSA_WOTS_CHAINS] = { 0U };
    uint8_t               stack[(SLHDSA_FORS_HEIGHT + 1U) * SLHDSA_N];
    uint8_t               path[SLHDSA_FORS_HEIGHT * SLHDSA_N];
    uint8_t               wots_nodes[SLHDSA_WOTS_CHAINS * SLHDSA_N];
    uint8_t               tree_adrs[SLHDSA_ADRS_BYTES];
    uint8_t               prf_adrs[SLHDSA_ADRS_BYTES];
    uint8_t              *node       = stack;
    unsigned int          height     = (is_fors != 0) ? SLHDSA_FORS_HEIGHT : SLHDSA_XMSS_HEIGHT;
    uint32_t              first_leaf = (signed_leaf >> height) << height;
    uint32_t              i;
    uint32_t              j;
    uint32_t              idx;
    unsigned int          z;

    if (is_fors != 0) {
        slhdsa_adrs_init(prf_adrs, base_adrs, SLHDSA_ADRS_FORS_PRF, key_pair);
        slhdsa_adrs_init(tree_adrs, base_adrs, SLHDSA_ADRS_FORS_TREE, key_pair);
    } else {
        slhdsa_adrs_init(tree_adrs, base_adrs, SLHDSA_ADRS_TREE, 0U);
    }

    for (i = 0U; i < ((uint32_t) 1U << height); i++) {
        idx = first_leaf + i;
        if (is_fors != 0) {
            slhdsa_thash(node, hctx, prf_adrs, 0U, idx, sk_seed, SLHDSA_N);
            slhdsa_thash(node, hctx, tree_adrs, 0U, idx, node, SLHDSA_N);
        } else {
            slhdsa_adrs_init(prf_adrs, base_adrs, SLHDSA_ADRS_WOTS_PRF, idx);
            for (j = 0U; j < SLHDSA_WOTS_CHAINS; j++) {
                slhdsa_thash(wots_nodes + j * SLHDSA_N, hctx, prf_adrs, j, 0U, sk_seed, SLHDSA_N);
            }
            slhdsa_wots_pk(node, wots_nodes, hctx, base_adrs, idx, no_digits);
        }
        for (z = 0U;; z++) {
            if (z < height && idx == ((signed_leaf >> z) ^ 1U)) {
                memcpy(path + (size_t) z * SLHDSA_N, node, SLHDSA_N);
            }
            if (((i >> z) & 1U) == 0U) {
                break;
            }
            idx >>= 1;
            node -= SLHDSA_N;
            slhdsa_thash(node, hctx, tree_adrs, z + 1U, idx, node, 2U * SLHDSA_N);
        }
        node += SLHDSA_N;
    }

    memcpy(root, stack, SLHDSA_N);
    if (writer != NULL) {
        slhdsa_sig_write(writer, path, (size_t) height * SLHDSA_N);
    }
}

static void
slhdsa_root_from_path(uint8_t        node[SLHDSA_N],
                      slhdsa_ctx    *hctx,
                      const uint8_t  tree_adrs[SLHDSA_ADRS_BYTES],
                      uint32_t       idx,
                      const uint8_t *path,
                      unsigned int   height)
{
    uint8_t      children[2U * SLHDSA_N];
    unsigned int z;

    for (z = 0U; z < height; z++) {
        if ((idx & 1U) == 0U) {
            memcpy(children, node, SLHDSA_N);
            memcpy(children + SLHDSA_N, path + (size_t) z * SLHDSA_N, SLHDSA_N);
        } else {
            memcpy(children, path + (size_t) z * SLHDSA_N, SLHDSA_N);
            memcpy(children + SLHDSA_N, node, SLHDSA_N);
        }
        idx >>= 1;
        slhdsa_thash(node, hctx, tree_adrs, z + 1U, idx, children, sizeof children);
    }
}

SLHDSA_NOINLINE int
slhdsa_sign_pass(slhdsa_sig_writer *writer,
                 const uint8_t     *ctx,
                 size_t             ctxlen,
                 const uint8_t     *m,
                 size_t             mlen,
                 const uint8_t      sk[slhdsa_SECRETKEYBYTES],
                 const uint8_t      opt_rand[SLHDSA_N])
{
    slhdsa_ctx          hctx;
    slhdsa_sha256_state prf_st;
    slhdsa_sha256_state roots_st;
    uint8_t             r[SLHDSA_N];
    uint8_t             inner[32];
    uint8_t             node[SLHDSA_N];
    uint8_t             secret[SLHDSA_N];
    uint8_t             adrs[SLHDSA_ADRS_BYTES];
    uint8_t             sub_adrs[SLHDSA_ADRS_BYTES];
    uint8_t             prf_adrs[SLHDSA_ADRS_BYTES];
    uint32_t            fors_leaves[SLHDSA_FORS_TREES];
    uint32_t            digits[SLHDSA_WOTS_CHAINS];
    uint64_t            tree;
    uint32_t            key_pair;
    uint32_t            step;
    const uint8_t      *sk_seed = sk;
    const uint8_t      *sk_prf  = sk + SLHDSA_N;
    const uint8_t      *pk      = sk + 2U * SLHDSA_N;
    const uint8_t      *pk_seed = pk;
    const uint8_t      *pk_root = pk + SLHDSA_N;
    unsigned int        i;
    unsigned int        layer;

    slhdsa_ctx_init(&hctx, pk_seed);

    slhdsa_hmac_init(&prf_st, r, sk_prf, 0x36U);
    slhdsa_sha256_update(&prf_st, opt_rand, SLHDSA_N);
    slhdsa_sha256_update_pure_msg(&prf_st, ctx, ctxlen, m, mlen);
    slhdsa_sha256_final_words(&prf_st, inner, 8U);
    slhdsa_hmac_init(&prf_st, r, sk_prf, 0x5cU);
    slhdsa_sha256_update(&prf_st, inner, 32U);
    slhdsa_sha256_final_words(&prf_st, r, 4U);
    slhdsa_sig_write(writer, r, SLHDSA_N);

    slhdsa_select_keys(fors_leaves, &tree, &key_pair, r, pk, ctx, ctxlen, m, mlen);

    slhdsa_adrs_set_layer_tree(adrs, 0U, tree);
    slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_FORS_ROOTS, key_pair);
    slhdsa_thash_init(&roots_st, &hctx, sub_adrs);

    slhdsa_adrs_init(prf_adrs, adrs, SLHDSA_ADRS_FORS_PRF, key_pair);
    for (i = 0U; i < SLHDSA_FORS_TREES; i++) {
        slhdsa_thash(secret, &hctx, prf_adrs, 0U, fors_leaves[i], sk_seed, SLHDSA_N);
        slhdsa_sig_write(writer, secret, SLHDSA_N);
        slhdsa_treehash(node, writer, &hctx, sk_seed, adrs, key_pair, fors_leaves[i], 1);
        slhdsa_sha256_update(&roots_st, node, SLHDSA_N);
    }
    slhdsa_sha256_final_words(&roots_st, node, 4U);

    for (layer = 0U; layer < SLHDSA_D; layer++) {
        slhdsa_adrs_set_layer_tree(adrs, (uint8_t) layer, tree);
        slhdsa_wots_digits(digits, node);

        slhdsa_adrs_init(prf_adrs, adrs, SLHDSA_ADRS_WOTS_PRF, key_pair);
        slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_WOTS_HASH, key_pair);
        for (i = 0U; i < SLHDSA_WOTS_CHAINS; i++) {
            slhdsa_thash(secret, &hctx, prf_adrs, i, 0U, sk_seed, SLHDSA_N);
            for (step = 0U; step < digits[i]; step++) {
                slhdsa_thash(secret, &hctx, sub_adrs, i, step, secret, SLHDSA_N);
            }
            slhdsa_sig_write(writer, secret, SLHDSA_N);
        }

        slhdsa_treehash(node, writer, &hctx, sk_seed, adrs, key_pair, key_pair, 0);
        key_pair = (uint32_t) tree & SLHDSA_XMSS_LEAF_MASK;
        tree >>= SLHDSA_XMSS_HEIGHT;
    }

    return slhdsa_ct_verify(node, pk_root, SLHDSA_N);
}

static int
slhdsa_verify_core(const uint8_t  sig[slhdsa_BYTES],
                   const uint8_t *ctx,
                   size_t         ctxlen,
                   const uint8_t *m,
                   size_t         mlen,
                   const uint8_t  pk[slhdsa_PUBLICKEYBYTES])
{
    slhdsa_ctx          hctx;
    slhdsa_sha256_state roots_st;
    uint8_t             adrs[SLHDSA_ADRS_BYTES];
    uint8_t             sub_adrs[SLHDSA_ADRS_BYTES];
    uint8_t             node[SLHDSA_N];
    uint8_t             nodes[SLHDSA_WOTS_CHAINS * SLHDSA_N];
    uint32_t            digits[SLHDSA_WOTS_CHAINS];
    uint32_t            fors_leaves[SLHDSA_FORS_TREES];
    uint64_t            tree;
    uint32_t            key_pair;
    const uint8_t      *r        = sig;
    const uint8_t      *fors_sig = sig + SLHDSA_N;
    const uint8_t      *ht_sig   = fors_sig + SLHDSA_FORS_TREES * SLHDSA_FORS_SIGBYTES;
    unsigned int        i;
    unsigned int        layer;

    SLHDSA_COMPILER_ASSERT(slhdsa_BYTES == SLHDSA_N + SLHDSA_FORS_TREES * SLHDSA_FORS_SIGBYTES +
                                               SLHDSA_D * SLHDSA_XMSS_SIGBYTES);

    slhdsa_ctx_init(&hctx, pk);
    slhdsa_select_keys(fors_leaves, &tree, &key_pair, r, pk, ctx, ctxlen, m, mlen);

    slhdsa_adrs_set_layer_tree(adrs, 0U, tree);
    slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_FORS_ROOTS, key_pair);
    slhdsa_thash_init(&roots_st, &hctx, sub_adrs);

    slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_FORS_TREE, key_pair);
    for (i = 0U; i < SLHDSA_FORS_TREES; i++) {
        const uint8_t *tsig = fors_sig + (size_t) i * SLHDSA_FORS_SIGBYTES;

        slhdsa_thash(node, &hctx, sub_adrs, 0U, fors_leaves[i], tsig, SLHDSA_N);
        slhdsa_root_from_path(node, &hctx, sub_adrs, fors_leaves[i], tsig + SLHDSA_N,
                              SLHDSA_FORS_HEIGHT);
        slhdsa_sha256_update(&roots_st, node, SLHDSA_N);
    }
    slhdsa_sha256_final_words(&roots_st, node, 4U);

    for (layer = 0U; layer < SLHDSA_D; layer++) {
        const uint8_t *lsig = ht_sig + (size_t) layer * SLHDSA_XMSS_SIGBYTES;

        slhdsa_adrs_set_layer_tree(adrs, (uint8_t) layer, tree);
        slhdsa_wots_digits(digits, node);
        memcpy(nodes, lsig, sizeof nodes);
        slhdsa_wots_pk(node, nodes, &hctx, adrs, key_pair, digits);
        slhdsa_adrs_init(sub_adrs, adrs, SLHDSA_ADRS_TREE, 0U);
        slhdsa_root_from_path(node, &hctx, sub_adrs, key_pair, lsig + SLHDSA_WOTS_CHAINS * SLHDSA_N,
                              SLHDSA_XMSS_HEIGHT);
        key_pair = (uint32_t) tree & SLHDSA_XMSS_LEAF_MASK;
        tree >>= SLHDSA_XMSS_HEIGHT;
    }

    return slhdsa_ct_verify(node, pk + SLHDSA_N, SLHDSA_N);
}

int
slhdsa_seed_keypair(uint8_t       pk[slhdsa_PUBLICKEYBYTES],
                    uint8_t       sk[slhdsa_SECRETKEYBYTES],
                    const uint8_t seed[slhdsa_SEEDBYTES])
{
    slhdsa_ctx hctx;
    uint8_t    adrs[SLHDSA_ADRS_BYTES];
    uint8_t    root[SLHDSA_N];

    SLHDSA_COMPILER_ASSERT(slhdsa_SEEDBYTES == 3U * SLHDSA_N);
    SLHDSA_COMPILER_ASSERT(slhdsa_PUBLICKEYBYTES == 2U * SLHDSA_N);
    SLHDSA_COMPILER_ASSERT(slhdsa_SECRETKEYBYTES == 4U * SLHDSA_N);

    if (pk == NULL || sk == NULL || seed == NULL) {
        return -1;
    }

    slhdsa_ctx_init(&hctx, seed + 2U * SLHDSA_N);
    slhdsa_adrs_set_layer_tree(adrs, (uint8_t) (SLHDSA_D - 1U), 0U);
    slhdsa_treehash(root, NULL, &hctx, seed, adrs, 0U, 0U, 0);

    memcpy(sk, seed, slhdsa_SEEDBYTES);
    memcpy(sk + slhdsa_SEEDBYTES, root, SLHDSA_N);
    slhdsa_sk_to_pk(pk, sk);
    return 0;
}

void
slhdsa_sk_to_pk(uint8_t pk[slhdsa_PUBLICKEYBYTES], const uint8_t sk[slhdsa_SECRETKEYBYTES])
{
    if (pk == NULL || sk == NULL) {
        return;
    }
    memcpy(pk, sk + 2U * SLHDSA_N, slhdsa_PUBLICKEYBYTES);
}

int
slhdsa_sign_detached_passes(uint8_t       sig[slhdsa_BYTES],
                            const void   *m_,
                            size_t        mlen,
                            const void   *ctx_,
                            size_t        ctxlen,
                            const uint8_t sk[slhdsa_SECRETKEYBYTES],
                            const uint8_t rnd[slhdsa_RNDBYTES],
                            size_t        passes)
{
    const uint8_t          *m   = (const uint8_t *) m_;
    const uint8_t          *ctx = (const uint8_t *) ctx_;
    const volatile uint8_t *opt_rand;
    uint8_t                 rnd_pass[SLHDSA_N];
    slhdsa_sig_writer       writer;
    size_t                  pass;
    size_t                  i;
    int                     rc;

    if (sig == NULL) {
        return -1;
    }
    if (sk == NULL || (m == NULL && mlen != 0U) || (ctx == NULL && ctxlen != 0U) ||
        ctxlen > slhdsa_CONTEXTBYTES_MAX || ((uint64_t) mlen >> 60) != 0U || passes < 1U ||
        passes > slhdsa_PASSES_MAX) {
        slhdsa_mem_zero(sig, slhdsa_BYTES);
        return -1;
    }

    opt_rand = (rnd != NULL) ? rnd : sk + 2U * SLHDSA_N;

    for (pass = 0U; pass < passes; pass++) {
        for (i = 0U; i < SLHDSA_N; i++) {
            rnd_pass[i] = opt_rand[i];
        }

        writer.sig          = sig;
        writer.pos          = 0U;
        writer.diff         = 0U;
        writer.compare_only = (pass != 0U);
        writer.err          = 0;

        rc = slhdsa_sign_pass(&writer, ctx, ctxlen, m, mlen, sk, rnd_pass);
        if (rc != 0 || writer.err != 0 || writer.pos != slhdsa_BYTES ||
            ((writer.diff | slhdsa_optblocker_u32) != 0U)) {
            slhdsa_mem_zero(sig, slhdsa_BYTES);
            return -1;
        }
    }

    if (slhdsa_verify_core(sig, ctx, ctxlen, m, mlen, sk + 2U * SLHDSA_N) != 0) {
        slhdsa_mem_zero(sig, slhdsa_BYTES);
        return -1;
    }
    return 0;
}

int
slhdsa_sign_detached_ctx(uint8_t       sig[slhdsa_BYTES],
                         const void   *m,
                         size_t        mlen,
                         const void   *ctx,
                         size_t        ctxlen,
                         const uint8_t sk[slhdsa_SECRETKEYBYTES],
                         const uint8_t rnd[slhdsa_RNDBYTES])
{
    return slhdsa_sign_detached_passes(sig, m, mlen, ctx, ctxlen, sk, rnd, slhdsa_PASSES_DEFAULT);
}

int
slhdsa_sign_detached(uint8_t       sig[slhdsa_BYTES],
                     const void   *m,
                     size_t        mlen,
                     const uint8_t sk[slhdsa_SECRETKEYBYTES],
                     const uint8_t rnd[slhdsa_RNDBYTES])
{
    return slhdsa_sign_detached_passes(sig, m, mlen, NULL, 0U, sk, rnd, slhdsa_PASSES_DEFAULT);
}

int
slhdsa_verify_detached_ctx(const uint8_t *sig,
                           size_t         siglen,
                           const void    *m_,
                           size_t         mlen,
                           const void    *ctx_,
                           size_t         ctxlen,
                           const uint8_t  pk[slhdsa_PUBLICKEYBYTES])
{
    const uint8_t *m   = (const uint8_t *) m_;
    const uint8_t *ctx = (const uint8_t *) ctx_;

    if (sig == NULL || pk == NULL || siglen != slhdsa_BYTES || (m == NULL && mlen != 0U) ||
        (ctx == NULL && ctxlen != 0U) || ctxlen > slhdsa_CONTEXTBYTES_MAX ||
        ((uint64_t) mlen >> 60) != 0U) {
        return -1;
    }

    return slhdsa_verify_core(sig, ctx, ctxlen, m, mlen, pk);
}

int
slhdsa_verify_detached(const uint8_t *sig,
                       size_t         siglen,
                       const void    *m,
                       size_t         mlen,
                       const uint8_t  pk[slhdsa_PUBLICKEYBYTES])
{
    return slhdsa_verify_detached_ctx(sig, siglen, m, mlen, NULL, 0U, pk);
}

#    ifdef __cplusplus
}
#    endif

#endif
#endif
