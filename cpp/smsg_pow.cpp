/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "smsg_pow.h"
#include "arith_uint256.h"
#include "crypto/common.h"
#include "crypto/sha256.h"
#include "uint256.h"

#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

#if defined(__x86_64__) || defined(__amd64__)
#define BSX_POW_X86 1
#include <immintrin.h>
// mingw-w64 GCC can't align the stack to 32 bytes, so spilled AVX registers would fault (GCC bug 54412)
#if !(defined(_WIN32) && defined(__GNUC__) && !defined(__clang__))
#define BSX_POW_AVX2 1
#endif
#endif
#if defined(__aarch64__)
#define BSX_POW_NEON 1
#include <arm_neon.h>
#endif

#if defined(BSX_POW_X86) || defined(BSX_POW_NEON)
#define BSX_POW_LANES 1
#endif

namespace bsx::smsg {
namespace {

#ifdef BSX_POW_LANES
const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
const uint32_t H0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
#endif

const int MAX_LANES = 8;
const uint64_t CHUNK_NONCES = 4096;
const uint64_t NONCE_END = uint64_t{1} << 32;
const int INLINE_LOG2_ATTEMPTS = 12;

#ifdef BSX_POW_LANES
uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

void schedule(uint32_t wk[64], const unsigned char *block)
{
    uint32_t w[64];
    for (int t = 0; t < 16; ++t) {
        w[t] = ReadBE32(block + 4 * t);
    }
    for (int t = 16; t < 64; ++t) {
        const uint32_t s0 = ror(w[t - 15], 7) ^ ror(w[t - 15], 18) ^ (w[t - 15] >> 3);
        const uint32_t s1 = ror(w[t - 2], 17) ^ ror(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    for (int t = 0; t < 64; ++t) {
        wk[t] = w[t] + K[t];
    }
}
#endif

// From block 2 on every nonce hashes the same bytes, so the multi-lane paths share their schedule
class Prepared {
  public:
    size_t n_blocks{0};
    std::vector<unsigned char> padded;
    std::vector<uint32_t> shared_wk;
    uint32_t target[8]{}; // [7] most significant
    int target_log2{0};
};

void prepare(Prepared &p, const unsigned char *msg, size_t msg_len, uint32_t compact_target,
             bool shared_schedule)
{
    const size_t total = 64 + 4 + (msg_len - 8);
    p.n_blocks = (total + 9 + 63) / 64;
    p.padded.assign(p.n_blocks * 64, 0);
    memcpy(p.padded.data() + 68, msg + 8, msg_len - 8);
    p.padded[total] = 0x80;
    const uint64_t bits = (uint64_t)total * 8;
    WriteBE64(p.padded.data() + p.n_blocks * 64 - 8, bits);
#ifdef BSX_POW_LANES
    if (shared_schedule && p.n_blocks > 2) {
        p.shared_wk.resize((p.n_blocks - 2) * 64);
        for (size_t block = 2; block < p.n_blocks; ++block) {
            schedule(p.shared_wk.data() + (block - 2) * 64, p.padded.data() + block * 64);
        }
    }
#else
    (void)shared_schedule;
#endif
    arith_uint256 target;
    target.SetCompact(compact_target);
    const uint256 target_le = ArithToUint256(target);
    for (int i = 0; i < 8; ++i) {
        p.target[i] = ReadLE32(target_le.data() + 4 * i);
    }
    p.target_log2 = (int)target.bits() - 1;
}

bool meetsTarget(const Prepared &p, const unsigned char hash[32])
{
    for (int i = 7; i >= 0; --i) {
        const uint32_t word = ReadLE32(hash + 4 * i);
        if (word != p.target[i]) {
            return word < p.target[i];
        }
    }
    return true;
}

void keyBlocks(uint32_t nonce, unsigned char ipad[64], unsigned char opad[64], unsigned char nb[4])
{
    WriteLE32(nb, nonce);
    memset(ipad, 0x36, 64);
    memset(opad, 0x5c, 64);
    for (int i = 0; i < 32; ++i) {
        ipad[i] ^= nb[i % 4];
        opad[i] ^= nb[i % 4];
    }
}

void outerBlock(unsigned char block[64], const unsigned char inner[32])
{
    memset(block, 0, 64);
    memcpy(block, inner, 32);
    block[32] = 0x80;
    WriteBE64(block + 56, (64 + 32) * 8);
}

void nonceBlock(unsigned char block[64], const Prepared &p, const unsigned char nb[4])
{
    memcpy(block, p.padded.data() + 64, 64);
    memcpy(block, nb, 4);
}

void hmacOne(const Prepared &p, sha256::TransformFn transform, uint32_t nonce,
             unsigned char out[32])
{
    unsigned char ipad[64], opad[64], nb[4], block[64], inner[32];
    uint32_t s[8];
    keyBlocks(nonce, ipad, opad, nb);
    sha256::initialize(s);
    transform(s, ipad, 1);
    nonceBlock(block, p, nb);
    transform(s, block, 1);
    if (p.n_blocks > 2) {
        transform(s, p.padded.data() + 128, p.n_blocks - 2);
    }
    for (int i = 0; i < 8; ++i) {
        WriteBE32(inner + 4 * i, s[i]);
    }
    sha256::initialize(s);
    transform(s, opad, 1);
    outerBlock(block, inner);
    transform(s, block, 1);
    for (int i = 0; i < 8; ++i) {
        WriteBE32(out + 4 * i, s[i]);
    }
}

int groupPlain(const Prepared &p, uint32_t nonce0, unsigned char (*out)[32])
{
    hmacOne(p, sha256::transformPlain, nonce0, out[0]);
    return 1;
}

int groupHardware(const Prepared &p, uint32_t nonce0, unsigned char (*out)[32])
{
    hmacOne(p, sha256::hardwareTransform(), nonce0, out[0]);
    return 1;
}

#ifdef BSX_POW_LANES
class LaneBlocks {
  public:
    unsigned char opad[MAX_LANES][64];
    uint32_t key_wk[MAX_LANES][64];
    uint32_t nonce_wk[MAX_LANES][64];
};

void laneBlocks(LaneBlocks &lb, const Prepared &p, uint32_t nonce0, int lanes)
{
    for (int l = 0; l < lanes; ++l) {
        unsigned char ipad[64], nb[4], block[64];
        keyBlocks(nonce0 + (uint32_t)l, ipad, lb.opad[l], nb);
        schedule(lb.key_wk[l], ipad);
        nonceBlock(block, p, nb);
        schedule(lb.nonce_wk[l], block);
    }
}

void outerSchedules(uint32_t (*wk)[64], const LaneBlocks &lb, unsigned char (*inner)[32], bool key,
                    int lanes)
{
    for (int l = 0; l < lanes; ++l) {
        unsigned char block[64];
        if (key) {
            schedule(wk[l], lb.opad[l]);
        } else {
            outerBlock(block, inner[l]);
            schedule(wk[l], block);
        }
    }
}
#endif

#ifdef BSX_POW_X86
#define ROTR4(x, n) _mm_or_si128(_mm_srli_epi32((x), (n)), _mm_slli_epi32((x), 32 - (n)))
#define ROUND4(WKV)                                                                                \
    do {                                                                                           \
        const __m128i t1 = _mm_add_epi32(                                                          \
            _mm_add_epi32(h,                                                                       \
                          _mm_xor_si128(_mm_xor_si128(ROTR4(e, 6), ROTR4(e, 11)), ROTR4(e, 25))),  \
            _mm_add_epi32(_mm_xor_si128(_mm_and_si128(e, f), _mm_andnot_si128(e, g)), (WKV)));     \
        const __m128i t2 = _mm_add_epi32(                                                          \
            _mm_xor_si128(_mm_xor_si128(ROTR4(a, 2), ROTR4(a, 13)), ROTR4(a, 22)),                 \
            _mm_xor_si128(_mm_and_si128(a, _mm_xor_si128(b, c)), _mm_and_si128(b, c)));            \
        h = g;                                                                                     \
        g = f;                                                                                     \
        f = e;                                                                                     \
        e = _mm_add_epi32(d, t1);                                                                  \
        d = c;                                                                                     \
        c = b;                                                                                     \
        b = a;                                                                                     \
        a = _mm_add_epi32(t1, t2);                                                                 \
    } while (0)

void compressSse2(__m128i s[8], const uint32_t (*lanes)[64], const uint32_t *shared)
{
    __m128i a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int t = 0; t < 64; ++t) {
        const __m128i wkv = shared ? _mm_set1_epi32((int)shared[t])
                                   : _mm_set_epi32((int)lanes[3][t], (int)lanes[2][t],
                                                   (int)lanes[1][t], (int)lanes[0][t]);
        ROUND4(wkv);
    }
    s[0] = _mm_add_epi32(s[0], a);
    s[1] = _mm_add_epi32(s[1], b);
    s[2] = _mm_add_epi32(s[2], c);
    s[3] = _mm_add_epi32(s[3], d);
    s[4] = _mm_add_epi32(s[4], e);
    s[5] = _mm_add_epi32(s[5], f);
    s[6] = _mm_add_epi32(s[6], g);
    s[7] = _mm_add_epi32(s[7], h);
}

void digestsSse2(unsigned char (*out)[32], const __m128i s[8])
{
    for (int i = 0; i < 8; ++i) {
        uint32_t v[4];
        _mm_storeu_si128((__m128i *)v, s[i]);
        for (int l = 0; l < 4; ++l) {
            WriteBE32(out[l] + 4 * i, v[l]);
        }
    }
}

int groupSse2(const Prepared &p, uint32_t nonce0, unsigned char (*out)[32])
{
    LaneBlocks lb;
    uint32_t wk[4][64];
    unsigned char inner[4][32];
    __m128i s[8];
    laneBlocks(lb, p, nonce0, 4);
    for (int i = 0; i < 8; ++i) {
        s[i] = _mm_set1_epi32((int)H0[i]);
    }
    compressSse2(s, lb.key_wk, nullptr);
    compressSse2(s, lb.nonce_wk, nullptr);
    for (size_t i = 0; i + 2 < p.n_blocks; ++i) {
        compressSse2(s, nullptr, p.shared_wk.data() + i * 64);
    }
    digestsSse2(inner, s);
    for (int i = 0; i < 8; ++i) {
        s[i] = _mm_set1_epi32((int)H0[i]);
    }
    outerSchedules(wk, lb, inner, true, 4);
    compressSse2(s, wk, nullptr);
    outerSchedules(wk, lb, inner, false, 4);
    compressSse2(s, wk, nullptr);
    digestsSse2(out, s);
    return 4;
}
#endif

#ifdef BSX_POW_AVX2
#define ROTR8(x, n) _mm256_or_si256(_mm256_srli_epi32((x), (n)), _mm256_slli_epi32((x), 32 - (n)))
#define ROUND8(WKV)                                                                                \
    do {                                                                                           \
        const __m256i t1 = _mm256_add_epi32(                                                       \
            _mm256_add_epi32(                                                                      \
                h, _mm256_xor_si256(_mm256_xor_si256(ROTR8(e, 6), ROTR8(e, 11)), ROTR8(e, 25))),   \
            _mm256_add_epi32(_mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g)),  \
                             (WKV)));                                                              \
        const __m256i t2 = _mm256_add_epi32(                                                       \
            _mm256_xor_si256(_mm256_xor_si256(ROTR8(a, 2), ROTR8(a, 13)), ROTR8(a, 22)),           \
            _mm256_xor_si256(_mm256_and_si256(a, _mm256_xor_si256(b, c)),                          \
                             _mm256_and_si256(b, c)));                                             \
        h = g;                                                                                     \
        g = f;                                                                                     \
        f = e;                                                                                     \
        e = _mm256_add_epi32(d, t1);                                                               \
        d = c;                                                                                     \
        c = b;                                                                                     \
        b = a;                                                                                     \
        a = _mm256_add_epi32(t1, t2);                                                              \
    } while (0)

__attribute__((target("avx2"))) void compressAvx2(__m256i s[8], const uint32_t (*lanes)[64],
                                                  const uint32_t *shared)
{
    __m256i a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int t = 0; t < 64; ++t) {
        const __m256i wkv =
            shared ? _mm256_set1_epi32((int)shared[t])
                   : _mm256_set_epi32((int)lanes[7][t], (int)lanes[6][t], (int)lanes[5][t],
                                      (int)lanes[4][t], (int)lanes[3][t], (int)lanes[2][t],
                                      (int)lanes[1][t], (int)lanes[0][t]);
        ROUND8(wkv);
    }
    s[0] = _mm256_add_epi32(s[0], a);
    s[1] = _mm256_add_epi32(s[1], b);
    s[2] = _mm256_add_epi32(s[2], c);
    s[3] = _mm256_add_epi32(s[3], d);
    s[4] = _mm256_add_epi32(s[4], e);
    s[5] = _mm256_add_epi32(s[5], f);
    s[6] = _mm256_add_epi32(s[6], g);
    s[7] = _mm256_add_epi32(s[7], h);
}

__attribute__((target("avx2"))) void initAvx2(__m256i s[8])
{
    for (int i = 0; i < 8; ++i) {
        s[i] = _mm256_set1_epi32((int)H0[i]);
    }
}

__attribute__((target("avx2"))) void digestsAvx2(unsigned char (*out)[32], const __m256i s[8])
{
    for (int i = 0; i < 8; ++i) {
        uint32_t v[8];
        _mm256_storeu_si256((__m256i *)v, s[i]);
        for (int l = 0; l < 8; ++l) {
            WriteBE32(out[l] + 4 * i, v[l]);
        }
    }
}

__attribute__((target("avx2"))) int groupAvx2(const Prepared &p, uint32_t nonce0,
                                              unsigned char (*out)[32])
{
    LaneBlocks lb;
    uint32_t wk[8][64];
    unsigned char inner[8][32];
    __m256i s[8];
    laneBlocks(lb, p, nonce0, 8);
    initAvx2(s);
    compressAvx2(s, lb.key_wk, nullptr);
    compressAvx2(s, lb.nonce_wk, nullptr);
    for (size_t i = 0; i + 2 < p.n_blocks; ++i) {
        compressAvx2(s, nullptr, p.shared_wk.data() + i * 64);
    }
    digestsAvx2(inner, s);
    initAvx2(s);
    outerSchedules(wk, lb, inner, true, 8);
    compressAvx2(s, wk, nullptr);
    outerSchedules(wk, lb, inner, false, 8);
    compressAvx2(s, wk, nullptr);
    digestsAvx2(out, s);
    return 8;
}
#endif

#ifdef BSX_POW_NEON
#define ROTRN(x, n) vorrq_u32(vshrq_n_u32((x), (n)), vshlq_n_u32((x), 32 - (n)))
#define ROUNDN(WKV)                                                                                \
    do {                                                                                           \
        const uint32x4_t t1 =                                                                      \
            vaddq_u32(vaddq_u32(h, veorq_u32(veorq_u32(ROTRN(e, 6), ROTRN(e, 11)), ROTRN(e, 25))), \
                      vaddq_u32(veorq_u32(vandq_u32(e, f), vbicq_u32(g, e)), (WKV)));              \
        const uint32x4_t t2 =                                                                      \
            vaddq_u32(veorq_u32(veorq_u32(ROTRN(a, 2), ROTRN(a, 13)), ROTRN(a, 22)),               \
                      veorq_u32(vandq_u32(a, veorq_u32(b, c)), vandq_u32(b, c)));                  \
        h = g;                                                                                     \
        g = f;                                                                                     \
        f = e;                                                                                     \
        e = vaddq_u32(d, t1);                                                                      \
        d = c;                                                                                     \
        c = b;                                                                                     \
        b = a;                                                                                     \
        a = vaddq_u32(t1, t2);                                                                     \
    } while (0)

void compressNeon(uint32x4_t s[8], const uint32_t (*lanes)[64], const uint32_t *shared)
{
    uint32x4_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    for (int t = 0; t < 64; ++t) {
        uint32x4_t wkv;
        if (shared) {
            wkv = vdupq_n_u32(shared[t]);
        } else {
            const uint32_t v[4] = {lanes[0][t], lanes[1][t], lanes[2][t], lanes[3][t]};
            wkv = vld1q_u32(v);
        }
        ROUNDN(wkv);
    }
    s[0] = vaddq_u32(s[0], a);
    s[1] = vaddq_u32(s[1], b);
    s[2] = vaddq_u32(s[2], c);
    s[3] = vaddq_u32(s[3], d);
    s[4] = vaddq_u32(s[4], e);
    s[5] = vaddq_u32(s[5], f);
    s[6] = vaddq_u32(s[6], g);
    s[7] = vaddq_u32(s[7], h);
}

void digestsNeon(unsigned char (*out)[32], const uint32x4_t s[8])
{
    for (int i = 0; i < 8; ++i) {
        uint32_t v[4];
        vst1q_u32(v, s[i]);
        for (int l = 0; l < 4; ++l) {
            WriteBE32(out[l] + 4 * i, v[l]);
        }
    }
}

int groupNeon(const Prepared &p, uint32_t nonce0, unsigned char (*out)[32])
{
    LaneBlocks lb;
    uint32_t wk[4][64];
    unsigned char inner[4][32];
    uint32x4_t s[8];
    laneBlocks(lb, p, nonce0, 4);
    for (int i = 0; i < 8; ++i) {
        s[i] = vdupq_n_u32(H0[i]);
    }
    compressNeon(s, lb.key_wk, nullptr);
    compressNeon(s, lb.nonce_wk, nullptr);
    for (size_t i = 0; i + 2 < p.n_blocks; ++i) {
        compressNeon(s, nullptr, p.shared_wk.data() + i * 64);
    }
    digestsNeon(inner, s);
    for (int i = 0; i < 8; ++i) {
        s[i] = vdupq_n_u32(H0[i]);
    }
    outerSchedules(wk, lb, inner, true, 4);
    compressNeon(s, wk, nullptr);
    outerSchedules(wk, lb, inner, false, 4);
    compressNeon(s, wk, nullptr);
    digestsNeon(out, s);
    return 4;
}
#endif

using GroupFn = int (*)(const Prepared &p, uint32_t nonce0, unsigned char (*out)[32]);

GroupFn groupFor(PowPath path)
{
    switch (path) {
        case PowPath::PLAIN:
            return groupPlain;
        case PowPath::X86_SHA:
        case PowPath::ARM_SHA:
            return groupHardware;
#ifdef BSX_POW_X86
        case PowPath::SSE2:
            return groupSse2;
#endif
#ifdef BSX_POW_AVX2
        case PowPath::AVX2:
            return groupAvx2;
#endif
#ifdef BSX_POW_NEON
        case PowPath::NEON:
            return groupNeon;
#endif
        default:
            return nullptr;
    }
}

bool multiLane(PowPath path)
{
    return path == PowPath::SSE2 || path == PowPath::AVX2 || path == PowPath::NEON;
}

} // namespace

bool powPathAvailable(PowPath path)
{
    const sha256::CpuFeatures &features = sha256::cpuFeatures();
    switch (path) {
        case PowPath::AUTO:
        case PowPath::PLAIN:
            return true;
        case PowPath::SSE2:
            return groupFor(path) && features.sse2;
        case PowPath::AVX2:
            return groupFor(path) && features.avx2;
        case PowPath::X86_SHA:
            return features.x86_sha && sha256::hardwareTransform();
        case PowPath::NEON:
            return groupFor(path) && features.neon;
        case PowPath::ARM_SHA:
            return features.arm_sha && sha256::hardwareTransform();
    }
    return false;
}

PowPath bestPowPath()
{
    for (PowPath path :
         {PowPath::X86_SHA, PowPath::AVX2, PowPath::SSE2, PowPath::ARM_SHA, PowPath::NEON}) {
        if (powPathAvailable(path)) {
            return path;
        }
    }
    return PowPath::PLAIN;
}

int powThreads()
{
    const unsigned int available = std::thread::hardware_concurrency();
    return available > 1 ? (int)available - 1 : 1;
}

int setPow(unsigned char *msg, size_t msg_len, uint32_t compact_target, const int *abort,
           int threads, PowPath path)
{
    if (!msg || msg_len <= 8) {
        return 1;
    }
    if (path == PowPath::AUTO) {
        path = bestPowPath();
    }
    const GroupFn group = groupFor(path);
    if (!group || !powPathAvailable(path)) {
        return 1;
    }
    Prepared p;
    prepare(p, msg, msg_len, compact_target, multiLane(path));
    if (p.target_log2 < 0) {
        return 1;
    }
    const bool loose = 255 - p.target_log2 <= INLINE_LOG2_ATTEMPTS;
    const int n_threads = loose ? 1 : (threads > 0 ? threads : powThreads());

    // Chunks go out in nonce order and stop only past the best found: the lowest nonce wins
    std::atomic<uint64_t> next_chunk{0}, best{UINT64_MAX};
    std::atomic<bool> aborted{false};
    auto worker = [&]() {
        unsigned char out[MAX_LANES][32];
        for (;;) {
            const uint64_t start = next_chunk.fetch_add(1) * CHUNK_NONCES;
            if (start >= NONCE_END || start >= best.load()) {
                return;
            }
            const uint64_t end = std::min(start + CHUNK_NONCES, NONCE_END);
            for (uint64_t nonce0 = start; nonce0 < end;) {
                if (abort && __atomic_load_n(abort, __ATOMIC_RELAXED)) {
                    aborted = true;
                    return;
                }
                if (nonce0 > best.load()) {
                    break;
                }
                const int lanes = group(p, (uint32_t)nonce0, out);
                for (int l = 0; l < lanes; ++l) {
                    if (meetsTarget(p, out[l])) {
                        uint64_t found = nonce0 + (uint64_t)l, held = best.load();
                        while (found < held && !best.compare_exchange_weak(held, found)) {
                        }
                        nonce0 = end;
                        break;
                    }
                }
                nonce0 += (uint64_t)lanes;
            }
        }
    };
    if (n_threads == 1) {
        worker();
    } else {
        std::vector<std::thread> pool;
        pool.reserve(n_threads);
        for (int t = 0; t < n_threads; ++t) {
            pool.emplace_back(worker);
        }
        for (auto &thread : pool) {
            thread.join();
        }
    }
    if (aborted) {
        return 2;
    }
    if (best.load() == UINT64_MAX) {
        return 3;
    }
    const uint32_t nonce = (uint32_t)best.load();
    unsigned char hash[32];
    hmacOne(p, sha256::transformPlain, nonce, hash);
    memcpy(msg, hash, 4);
    WriteLE32(msg + 4, nonce);
    return 0;
}

} // namespace bsx::smsg
