#include "simd.hpp"

#include <atomic>
#include <cstring>

// Portable code with MinGW, which does not keep 32-byte vectors aligned on the Windows stack,
// and with clang-cl, which wants target attributes where the Microsoft compiler has none.
#if !defined(NDB_PORTABLE) && !defined(__MINGW32__) && !(defined(_MSC_VER) && defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64))
#  define NDB_X86 1
#  include <immintrin.h>
#  ifdef _MSC_VER
#    include <intrin.h>
#    define NDB_TARGET(x)
#  else
#    include <cpuid.h>
#    define NDB_TARGET(x) __attribute__((target(x)))
#  endif
#endif

namespace ndb {

// ---------------------------------------------------------------- portable

namespace {

void sums_portable(const int16_t* w, const uint32_t* fr, uint32_t k, int32_t s[N_OUT]) {
    std::memset(s, 0, N_OUT * sizeof(int32_t));
    for (uint32_t j = 0; j < k; ++j) {
        const int16_t* r = w + size_t(fr[j] & ROW_INDEX_MASK) * N_OUT;
        if (fr[j] >> 31) { for (uint32_t i = 0; i < N_OUT; ++i) s[i] -= r[i]; }
        else             { for (uint32_t i = 0; i < N_OUT; ++i) s[i] += r[i]; }
    }
}

int corrections_portable(const int32_t s[N_OUT], const uint8_t target[N_OUT], uint32_t k, unsigned log2k, int32_t d[N_OUT]) {
    int any = 0, open = 0;
    const int32_t near_top = (BAND - int32_t(k)) / 2 + int32_t(k) - 1;
    for (uint32_t i = 0; i < N_OUT; ++i) {
        const int32_t r = s[i] - (BAND * int32_t(target[i]) - BAND_ZERO);      // place relative to the band: 0 .. BAND-1 is inside
        if (r >= 0 && r < BAND) { d[i] = 0; continue; }
        const int32_t e = BAND / 2 - r;                                        // way to the centre
        // right shifts of negative numbers round down (C++20): the floor and ceil of the format
        d[i] = (e > FAR_STEP || e < -FAR_STEP) ? (3 * e + int32_t(k)) >> (log2k + 1) : (near_top - r) >> log2k;
        const int32_t after = r + d[i] * int32_t(k);
        any = 1;
        if (after < 0 || after >= BAND) open = 2;
    }
    return any | open;
}

int apply_portable(int16_t* w, const uint32_t* fr, uint32_t k, const int32_t d[N_OUT]) {
    int bad = 0;
    for (uint32_t j = 0; j < k; ++j) {
        int16_t* r = w + size_t(fr[j] & ROW_INDEX_MASK) * N_OUT;
        const int32_t sign = (fr[j] >> 31) ? -1 : 1;
        for (uint32_t i = 0; i < N_OUT; ++i) {
            const int32_t x = int32_t(r[i]) + sign * d[i];
            bad |= (x > W_LIMIT) | (x < -W_LIMIT);
            r[i] = int16_t(x);
        }
    }
    return bad;
}

void bands_portable(const int32_t s[N_OUT], uint8_t out[N_OUT]) {
    for (uint32_t i = 0; i < N_OUT; ++i) {
        const int32_t t = (s[i] + BAND_ZERO) >> 7;
        out[i] = uint8_t(t < 0 ? 0 : (t > 255 ? 255 : t));
    }
}
static_assert(BAND == 1 << 7 && BAND_ZERO == BAND * 128, "bands_portable divides by shifting");

const Kernels PORTABLE = {sums_portable, corrections_portable, apply_portable, bands_portable};

} // namespace

// ---------------------------------------------------------------- x86-64

#ifdef NDB_X86
namespace {

// Two rows at a time: their weights are interleaved, multiplied by the two signs and added in
// pairs, which gives 32-bit sums at once. The interleaving works per half of a register, so
// the sums come out as 0-3, 8-11 and 4-7, 12-15; they are put in order at the end.
NDB_TARGET("avx2")
void sums_avx2(const int16_t* w, const uint32_t* fr, uint32_t k, int32_t s[N_OUT]) {
    __m256i a0 = _mm256_setzero_si256(), a1 = a0, a2 = a0, a3 = a0;
    for (uint32_t j = 0; j + 1 < k; j += 2) {
        const __m256i* p = reinterpret_cast<const __m256i*>(w + size_t(fr[j] & ROW_INDEX_MASK) * N_OUT);
        const __m256i* q = reinterpret_cast<const __m256i*>(w + size_t(fr[j + 1] & ROW_INDEX_MASK) * N_OUT);
        const uint32_t sp = (fr[j] >> 31) ? 0xffffu : 1u, sq = (fr[j + 1] >> 31) ? 0xffffu : 1u;
        const __m256i sign = _mm256_set1_epi32(int32_t(sp | (sq << 16)));
        const __m256i p0 = _mm256_loadu_si256(p), p1 = _mm256_loadu_si256(p + 1);
        const __m256i q0 = _mm256_loadu_si256(q), q1 = _mm256_loadu_si256(q + 1);
        a0 = _mm256_add_epi32(a0, _mm256_madd_epi16(_mm256_unpacklo_epi16(p0, q0), sign));
        a1 = _mm256_add_epi32(a1, _mm256_madd_epi16(_mm256_unpackhi_epi16(p0, q0), sign));
        a2 = _mm256_add_epi32(a2, _mm256_madd_epi16(_mm256_unpacklo_epi16(p1, q1), sign));
        a3 = _mm256_add_epi32(a3, _mm256_madd_epi16(_mm256_unpackhi_epi16(p1, q1), sign));
    }
    __m256i* o = reinterpret_cast<__m256i*>(s);
    _mm256_storeu_si256(o, _mm256_permute2x128_si256(a0, a1, 0x20));
    _mm256_storeu_si256(o + 1, _mm256_permute2x128_si256(a0, a1, 0x31));
    _mm256_storeu_si256(o + 2, _mm256_permute2x128_si256(a2, a3, 0x20));
    _mm256_storeu_si256(o + 3, _mm256_permute2x128_si256(a2, a3, 0x31));
}

NDB_TARGET("avx2")
int corrections_avx2(const int32_t s[N_OUT], const uint8_t target[N_OUT], uint32_t k, unsigned log2k, int32_t d[N_OUT]) {
    const __m256i zero = _mm256_setzero_si256();
    const __m256i beyond = _mm256_set1_epi32(~(BAND - 1));             // these bits are 0 exactly for 0 .. BAND-1
    const __m256i start = _mm256_set1_epi32(BAND_ZERO), centre = _mm256_set1_epi32(BAND / 2), far = _mm256_set1_epi32(FAR_STEP);
    const __m256i near_top = _mm256_set1_epi32((BAND - int(k)) / 2 + int(k) - 1), half = _mm256_set1_epi32(int(k));
    const __m128i by_k = _mm_cvtsi32_si128(int(log2k)), by_2k = _mm_cvtsi32_si128(int(log2k) + 1);
    __m256i all_in = _mm256_set1_epi32(-1), all_settled = all_in;
    for (int g = 0; g < 4; ++g) {
        const __m256i t = _mm256_cvtepu8_epi32(_mm_loadl_epi64(reinterpret_cast<const __m128i*>(target + 8 * g)));
        const __m256i lo = _mm256_sub_epi32(_mm256_slli_epi32(t, 7), start);
        const __m256i r = _mm256_sub_epi32(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(s) + g), lo);
        const __m256i in = _mm256_cmpeq_epi32(_mm256_and_si256(r, beyond), zero);
        const __m256i e = _mm256_sub_epi32(centre, r);
        const __m256i is_far = _mm256_cmpgt_epi32(_mm256_abs_epi32(e), far);
        const __m256i step_far = _mm256_sra_epi32(_mm256_add_epi32(_mm256_add_epi32(e, _mm256_slli_epi32(e, 1)), half), by_2k);
        const __m256i step_near = _mm256_sra_epi32(_mm256_sub_epi32(near_top, r), by_k);
        const __m256i step = _mm256_andnot_si256(in, _mm256_blendv_epi8(step_near, step_far, is_far));
        const __m256i after = _mm256_add_epi32(r, _mm256_sll_epi32(step, by_k));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(d) + g, step);
        all_in = _mm256_and_si256(all_in, in);
        all_settled = _mm256_and_si256(all_settled, _mm256_cmpeq_epi32(_mm256_and_si256(after, beyond), zero));
    }
    if (_mm256_movemask_epi8(all_in) == -1) return 0;
    return _mm256_movemask_epi8(all_settled) == -1 ? 1 : 3;
}

// Steps that fit 16 bits, as all but the most extreme do, are added in 16 bits: a sum that
// leaves the range shows as a difference between the saturating and the wrapping addition,
// or as -32768.
NDB_TARGET("avx2")
int apply_avx2(int16_t* w, const uint32_t* fr, uint32_t k, const int32_t d[N_OUT]) {
    const __m256i* q = reinterpret_cast<const __m256i*>(d);
    const __m256i d0 = _mm256_loadu_si256(q), d1 = _mm256_loadu_si256(q + 1), d2 = _mm256_loadu_si256(q + 2), d3 = _mm256_loadu_si256(q + 3);
    const __m256i most = _mm256_max_epi32(_mm256_max_epi32(_mm256_abs_epi32(d0), _mm256_abs_epi32(d1)),
                                          _mm256_max_epi32(_mm256_abs_epi32(d2), _mm256_abs_epi32(d3)));
    if (_mm256_movemask_epi8(_mm256_cmpgt_epi32(most, _mm256_set1_epi32(W_LIMIT)))) return apply_portable(w, fr, k, d);
    const __m256i plus0 = _mm256_permute4x64_epi64(_mm256_packs_epi32(d0, d1), 0xD8), plus1 = _mm256_permute4x64_epi64(_mm256_packs_epi32(d2, d3), 0xD8);
    const __m256i minus0 = _mm256_sub_epi16(_mm256_setzero_si256(), plus0), minus1 = _mm256_sub_epi16(_mm256_setzero_si256(), plus1);
    const __m256i lowest = _mm256_set1_epi16(int16_t(-32768));
    __m256i bad = _mm256_setzero_si256();
    for (uint32_t j = 0; j < k; ++j) {
        __m256i* p = reinterpret_cast<__m256i*>(w + size_t(fr[j] & ROW_INDEX_MASK) * N_OUT);
        const bool neg = (fr[j] >> 31) != 0;
        const __m256i a = neg ? minus0 : plus0, b = neg ? minus1 : plus1;
        const __m256i w0 = _mm256_loadu_si256(p), w1 = _mm256_loadu_si256(p + 1);
        const __m256i x0 = _mm256_add_epi16(w0, a), x1 = _mm256_add_epi16(w1, b);
        bad = _mm256_or_si256(bad, _mm256_or_si256(_mm256_xor_si256(x0, _mm256_adds_epi16(w0, a)), _mm256_xor_si256(x1, _mm256_adds_epi16(w1, b))));
        bad = _mm256_or_si256(bad, _mm256_or_si256(_mm256_cmpeq_epi16(x0, lowest), _mm256_cmpeq_epi16(x1, lowest)));
        _mm256_storeu_si256(p, x0);
        _mm256_storeu_si256(p + 1, x1);
    }
    return _mm256_testz_si256(bad, bad) ? 0 : 1;
}

NDB_TARGET("avx2")
void bands_avx2(const int32_t s[N_OUT], uint8_t out[N_OUT]) {
    const __m256i start = _mm256_set1_epi32(BAND_ZERO);
    const __m256i* q = reinterpret_cast<const __m256i*>(s);
    const __m256i a = _mm256_srai_epi32(_mm256_add_epi32(_mm256_loadu_si256(q), start), 7);
    const __m256i b = _mm256_srai_epi32(_mm256_add_epi32(_mm256_loadu_si256(q + 1), start), 7);
    const __m256i c = _mm256_srai_epi32(_mm256_add_epi32(_mm256_loadu_si256(q + 2), start), 7);
    const __m256i d = _mm256_srai_epi32(_mm256_add_epi32(_mm256_loadu_si256(q + 3), start), 7);
    // both packings saturate, the second one to 0 .. 255: that is the clamp of the format
    const __m256i x = _mm256_packus_epi16(_mm256_packs_epi32(a, b), _mm256_packs_epi32(c, d));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out), _mm256_permutevar8x32_epi32(x, _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7)));
}

const Kernels AVX2 = {sums_avx2, corrections_avx2, apply_avx2, bands_avx2};

// FIPS 180-4 round constants, four at a time.
alignas(16) const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

// The processor keeps the state as (A,B,E,F) and (C,D,G,H) and does two rounds per
// instruction; the message schedule is computed four words at a time from the last sixteen.
// Written out so that everything stays in registers: message words may be secret.
#define NDB_ROUNDS(w, i)                                                                              \
    k = _mm_add_epi32(w, _mm_load_si128(reinterpret_cast<const __m128i*>(K256 + 4 * (i))));           \
    cdgh = _mm_sha256rnds2_epu32(cdgh, abef, k);                                                      \
    abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(k, 0x0E))
#define NDB_SCHEDULE(w, w1, w2, w3)                                                                   \
    w = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(w, w1), _mm_alignr_epi8(w3, w2, 4)), w3)
#define NDB_FOUR(i)                                                                                   \
    NDB_SCHEDULE(m0, m1, m2, m3); NDB_ROUNDS(m0, i);                                                  \
    NDB_SCHEDULE(m1, m2, m3, m0); NDB_ROUNDS(m1, (i) + 1);                                            \
    NDB_SCHEDULE(m2, m3, m0, m1); NDB_ROUNDS(m2, (i) + 2);                                            \
    NDB_SCHEDULE(m3, m0, m1, m2); NDB_ROUNDS(m3, (i) + 3)

NDB_TARGET("sha,sse4.1,ssse3")
void sha256_ni(uint32_t h[8], const uint8_t* p, size_t blocks) {
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i t = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h));                 // D C B A
    __m128i cdgh = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h + 4));          // H G F E
    t = _mm_shuffle_epi32(t, 0xB1);
    cdgh = _mm_shuffle_epi32(cdgh, 0x1B);
    __m128i abef = _mm_alignr_epi8(t, cdgh, 8);
    cdgh = _mm_blend_epi16(cdgh, t, 0xF0);
    for (; blocks; --blocks, p += 64) {
        const __m128i abef0 = abef, cdgh0 = cdgh;
        const __m128i* b = reinterpret_cast<const __m128i*>(p);
        __m128i k;
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128(b), swap);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128(b + 1), swap);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128(b + 2), swap);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128(b + 3), swap);
        NDB_ROUNDS(m0, 0);
        NDB_ROUNDS(m1, 1);
        NDB_ROUNDS(m2, 2);
        NDB_ROUNDS(m3, 3);
        NDB_FOUR(4);
        NDB_FOUR(8);
        NDB_FOUR(12);
        abef = _mm_add_epi32(abef, abef0);
        cdgh = _mm_add_epi32(cdgh, cdgh0);
    }
    t = _mm_shuffle_epi32(abef, 0x1B);
    cdgh = _mm_shuffle_epi32(cdgh, 0xB1);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(h), _mm_blend_epi16(t, cdgh, 0xF0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(h + 4), _mm_alignr_epi8(cdgh, t, 8));
}
#undef NDB_FOUR
#undef NDB_SCHEDULE
#undef NDB_ROUNDS

struct Cpu { bool avx2 = false, sha = false; };

Cpu ask_processor() noexcept {
    Cpu f;
#  ifdef _MSC_VER
    int r[4];
    __cpuid(r, 0);
    const int top = r[0];
    __cpuid(r, 1);
    const unsigned c1 = unsigned(r[2]);
    unsigned b7 = 0;
    if (top >= 7) { __cpuidex(r, 7, 0); b7 = unsigned(r[1]); }
    // the operating system must save the upper halves of the vector registers
    const bool ymm = (c1 & (1u << 27)) && (_xgetbv(0) & 6) == 6;
#  else
    unsigned a = 0, b = 0, c1 = 0, d = 0, b7 = 0;
    if (__get_cpuid(1, &a, &b, &c1, &d) == 0) return f;
    unsigned c7 = 0;
    if (__get_cpuid_count(7, 0, &a, &b7, &c7, &d) == 0) b7 = 0;
    const bool ymm = __builtin_cpu_supports("avx2") != 0;         // asks the operating system too
#  endif
    const bool ssse3 = (c1 >> 9) & 1, sse41 = (c1 >> 19) & 1;
    f.avx2 = ymm && ((b7 >> 5) & 1);
    f.sha = ssse3 && sse41 && ((b7 >> 29) & 1);
    return f;
}

} // namespace
#endif

// ---------------------------------------------------------------- choice

namespace {

struct Choice {
    const Kernels* kernels;
    Sha256Blocks sha;
    const char* name;
};
const Choice PLAIN = {&PORTABLE, nullptr, "portable"};

const Choice& best() noexcept {
#ifdef NDB_X86
    static const Choice c = []() noexcept {
        const Cpu f = ask_processor();
        Choice x = PLAIN;
        if (f.avx2) x.kernels = &AVX2;
        if (f.sha) x.sha = sha256_ni;
        x.name = f.avx2 ? (f.sha ? "AVX2 + SHA" : "AVX2") : (f.sha ? "SHA" : "portable");
        return x;
    }();
    return c;
#else
    return PLAIN;
#endif
}

std::atomic<bool> g_portable{false};
const Choice& chosen() noexcept { return g_portable.load(std::memory_order_relaxed) ? PLAIN : best(); }

} // namespace

const Kernels& kernels() noexcept { return *chosen().kernels; }
Sha256Blocks sha256_accelerated() noexcept { return chosen().sha; }
void use_portable_code(bool on) noexcept { g_portable.store(on, std::memory_order_relaxed); }
const char* acceleration() noexcept { return chosen().name; }

} // namespace ndb
