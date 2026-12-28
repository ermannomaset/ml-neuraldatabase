// The innermost loops, each in a portable version and, on x86-64, in a version that uses the
// processor's vector (AVX2) and SHA-256 instructions. Which one runs is decided once, at run
// time, by asking the processor. Both compute the same integers: the choice can never show
// in a file or an answer. Define NDB_PORTABLE to compile the portable versions only.
#pragma once
#include <cstddef>
#include <cstdint>

namespace ndb {

// The network of FORMAT.md section 2: 32 output neurons, each of which returns a byte. The
// byte is the number of the band, 128 wide, in which the neuron's integer sum lies.
constexpr uint32_t N_OUT = 32;                      // output neurons = bytes per cell
constexpr int W_LIMIT = 32767;                      // weights live in [-32767, 32767]
constexpr int BAND = 128;                           // width of a band
constexpr int BAND_ZERO = 16384;                    // the band of byte t starts at BAND * t - BAND_ZERO
constexpr int FAR_STEP = 80;                        // a sum further than this from the centre of its band overshoots

constexpr uint32_t ROW_INDEX_MASK = 0x7fffffffu;    // bit 31 of an input code word: the input is -1

// `w` points at weight row 0; `fr` holds the k active rows of a cell, bit 31 set where the
// input is -1. Sums and corrections need more than 16 bits (FORMAT.md 2.2, 2.4).
struct Kernels {
    // s[i] = sum over the k rows of (+/-) weight
    void (*sums)(const int16_t* w, const uint32_t* fr, uint32_t k, int32_t s[N_OUT]);
    // FORMAT.md 2.4: the step d[i] of every neuron, 0 where the sum lies in the band of its
    // target. Returns 0 if all are 0; else 1, or 3 if a sum will still be outside after its step.
    int (*corrections)(const int32_t s[N_OUT], const uint8_t target[N_OUT], uint32_t k, unsigned log2k, int32_t d[N_OUT]);
    // adds (+/-) d to the k rows. Non-zero if a weight left its range; the rows are then undefined.
    int (*apply)(int16_t* w, const uint32_t* fr, uint32_t k, const int32_t d[N_OUT]);
    // out[i] = the band in which s[i] lies; the first or the last one if it is beyond them
    void (*bands)(const int32_t s[N_OUT], uint8_t out[N_OUT]);
};
const Kernels& kernels() noexcept;

// SHA-256 compression of `blocks` 64-byte blocks with the processor's SHA instructions;
// null if there are none (then crypto.cpp uses its portable code).
using Sha256Blocks = void (*)(uint32_t h[8], const uint8_t* p, size_t blocks);
Sha256Blocks sha256_accelerated() noexcept;

// For tests and measurements: true switches both back to the portable versions.
void use_portable_code(bool on) noexcept;
// What is in use, for logs: "AVX2 + SHA", "AVX2", "SHA" or "portable".
const char* acceleration() noexcept;

// Hint that the cache line holding p will be needed soon. Never faults.
inline void prefetch(const void* p) noexcept;

// A short wait inside a spin loop.
inline void spin_pause() noexcept;

} // namespace ndb

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#  include <intrin.h>
inline void ndb::prefetch(const void* p) noexcept { _mm_prefetch(static_cast<const char*>(p), _MM_HINT_T0); }
inline void ndb::spin_pause() noexcept { _mm_pause(); }
#elif defined(__GNUC__) || defined(__clang__)
inline void ndb::prefetch(const void* p) noexcept { __builtin_prefetch(p); }
#  if defined(__x86_64__) || defined(__i386__)
inline void ndb::spin_pause() noexcept { __builtin_ia32_pause(); }
#  else
inline void ndb::spin_pause() noexcept {}
#  endif
#else
inline void ndb::prefetch(const void*) noexcept {}
inline void ndb::spin_pause() noexcept {}
#endif
