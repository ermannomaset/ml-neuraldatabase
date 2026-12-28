// UTF-8 validation, unambiguous quoting, exact integer parsing and 128-bit sums.
#pragma once
#include "secure.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace ndb {

// ---- UTF-8 ----------------------------------------------------------------------------

// Well-formed UTF-8 per the Unicode standard: shortest form, no surrogates, <= U+10FFFF.
// With name_rules, additionally rejects code points below U+0020 and U+007F..U+009F.
bool utf8_valid(const uint8_t* s, size_t n, bool name_rules);

// Decodes one code point at s[0..n). Returns its length in bytes, or 0 if malformed.
size_t utf8_decode(const uint8_t* s, size_t n, uint32_t* cp);

// Appends the UTF-8 encoding of a scalar value (must be valid).
void utf8_append(SecBytes& out, uint32_t cp);

// Appends s as a double-quoted literal that the statement parser reads back to the same
// bytes. Control characters, U+2028, U+2029, every blank other than the ASCII space and
// every character that shows nothing of its own or reorders text (the list in FORMAT.md 9)
// are always escaped; with ascii_only every code point above U+007E is written as \u{...}.
// A byte that is not part of well-formed UTF-8 is written as \? and never raw.
void append_quoted(SecBytes& out, const uint8_t* s, size_t n, bool ascii_only);

// ---- integers -------------------------------------------------------------------------

// Parses [+-]?[0-9]+ in the 64-bit signed range. Returns false on any other input
// (including overflow); nothing is ever rounded or truncated.
bool parse_i64(const uint8_t* s, size_t n, int64_t* out);
void append_i64(SecBytes& out, int64_t v);
void append_u64(SecBytes& out, uint64_t v);

// Signed 128-bit accumulator: exact sums of up to 2^64 64-bit terms.
struct I128 {
    uint64_t lo = 0;
    int64_t hi = 0;
    void add(int64_t v);
    bool negative() const { return hi < 0; }
    bool is_zero() const { return lo == 0 && hi == 0; }
    bool fits_i64() const;
};
void append_i128(SecBytes& out, const I128& v);

// Appends sum / n for n >= 1 (n < 2^32): the exact value as an integer or as a fraction
// plus a decimal rounded half away from zero to 6 places. Sets *exact when the decimal
// shown is the exact value.
void append_average(SecBytes& out, const I128& sum, uint64_t n, bool* exact);

} // namespace ndb
