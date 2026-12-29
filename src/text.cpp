#include "text.hpp"

#include <cstring>

namespace ndb {

// ---------------------------------------------------------------- UTF-8

size_t utf8_decode(const uint8_t* s, size_t n, uint32_t* cp) {
    if (n == 0) return 0;
    uint8_t b0 = s[0];
    if (b0 < 0x80) { *cp = b0; return 1; }
    if (b0 < 0xC2) return 0;                       // continuation byte or overlong 2-byte lead
    if (b0 < 0xE0) {
        if (n < 2 || (s[1] & 0xC0) != 0x80) return 0;
        *cp = (uint32_t(b0 & 0x1F) << 6) | (s[1] & 0x3F);
        return 2;
    }
    if (b0 < 0xF0) {
        if (n < 3 || (s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80) return 0;
        if (b0 == 0xE0 && s[1] < 0xA0) return 0;   // overlong
        if (b0 == 0xED && s[1] > 0x9F) return 0;   // surrogates U+D800..U+DFFF
        *cp = (uint32_t(b0 & 0x0F) << 12) | (uint32_t(s[1] & 0x3F) << 6) | (s[2] & 0x3F);
        return 3;
    }
    if (b0 < 0xF5) {
        if (n < 4 || (s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80 || (s[3] & 0xC0) != 0x80) return 0;
        if (b0 == 0xF0 && s[1] < 0x90) return 0;   // overlong
        if (b0 == 0xF4 && s[1] > 0x8F) return 0;   // above U+10FFFF
        *cp = (uint32_t(b0 & 0x07) << 18) | (uint32_t(s[1] & 0x3F) << 12) | (uint32_t(s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        return 4;
    }
    return 0;
}

// C0 controls, DEL and C1 controls.
static bool is_control(uint32_t cp) { return cp < 0x20 || (cp >= 0x7F && cp <= 0x9F); }

bool utf8_valid(const uint8_t* s, size_t n, bool name_rules) {
    size_t i = 0;
    while (i < n) {
        uint32_t cp;
        size_t len = utf8_decode(s + i, n - i, &cp);
        if (len == 0) return false;
        if (name_rules && is_control(cp)) return false;
        i += len;
    }
    return true;
}

void utf8_append(SecBytes& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(uint8_t(cp));
    } else if (cp < 0x800) {
        out.push_back(uint8_t(0xC0 | (cp >> 6)));
        out.push_back(uint8_t(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(uint8_t(0xE0 | (cp >> 12)));
        out.push_back(uint8_t(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(uint8_t(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(uint8_t(0xF0 | (cp >> 18)));
        out.push_back(uint8_t(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(uint8_t(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(uint8_t(0x80 | (cp & 0x3F)));
    }
}

static void append_u_escape(SecBytes& out, uint32_t cp) {
    static const char* hex = "0123456789ABCDEF";
    out.push_back('\\'); out.push_back('u'); out.push_back('{');
    bool started = false;
    for (int shift = 20; shift >= 0; shift -= 4) {
        unsigned d = (cp >> shift) & 15;
        if (d || started || shift == 0) { out.push_back(uint8_t(hex[d])); started = true; }
    }
    out.push_back('}');
}

// Characters above the controls that are always written as escapes, so that a difference
// between two names cannot hide in something that cannot be seen: those that show nothing of
// their own or reorder text, and those that break a line. The list (FORMAT.md 9) is Unicode's
// Default_Ignorable_Code_Point set, the invisible format controls U+FFF9..FFFB and
// U+13430..1343F, the line and paragraph separators, and every blank other than the ASCII
// space. It does not cover look-alike letters of different scripts.
struct CodePointRange { uint32_t first, last; };        // both ends included
static constexpr CodePointRange ALWAYS_ESCAPED[] = {
    {0x00A0, 0x00A0}, {0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160}, {0x1680, 0x1680},
    {0x17B4, 0x17B5}, {0x180B, 0x180F}, {0x2000, 0x200F},
    {0x2028, 0x2029},                                   // line and paragraph separator
    {0x202A, 0x202F}, {0x205F, 0x206F}, {0x2800, 0x2800}, {0x3000, 0x3000}, {0x3164, 0x3164}, {0xFE00, 0xFE0F},
    {0xFEFF, 0xFEFF}, {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFFB}, {0x13430, 0x1343F}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
    {0xE0000, 0xE0FFF},
};

static bool always_escaped(uint32_t cp) {
    if (cp < 0x00A0) return false;                      // plain ASCII, by far the most common, needs no search
    for (const CodePointRange& r : ALWAYS_ESCAPED) {
        if (cp >= r.first && cp <= r.last) return true;
    }
    return false;
}

static bool needs_u_escape(uint32_t cp, bool ascii_only) {
    return is_control(cp) || always_escaped(cp) || (ascii_only && cp > 0x7E);
}

// The character that follows the backslash in the two-character escape of cp; 0 if cp has none.
static char short_escape(uint32_t cp) {
    switch (cp) {
        case '"':  return '"';
        case '\\': return '\\';
        case '\n': return 'n';
        case '\r': return 'r';
        case '\t': return 't';
        default:   return 0;
    }
}

void append_quoted(SecBytes& out, const uint8_t* s, size_t n, bool ascii_only) {
    out.push_back('"');
    size_t i = 0;
    while (i < n) {
        uint32_t cp = 0xFFFD;
        size_t len = utf8_decode(s + i, n - i, &cp);
        if (len == 0) {            // cannot happen for validated data; never emit raw garbage
            out.push_back('\\'); out.push_back('?');
            ++i;
            continue;
        }
        if (const char letter = short_escape(cp)) { out.push_back('\\'); out.push_back(uint8_t(letter)); }
        else if (needs_u_escape(cp, ascii_only)) append_u_escape(out, cp);
        else out.insert(out.end(), s + i, s + i + len);
        i += len;
    }
    out.push_back('"');
}

// ---------------------------------------------------------------- integers

bool parse_i64(const uint8_t* s, size_t n, int64_t* out) {
    size_t i = 0;
    bool neg = false;
    if (n && (s[0] == '+' || s[0] == '-')) { neg = (s[0] == '-'); i = 1; }
    if (i >= n) return false;
    const uint64_t limit = neg ? (uint64_t(1) << 63) : (uint64_t(1) << 63) - 1;
    uint64_t acc = 0;
    for (; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        unsigned d = unsigned(s[i] - '0');
        if (acc > (limit - d) / 10) return false;      // would exceed the limit
        acc = acc * 10 + d;
    }
    if (neg) *out = (acc == (uint64_t(1) << 63)) ? INT64_MIN : -int64_t(acc);
    else *out = int64_t(acc);
    return true;
}

void append_u64(SecBytes& out, uint64_t v) {
    char tmp[24];
    int n = 0;
    do { tmp[n++] = char('0' + v % 10); v /= 10; } while (v);
    while (n) out.push_back(uint8_t(tmp[--n]));
    secure_zero(tmp, sizeof(tmp));
}

void append_i64(SecBytes& out, int64_t v) {
    if (v < 0) {
        out.push_back('-');
        append_u64(out, uint64_t(0) - uint64_t(v));    // well defined for INT64_MIN
    } else {
        append_u64(out, uint64_t(v));
    }
}

void I128::add(int64_t v) {
    uint64_t old = lo;
    lo += uint64_t(v);
    uint64_t carry = lo < old ? 1 : 0;
    uint64_t h = uint64_t(hi) + (v < 0 ? ~uint64_t(0) : 0) + carry;   // sign extension of v
    std::memcpy(&hi, &h, sizeof(hi));
}

bool I128::fits_i64() const {
    return (hi == 0 && lo <= uint64_t(INT64_MAX)) || (hi == -1 && lo >= (uint64_t(1) << 63));
}

namespace {

// Unsigned 128-bit magnitude as four 32-bit limbs, least significant first.
struct Mag { uint32_t w[4]; };

Mag magnitude(const I128& v) {
    uint64_t lo = v.lo, hi;
    std::memcpy(&hi, &v.hi, sizeof(hi));
    if (v.negative()) {                 // two's complement negate
        lo = ~lo; hi = ~hi;
        lo += 1;
        if (lo == 0) hi += 1;
    }
    Mag m;
    m.w[0] = uint32_t(lo); m.w[1] = uint32_t(lo >> 32);
    m.w[2] = uint32_t(hi); m.w[3] = uint32_t(hi >> 32);
    return m;
}

bool mag_zero(const Mag& m) { return (m.w[0] | m.w[1] | m.w[2] | m.w[3]) == 0; }

// m /= d (d < 2^32), returns the remainder.
uint32_t mag_divmod(Mag& m, uint32_t d) {
    uint64_t rem = 0;
    for (int i = 3; i >= 0; --i) {
        uint64_t cur = (rem << 32) | m.w[i];
        m.w[i] = uint32_t(cur / d);
        rem = cur % d;
    }
    return uint32_t(rem);
}

void mag_add_small(Mag& m, uint32_t v) {
    uint64_t carry = v;
    for (int i = 0; i < 4 && carry; ++i) {
        uint64_t cur = uint64_t(m.w[i]) + carry;
        m.w[i] = uint32_t(cur);
        carry = cur >> 32;
    }
}

void append_mag(SecBytes& out, Mag m) {
    char tmp[48];
    int n = 0;
    if (mag_zero(m)) tmp[n++] = '0';
    while (!mag_zero(m)) tmp[n++] = char('0' + mag_divmod(m, 10));
    while (n) out.push_back(uint8_t(tmp[--n]));
    secure_zero(tmp, sizeof(tmp));
}

} // namespace

void append_i128(SecBytes& out, const I128& v) {
    if (v.negative()) out.push_back('-');
    append_mag(out, magnitude(v));
}

void append_average(SecBytes& out, const I128& sum, uint64_t n, bool* exact) {
    const uint32_t d = uint32_t(n);                 // caller guarantees 1 <= n < 2^32
    Mag q = magnitude(sum);
    uint64_t rem = mag_divmod(q, d);                // |sum| = q*n + rem
    const bool neg = sum.negative();
    if (rem == 0) {                                 // the average is an integer
        if (neg && !mag_zero(q)) out.push_back('-');
        append_mag(out, q);
        if (exact) *exact = true;
        secure_zero(&q, sizeof(q));
        return;
    }
    // exact value as a reduced fraction, sign on the numerator
    uint64_t g = d, r0 = rem;
    while (r0 != 0) { const uint64_t t = g % r0; g = r0; r0 = t; }     // gcd(n, |sum| mod n) = gcd(n, |sum|)
    Mag num = magnitude(sum);
    (void)mag_divmod(num, uint32_t(g));
    if (neg) out.push_back('-');
    append_mag(out, num);
    out.push_back('/');
    append_u64(out, n / g);
    // six decimals, rounded half away from zero
    uint32_t frac = 0;
    uint64_t r = rem;
    for (int i = 0; i < 6; ++i) {
        r *= 10;                                    // r < n < 2^32, no overflow
        frac = frac * 10 + uint32_t(r / d);
        r %= d;
    }
    const bool decimal_is_exact = (r == 0);
    if (r * 2 >= d) {                               // round half away from zero
        ++frac;
        if (frac == 1000000) { frac = 0; mag_add_small(q, 1); }
    }
    append(out, decimal_is_exact ? " = " : " ~ ");
    if (neg && (!mag_zero(q) || frac != 0)) out.push_back('-');     // never "-0.000000"
    append_mag(out, q);
    out.push_back('.');
    char digits[6];
    for (int i = 5; i >= 0; --i) { digits[i] = char('0' + frac % 10); frac /= 10; }
    out.insert(out.end(), digits, digits + 6);
    if (exact) *exact = decimal_is_exact;
    secure_zero(digits, sizeof(digits));
    secure_zero(&q, sizeof(q));
    secure_zero(&num, sizeof(num));
}

} // namespace ndb
