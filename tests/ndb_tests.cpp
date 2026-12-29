// ML Database test program. Exercises the library and the statement language against an
// independent reference model (ordinary std::map), including absent keys, list
// completeness, updates, deletions, restarts, injected failures, damaged files and limits.
//
//   ndb_tests [work-directory] [--list | --index I | --only substring] [--seed N] [--clock-seed N] [--vectors DIR] [--threads N] [--long | --smoke]
//
// The reference files of tests/vectors are looked for relative to the current directory
// (run from the project directory, or pass --vectors).
//
// Exit status 0 only if every check passed.
#include "../src/archive.hpp"
#include "../src/crypto.hpp"
#include "../src/parallel.hpp"
#include "../src/query.hpp"
#include "../src/simd.hpp"
#include "../src/text.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <numeric>
#include <random>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <poll.h>
#  include <signal.h>
#  include <sys/ioctl.h>
#  include <sys/resource.h>
#  include <sys/wait.h>
#  include <termios.h>
#  include <unistd.h>
#  ifdef __APPLE__
#    include <mach/mach.h>
#    include <mach/mach_vm.h>
#  endif
#endif

using namespace ndb;
namespace fs = std::filesystem;

// ---------------------------------------------------------------- tiny test framework

static int g_checks = 0, g_failures = 0;
static std::string g_current;

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        ++g_checks;                                                                        \
        if (!(cond)) {                                                                     \
            ++g_failures;                                                                  \
            std::printf("  FAIL %s:%d [%s] %s\n", __FILE__, __LINE__, g_current.c_str(), #cond); \
        }                                                                                  \
    } while (0)

#define CHECK_EQ(a, b)                                                                     \
    do {                                                                                   \
        ++g_checks;                                                                        \
        if (!((a) == (b))) {                                                               \
            ++g_failures;                                                                  \
            std::printf("  FAIL %s:%d [%s] %s == %s\n", __FILE__, __LINE__, g_current.c_str(), #a, #b); \
        }                                                                                  \
    } while (0)

static void expect_text(const std::string& got, const std::string& want, const char* file, int line) {
    ++g_checks;
    if (got != want) {
        ++g_failures;
        std::printf("  FAIL %s:%d [%s]\n    got:  %s\n    want: %s\n", file, line, g_current.c_str(), got.c_str(), want.c_str());
    }
}
#define CHECK_TEXT(got, want) expect_text((got), (want), __FILE__, __LINE__)

static void expect_contains(const std::string& got, const std::string& part, const char* file, int line) {
    ++g_checks;
    if (got.find(part) == std::string::npos) {
        ++g_failures;
        std::printf("  FAIL %s:%d [%s]\n    got:  %s\n    lacks: %s\n", file, line, g_current.c_str(), got.c_str(), part.c_str());
    }
}
#define CHECK_HAS(got, part) expect_contains((got), (part), __FILE__, __LINE__)

// ---------------------------------------------------------------- helpers

static fs::path g_dir;
static std::string g_vectors = "tests/vectors";   // reference files written by the independent model
static uint64_t g_seed = 20261226;
static uint64_t g_clock_seed = 0;                 // 0: take a new one on every run
static bool g_long = false;
static bool g_smoke = false;      // reduced sizes: for instrumented (sanitizer) builds

#if defined(__SANITIZE_ADDRESS__)
static const bool kAddressSanitizer = true;
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
static const bool kAddressSanitizer = true;
#  else
static const bool kAddressSanitizer = false;
#  endif
#else
static const bool kAddressSanitizer = false;
#endif

// ---- memory failures on demand -----------------------------------------------------------
//
// This program replaces the global allocation functions, so that a test can make the n-th
// allocation of a piece of code fail (and, if asked, every one after it).

#if defined(_MSC_VER)
#  define TEST_NOINLINE __declspec(noinline)
#else
#  define TEST_NOINLINE __attribute__((noinline))
#endif

static std::atomic<uint64_t> g_alloc_seen{0};
static std::atomic<uint64_t> g_alloc_fail_at{0};          // 0: nothing is counted and nothing fails
static std::atomic<bool> g_alloc_fail_rest{false};

static void* test_allocate(size_t n, size_t align) {
    const uint64_t at = g_alloc_fail_at.load(std::memory_order_relaxed);
    if (at != 0) {
        const uint64_t i = g_alloc_seen.fetch_add(1, std::memory_order_relaxed) + 1;
        if (i == at || (i > at && g_alloc_fail_rest.load(std::memory_order_relaxed))) throw std::bad_alloc();
    }
    if (n == 0) n = 1;
#ifdef _WIN32
    void* p = align ? _aligned_malloc(n, align) : std::malloc(n);
#else
    void* p = align ? std::aligned_alloc(align, (n + align - 1) / align * align) : std::malloc(n);
#endif
    if (!p) throw std::bad_alloc();
    return p;
}
static void test_release_aligned(void* p) {
#ifdef _WIN32
    _aligned_free(p);
#else
    std::free(p);
#endif
}

TEST_NOINLINE void* operator new(std::size_t n) { return test_allocate(n, 0); }
TEST_NOINLINE void* operator new(std::size_t n, std::align_val_t a) { return test_allocate(n, std::size_t(a)); }
TEST_NOINLINE void operator delete(void* p) noexcept { std::free(p); }
TEST_NOINLINE void operator delete(void* p, std::size_t) noexcept { std::free(p); }
TEST_NOINLINE void operator delete(void* p, std::align_val_t) noexcept { test_release_aligned(p); }
TEST_NOINLINE void operator delete(void* p, std::size_t, std::align_val_t) noexcept { test_release_aligned(p); }

// While alive, allocation number `at` fails (`rest`: and all later ones). Small blocks for
// secrets, which normally come from a pool, count and fail like all others.
class AllocFault {
public:
    AllocFault(uint64_t at, bool rest) { secure_pool_strict(true); g_alloc_seen = 0; g_alloc_fail_rest = rest; g_alloc_fail_at = at; }
    ~AllocFault() { g_alloc_fail_at = 0; secure_pool_strict(false); }
    AllocFault(const AllocFault&) = delete;
    AllocFault& operator=(const AllocFault&) = delete;
    uint64_t stop() { g_alloc_fail_at = 0; return g_alloc_seen; }     // allocations made so far
};

// The allocations of a piece of code that are made to fail, one run each: all of the first
// and of the last ones, and an even sample of those between.
static std::vector<uint64_t> fault_points(uint64_t total) {
    const uint64_t edge = g_smoke ? 15 : 80, sample = g_smoke ? 20 : 120;
    const uint64_t step = std::max<uint64_t>(1, total / sample);
    std::vector<uint64_t> v;
    for (uint64_t i = 1; i <= total;) {
        v.push_back(i);
        i += (i < edge || i + edge >= total) ? 1 : std::min(step, total - edge - i);
    }
    return v;
}

static Bytes B(const std::string& s) { return Bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
static std::string S(const SecBytes& b) { return std::string(b.begin(), b.end()); }
static SecBytes SB(const std::string& s) { return SecBytes(s.begin(), s.end()); }

static std::string path_of(const std::string& name) { return (g_dir / name).string(); }

static void remove_archive(const std::string& path) {
    std::error_code ec;
    fs::remove(path, ec);
    fs::remove(path + ".tmp", ec);
    fs::remove(path + ".lock", ec);
}

static std::vector<uint8_t> file_bytes(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void write_bytes(const std::string& path, const std::vector<uint8_t>& b) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}

static const SecBytes& PASS() {
    static SecBytes p = SB("correct horse battery staple");
    return p;
}

static std::unique_ptr<Archive> make(const std::string& name, Options opts = Options()) {
    const std::string path = path_of(name);
    remove_archive(path);
    CreateParams cp;
    cp.kdf_logN = 10;                       // fast key derivation for tests
    std::string err;
    std::unique_ptr<Archive> a = Archive::create(path, PASS(), cp, opts, &err);
    if (!a) std::printf("  create failed: %s\n", err.c_str());
    return a;
}

static std::unique_ptr<Archive> reopen(const std::string& name, Options opts = Options(), OpenStatus* st = nullptr,
                                       const SecBytes* pass = nullptr) {
    std::string err;
    OpenStatus local;
    return Archive::open(path_of(name), pass ? *pass : PASS(), opts, st ? st : &local, &err);
}

// ---- reference model: what the archive must contain, kept with ordinary containers ----

struct RVal {
    uint8_t type = T_INT;
    int64_t i = 0;
    std::string s;
    bool operator==(const RVal& o) const { return type == o.type && i == o.i && s == o.s; }
};
using RAttrs = std::map<std::string, RVal>;
using RModel = std::map<std::string, RAttrs>;

static RVal RI(int64_t v) { RVal r; r.type = T_INT; r.i = v; return r; }
static RVal RS(const std::string& v) { RVal r; r.type = T_STR; r.s = v; return r; }
static RVal RN() { RVal r; r.type = T_NULL; return r; }

static Value V(const RVal& r) {
    Value v;
    v.type = r.type;
    v.i = r.i;
    v.s = SB(r.s);
    return v;
}
static RVal R(const Value& v) {
    RVal r;
    r.type = v.type;
    r.i = v.type == T_INT ? v.i : 0;
    r.s = v.type == T_STR ? S(v.s) : std::string();
    return r;
}

// Reads the whole archive through its public read API and compares it with the model.
// Returns true iff identical; also checks that the structure verifies.
static bool same_as_model(Archive& a, const RModel& m, std::string* why = nullptr) {
    auto fail = [&](const std::string& w) { if (why) *why = w; return false; };
    try {
        const Root r = a.root();
        if (r.n_entities != m.size()) return fail("entity count differs");
        NameList ids;
        a.list_entities(&ids);
        std::set<std::string> got;
        for (const SecBytes& id : ids) got.insert(S(id));
        if (got.size() != ids.size()) return fail("duplicate entity in listing");
        std::set<std::string> want;
        for (const auto& kv : m) want.insert(kv.first);
        if (got != want) return fail("entity listing differs");
        for (const auto& kv : m) {
            FactList facts;
            if (!a.get_all(B(kv.first), &facts)) return fail("entity not found: " + kv.first);
            RAttrs gotattrs;
            for (const LogicalFact& f : facts) {
                if (!gotattrs.emplace(S(f.attr), R(f.value)).second) return fail("duplicate attribute");
            }
            if (!(gotattrs == kv.second)) return fail("attributes differ for " + kv.first);
            for (const auto& av : kv.second) {            // point lookups agree with the listing
                Value v;
                if (a.get(B(kv.first), B(av.first), &v) != GetResult::Found) return fail("point lookup missed");
                if (!(R(v) == av.second)) return fail("point lookup value differs");
            }
        }
        a.verify();
    } catch (const ArchiveError& e) {
        return fail(std::string("archive error: ") + e.what());
    }
    return true;
}

static std::string run(Session& s, const std::string& stmt, Outcome* oc = nullptr) {
    SecBytes out;
    const Outcome o = s.execute(SB(stmt), out);
    if (oc) *oc = o;
    return S(out);
}

// ---- helpers that look inside the model, or put something into it behind its back -------

static bool digest_order(const Constraint& a, const Constraint& b) { return a.digest < b.digest; }

// Every live cell of the committed model as (address digest, stored bytes).
static ConstraintList live_cells(Archive& a) {
    ConstraintList c;
    CellView v(a.weights(), a.keys(), nullptr);
    traverse(v, &c, nullptr, true);
    return c;
}

static Constraint sealed_at(const Keys& k, const SecBytes& addr, const uint8_t p[PAYLOAD]) {
    Constraint c;
    c.digest = address_digest(k, addr.data(), addr.size());
    seal(k, c.digest, p, c.target);
    return c;
}

// Replaces the cell with the same digest, or adds one.
static void put_cell(ConstraintList& cells, const Constraint& c) {
    for (Constraint& x : cells) {
        if (x.digest == c.digest) { x = c; return; }
    }
    cells.push_back(c);
}

// Retrains the weights held in memory so that they store exactly `cells` (and the fillers
// the format prescribes). The file is not touched and no longer matches the memory: never
// commit, VERIFY or re-authenticate such an archive.
static bool install_cells(Archive& a, ConstraintList cells) {
    ConstraintList fill;
    append_fillers(a.keys(), a.shape(), cells.size(), 0, fill);
    cells.insert(cells.end(), fill.begin(), fill.end());
    for (Constraint& c : cells) c.fresh = true;
    std::sort(cells.begin(), cells.end(), digest_order);
    Weights w(a.shape());
    if (!train(w, a.keys(), cells, 1).ok()) return false;
    std::memcpy(const_cast<int16_t*>(a.weights().data()), w.data(), w.bytes());
    return true;
}

// How many of the filler cells that FORMAT.md 4 prescribes for this archive are really
// stored in its weights. Computed from the specification, not through the archive's code.
static size_t fillers_stored(Archive& a) {
    const Stats st = a.stats();
    size_t ok = 0;
    for (uint64_t i = 0; i < st.fillers; ++i) {
        uint8_t in[5] = {0, uint8_t(i), uint8_t(i >> 8), uint8_t(i >> 16), uint8_t(i >> 24)};
        Digest d;
        uint8_t want[TARGET], raw[TARGET], payload[PAYLOAD];
        Features f;
        a.keys().fill.mac(in, 5, d.b);
        in[0] = 1;
        a.keys().fill.mac(in, 5, want);
        if (open_cell(a.keys(), d, want, payload)) want[31] ^= 1;
        derive_features(a.keys(), a.shape(), d, f);
        forward(a.weights(), f, raw);
        ok += std::memcmp(raw, want, TARGET) == 0;
    }
    return ok;
}

static std::string hex_of(const uint8_t* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s.push_back(digits[p[i] >> 4]); s.push_back(digits[p[i] & 15]); }
    return s;
}

static std::string sha256_of_file(const std::string& path) {
    const std::vector<uint8_t> b = file_bytes(path);
    uint8_t h[32];
    sha256(b.data(), b.size(), h);
    return hex_of(h, 32);
}

// The archive must be at the smallest size that holds its cells (FORMAT.md 7, rebuild).
static bool smallest_size(const Stats& st) {
    return st.root.n_cells <= st.shape.rows() / 2 && (st.shape.rho == RHO_MIN || st.root.n_cells > st.shape.rows() / 4);
}

// ---------------------------------------------------------------- tests: primitives

static void test_crypto() {
    std::string failure;
    CHECK(crypto_selftest(g_long, &failure));
    if (!failure.empty()) std::printf("  %s\n", failure.c_str());
}

static void test_text() {
    auto valid = [](const std::string& s, bool names) { return utf8_valid(reinterpret_cast<const uint8_t*>(s.data()), s.size(), names); };
    CHECK(valid("", false));
    CHECK(valid("Et\xC3\xA0", true));                         // Età
    CHECK(valid("\xF0\x9F\x98\x80", true));                   // U+1F600
    CHECK(valid(std::string("a\0b", 3), false));              // NUL is a scalar value
    CHECK(!valid(std::string("a\0b", 3), true));              // ... but not allowed in names
    CHECK(!valid("a\tb", true));
    CHECK(valid("a\tb", false));
    CHECK(!valid("\x7F", true));
    CHECK(!valid("\xC2\x85", true));                          // U+0085 (C1 control)
    CHECK(valid("\xC2\xA0", true));                           // U+00A0
    CHECK(!valid("\xC0\x80", false));                         // overlong NUL
    CHECK(!valid("\xC1\xBF", false));                         // overlong
    CHECK(!valid("\xE0\x80\x80", false));                     // overlong
    CHECK(!valid("\xE0\x9F\xBF", false));                     // overlong
    CHECK(valid("\xE0\xA0\x80", false));                      // U+0800
    CHECK(!valid("\xED\xA0\x80", false));                     // surrogate U+D800
    CHECK(!valid("\xED\xBF\xBF", false));                     // surrogate U+DFFF
    CHECK(valid("\xED\x9F\xBF", false));                      // U+D7FF
    CHECK(valid("\xEE\x80\x80", false));                      // U+E000
    CHECK(!valid("\xF0\x8F\xBF\xBF", false));                 // overlong
    CHECK(valid("\xF4\x8F\xBF\xBF", false));                  // U+10FFFF
    CHECK(!valid("\xF4\x90\x80\x80", false));                 // above U+10FFFF
    CHECK(!valid("\xF5\x80\x80\x80", false));
    CHECK(!valid("\x80", false));                             // lone continuation
    CHECK(!valid("\xC3", false));                             // truncated
    CHECK(!valid("\xE2\x82", false));
    CHECK(!valid("\xFF", false));

    auto quoted = [](const std::string& s, bool ascii) {
        SecBytes o;
        append_quoted(o, reinterpret_cast<const uint8_t*>(s.data()), s.size(), ascii);
        return S(o);
    };
    CHECK_TEXT(quoted("", false), "\"\"");
    CHECK_TEXT(quoted("a\"b\\c", false), "\"a\\\"b\\\\c\"");
    CHECK_TEXT(quoted("l1\nl2\tx\r", false), "\"l1\\nl2\\tx\\r\"");
    CHECK_TEXT(quoted(std::string("\0\x01\x7F", 3), false), "\"\\u{0}\\u{1}\\u{7F}\"");
    CHECK_TEXT(quoted("Et\xC3\xA0", false), "\"Et\xC3\xA0\"");
    CHECK_TEXT(quoted("Et\xC3\xA0", true), "\"Et\\u{E0}\"");
    CHECK_TEXT(quoted("\xF0\x9F\x98\x80", true), "\"\\u{1F600}\"");
    CHECK_TEXT(quoted("\xE2\x80\xA8", false), "\"\\u{2028}\"");
    CHECK_TEXT(quoted("a\xE2\x80\x8B" "b", false), "\"a\\u{200B}b\"");            // zero-width space
    CHECK_TEXT(quoted("\xE2\x80\xAE" "x", false), "\"\\u{202E}x\"");              // right-to-left override
    CHECK_TEXT(quoted("\xEF\xBB\xBF", false), "\"\\u{FEFF}\"");
    // The always-escaped set of FORMAT.md 9, with fixed expectations on both sides of each
    // range (independent of the function under test).
    auto cp_text = [](uint32_t cp) { SecBytes e; utf8_append(e, cp); return S(e); };
    auto escaped = [&](uint32_t cp, bool ascii) {
        char want[24];
        std::snprintf(want, sizeof(want), "\"\\u{%X}\"", unsigned(cp));
        return quoted(cp_text(cp), ascii) == want;
    };
    auto shown_raw = [&](uint32_t cp, bool ascii) { return quoted(cp_text(cp), ascii) == "\"" + cp_text(cp) + "\""; };
    for (uint32_t cp : {0x7Fu, 0x80u, 0x9Fu, 0xA0u, 0xADu, 0x34Fu, 0x61Cu, 0x115Fu, 0x1160u, 0x1680u, 0x17B4u, 0x17B5u, 0x180Bu, 0x180Fu,
                        0x2000u, 0x200Au, 0x200Bu, 0x200Fu, 0x2028u, 0x2029u, 0x202Au, 0x202Eu, 0x202Fu, 0x205Fu, 0x2060u, 0x2069u,
                        0x206Fu, 0x2800u, 0x3000u, 0x3164u, 0xFE00u, 0xFE0Fu, 0xFEFFu, 0xFFA0u, 0xFFF0u, 0xFFFBu, 0x13430u, 0x1343Fu,
                        0x1BCA0u, 0x1BCA3u, 0x1D173u, 0x1D17Au, 0xE0000u, 0xE0001u, 0xE007Fu, 0xE01EFu, 0xE0FFFu}) {
        CHECK(escaped(cp, false) && escaped(cp, true));
        if (!escaped(cp, false) || !escaped(cp, true)) std::printf("  U+%X is not escaped\n", unsigned(cp));
    }
    for (uint32_t cp : {0x20u, 0x7Eu, 0xA1u, 0xACu, 0xAEu, 0x34Eu, 0x350u, 0x61Bu, 0x61Du, 0x115Eu, 0x1161u, 0x167Fu, 0x1681u, 0x17B3u, 0x17B6u, 0x180Au, 0x1810u, 0x1FFFu,
                        0x2010u, 0x2027u, 0x2030u, 0x205Eu, 0x2070u, 0x27FFu, 0x2801u, 0x2FFFu, 0x3001u, 0x3163u, 0x3165u, 0xFDFFu,
                        0xFE10u, 0xFEFEu, 0xFF00u, 0xFF9Fu, 0xFFA1u, 0xFFEFu, 0xFFFCu, 0xFFFDu, 0x1342Fu, 0x13440u, 0x1BC9Fu, 0x1BCA4u,
                        0x1D172u, 0x1D17Bu, 0xDFFFFu, 0xE1000u, 0x10FFFFu}) {
        CHECK(shown_raw(cp, false));
        if (!shown_raw(cp, false)) std::printf("  U+%X is escaped although it is not in the set\n", unsigned(cp));
        CHECK(cp > 0x7E ? escaped(cp, true) : shown_raw(cp, true));               // --ascii escapes all of them but plain ASCII
    }
    CHECK_TEXT(quoted("\xFF" "a", false), "\"\\?a\"");        // a byte that is not UTF-8 is never passed through

    auto pi = [](const std::string& s, int64_t* v) { return parse_i64(reinterpret_cast<const uint8_t*>(s.data()), s.size(), v); };
    int64_t v = 0;
    CHECK(pi("0", &v) && v == 0);
    CHECK(pi("-0", &v) && v == 0);
    CHECK(pi("+17", &v) && v == 17);
    CHECK(pi("007", &v) && v == 7);
    CHECK(pi("9223372036854775807", &v) && v == INT64_MAX);
    CHECK(pi("-9223372036854775808", &v) && v == INT64_MIN);
    CHECK(!pi("9223372036854775808", &v));
    CHECK(!pi("-9223372036854775809", &v));
    CHECK(!pi("99999999999999999999999", &v));
    CHECK(!pi("", &v));
    CHECK(!pi("-", &v));
    CHECK(!pi("+", &v));
    CHECK(!pi("12a", &v));
    CHECK(!pi("1.5", &v));
    CHECK(!pi(" 1", &v));
    CHECK(!pi("0x10", &v));
    CHECK(!pi("1e3", &v));

    auto i64s = [](int64_t x) { SecBytes o; append_i64(o, x); return S(o); };
    CHECK_TEXT(i64s(0), "0");
    CHECK_TEXT(i64s(-1), "-1");
    CHECK_TEXT(i64s(INT64_MAX), "9223372036854775807");
    CHECK_TEXT(i64s(INT64_MIN), "-9223372036854775808");

    auto sum_of = [](std::initializer_list<int64_t> xs) { I128 s; for (int64_t x : xs) s.add(x); return s; };
    auto s128 = [](const I128& s) { SecBytes o; append_i128(o, s); return S(o); };
    CHECK_TEXT(s128(sum_of({})), "0");
    CHECK_TEXT(s128(sum_of({1800, 2400})), "4200");
    CHECK_TEXT(s128(sum_of({INT64_MAX, INT64_MAX})), "18446744073709551614");
    CHECK_TEXT(s128(sum_of({INT64_MIN, INT64_MIN})), "-18446744073709551616");
    CHECK_TEXT(s128(sum_of({INT64_MAX, INT64_MIN})), "-1");
    CHECK_TEXT(s128(sum_of({INT64_MAX, 1})), "9223372036854775808");
    CHECK(sum_of({INT64_MAX}).fits_i64());
    CHECK(sum_of({INT64_MIN}).fits_i64());
    CHECK(!sum_of({INT64_MAX, 1}).fits_i64());
    CHECK(!sum_of({INT64_MIN, -1}).fits_i64());
    CHECK(sum_of({INT64_MAX, INT64_MIN, 5, -5}).fits_i64());

    auto avg = [](const I128& s, uint64_t n, bool* exact) { SecBytes o; append_average(o, s, n, exact); return S(o); };
    bool ex = false;
    CHECK_TEXT(avg(sum_of({10}), 5, &ex), "2"); CHECK(ex);
    CHECK_TEXT(avg(sum_of({-10}), 5, &ex), "-2"); CHECK(ex);
    CHECK_TEXT(avg(sum_of({0}), 3, &ex), "0"); CHECK(ex);
    CHECK_TEXT(avg(sum_of({1}), 4, &ex), "1/4 = 0.250000"); CHECK(ex);
    CHECK_TEXT(avg(sum_of({-7}), 2, &ex), "-7/2 = -3.500000"); CHECK(ex);
    CHECK_TEXT(avg(sum_of({6200}), 3, &ex), "6200/3 ~ 2066.666667"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({1}), 3, &ex), "1/3 ~ 0.333333"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({2}), 3, &ex), "2/3 ~ 0.666667"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({-1}), 3, &ex), "-1/3 ~ -0.333333"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({-2}), 3, &ex), "-2/3 ~ -0.666667"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({1999999}), 2000000, &ex), "1999999/2000000 ~ 1.000000"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({1}), 2000000, &ex), "1/2000000 ~ 0.000001"); CHECK(!ex);   // 0.0000005 rounds away from zero
    CHECK_TEXT(avg(sum_of({1}), 2000001, &ex), "1/2000001 ~ 0.000000"); CHECK(!ex);
    CHECK_TEXT(avg(sum_of({INT64_MAX, INT64_MAX}), 2, &ex), "9223372036854775807"); CHECK(ex);
}

static long floor_div(long a, long b) { const long q = a / b; return a % b != 0 && (a < 0) != (b < 0) ? q - 1 : q; }
static long ceil_div(long a, long b) { return -floor_div(-a, b); }

// A literal transcription of the loop in FORMAT.md 2.4: every cell examined in every pass,
// plain integer arithmetic, no bookkeeping. False on a weight outside [-32767, 32767] or
// after `limit` passes without a clean one. *corrected: examinations that changed something.
static bool reference_train(Weights& W, const Keys& keys, const ConstraintList& sorted, uint32_t* passes,
                            uint64_t* corrected = nullptr, uint32_t limit = 500, std::vector<char>* touched = nullptr) {
    const Shape s = W.shape();
    const long k = long(s.k);
    if (corrected) *corrected = 0;
    std::vector<Features> feats(sorted.size());
    for (size_t c = 0; c < sorted.size(); ++c) derive_features(keys, s, sorted[c].digest, feats[c]);
    for (uint32_t pass = 1; pass <= limit; ++pass) {
        bool any = false;
        for (size_t c = 0; c < sorted.size(); ++c) {
            long sum[N_OUT] = {}, d[N_OUT];
            for (long j = 0; j < k; ++j) {
                const int16_t* row = W.row(feats[c].row[j] & 0x7fffffffu);
                const long x = (feats[c].row[j] >> 31) ? -1 : 1;
                for (uint32_t i = 0; i < N_OUT; ++i) sum[i] += x * row[i];
            }
            bool outside = false;
            for (uint32_t i = 0; i < N_OUT; ++i) {
                const long lo = 128 * long(sorted[c].target[i]) - 16384;
                d[i] = 0;
                if (lo <= sum[i] && sum[i] <= lo + 127) continue;
                const long e = lo + 64 - sum[i];
                d[i] = std::labs(e) > 80 ? floor_div(3 * e + k, 2 * k) : ceil_div(lo + (128 - k) / 2 - sum[i], k);
                outside = true;
            }
            if (!outside) continue;
            any = true;
            if (corrected) ++*corrected;
            if (touched) (*touched)[c] = 1;
            for (long j = 0; j < k; ++j) {
                int16_t* row = W.data() + size_t(feats[c].row[j] & 0x7fffffffu) * N_OUT;
                for (uint32_t i = 0; i < N_OUT; ++i) {
                    const long x = row[i] + ((feats[c].row[j] >> 31) ? -d[i] : d[i]);
                    if (x > 32767 || x < -32767) return false;
                    row[i] = int16_t(x);
                }
            }
        }
        *passes = pass;
        if (!any) return true;
    }
    return false;
}

static void test_net_and_codec() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(200 - i);
    Keys keys;
    keys.derive(master);

    // codec round trip, and rejection of every single-bit change and of a foreign address
    {
        std::mt19937_64 rng(g_seed);
        const uint8_t a1[] = {'x', 1}, a2[] = {'x', 2};
        const Digest d1 = address_digest(keys, a1, 2), d2 = address_digest(keys, a2, 2);
        CHECK(d1 != d2);
        for (int rep = 0; rep < 20; ++rep) {
            uint8_t payload[PAYLOAD], target[TARGET], back[PAYLOAD];
            for (uint8_t& b : payload) b = uint8_t(rng());
            seal(keys, d1, payload, target);
            CHECK(open_cell(keys, d1, target, back) && std::memcmp(payload, back, PAYLOAD) == 0);
            CHECK(!open_cell(keys, d2, target, back));
            int accepted = 0;
            for (int bit = 0; bit < 256; ++bit) {
                uint8_t t2[TARGET];
                std::memcpy(t2, target, TARGET);
                t2[bit >> 3] ^= uint8_t(1u << (bit & 7));
                accepted += open_cell(keys, d1, t2, back) ? 1 : 0;
            }
            CHECK_EQ(accepted, 0);
            uint8_t target_again[TARGET];
            seal(keys, d1, payload, target_again);
            CHECK(std::memcmp(target, target_again, TARGET) == 0);       // deterministic
            // The pad depends on the tag and so on the payload: two versions of one cell do not
            // share a pad. With a shared pad exactly one of these 192 bits would differ.
            uint8_t p_flip[PAYLOAD], target_flip[TARGET];
            std::memcpy(p_flip, payload, PAYLOAD);
            p_flip[0] ^= 1;
            seal(keys, d1, p_flip, target_flip);
            int diff = 0;
            for (size_t i = 0; i < PAYLOAD; ++i) {
                uint8_t x = uint8_t(target[i] ^ target_flip[i]);
                while (x) { diff += x & 1; x = uint8_t(x >> 1); }
            }
            CHECK(diff > 60 && diff < 132);
            CHECK(std::memcmp(target, payload, PAYLOAD) != 0);           // what is stored is not the plaintext
        }
    }

    // Known answers from an independent transcription of FORMAT.md 1 to 2.3 (tools/reference/
    // ref.js, by a reviewer who did not write this program): the key chain, the address digest,
    // the cell codec, the input code and the scrub target, for this test's master key, epoch 1.
    {
        CHECK_TEXT(hex_of(keys.kcv, 8), "78c44f00cc655b3b");
        CHECK_TEXT(hex_of(keys.id, 4), "6507cd03");
        const uint8_t a1[] = {'x', 1};
        const Digest d1 = address_digest(keys, a1, 2);
        CHECK_TEXT(hex_of(d1.b, 32), "2bf271b82184932a12671cc5c54502e9a7ff48d856c55324e456f9b6b0e43ed6");
        uint8_t payload[PAYLOAD], target[TARGET], scrub[32];
        for (size_t i = 0; i < PAYLOAD; ++i) payload[i] = uint8_t(i);
        seal(keys, d1, payload, target);
        CHECK_TEXT(hex_of(target, TARGET), "3a647118e5c5cd3223bbf026aa4e1579deed4a1c104db88e46c4397b5ac6ae95");
        Shape s;
        s.k = 32;
        s.rho = 5;
        Features f;
        derive_features(keys, s, d1, f);
        static const uint32_t rows[32] = {7, 36, 69, 124, 156, 187, 212, 251, 285, 293, 320, 375, 385, 432, 471, 494,
                                          529, 567, 584, 635, 645, 694, 727, 745, 772, 827, 845, 886, 927, 945, 982, 1006};
        static const char* const negative = "01011000100011110011100100010010";
        for (uint32_t j = 0; j < 32; ++j) {
            CHECK_EQ(f.row[j] & 0x7fffffffu, rows[j]);
            CHECK_EQ(f.row[j] >> 31, uint32_t(negative[j] - '0'));
        }
        keys.scrub.mac(d1.b, 32, scrub);
        CHECK_TEXT(hex_of(scrub, 32), "eeb074d2f298466d1806e2388c81a0cb42a4f804bb0f59c28f2613b685d9bc82");
    }

    // features: one row per block, inside the block, and stable
    {
        Shape s;
        s.k = 32;
        s.rho = 5;
        std::mt19937_64 rng(g_seed + 1);
        for (int rep = 0; rep < 200; ++rep) {
            uint8_t addr[8];
            for (uint8_t& b : addr) b = uint8_t(rng());
            const Digest d = address_digest(keys, addr, sizeof(addr));
            Features f, g;
            derive_features(keys, s, d, f);
            derive_features(keys, s, d, g);
            for (uint32_t j = 0; j < s.k; ++j) {
                const uint32_t row = f.row[j] & 0x7fffffffu;
                CHECK(row / s.R() == j);
                CHECK_EQ(f.row[j], g.row[j]);
            }
        }
    }

    // training: stores every cell, identical weights for any thread count, failure is reported
    for (uint32_t k : {8u, 16u, 32u}) {
        Shape s;
        s.k = k;
        s.rho = k == 8 ? 9 : (k == 16 ? 8 : 7);              // 4096 rows, 2048 cells for every k and in every mode:
        const size_t n = size_t(s.capacity());                //   the size from which training really runs on several threads
        std::mt19937_64 rng(g_seed + k);
        ConstraintList cons(n);
        for (size_t i = 0; i < n; ++i) {
            uint8_t addr[8];
            for (uint8_t& b : addr) b = uint8_t(rng());
            cons[i].digest = address_digest(keys, addr, sizeof(addr));
            for (uint8_t& b : cons[i].target) b = uint8_t(rng());
        }
        std::sort(cons.begin(), cons.end(), [](const Constraint& x, const Constraint& y) { return x.digest < y.digest; });
        Weights w1(s), w4(s);
        const TrainResult r1 = train(w1, keys, cons, 1);
        parallel_tuning().force = true;
        const TrainResult r4 = train(w4, keys, cons, 4);
        parallel_tuning().force = false;
        CHECK(r1.ok());
        CHECK(r4.ok());
        CHECK_EQ(r1.epochs, r4.epochs);
        CHECK_EQ(r1.updates, r4.updates);
        CHECK(std::memcmp(w1.data(), w4.data(), w1.bytes()) == 0);
        int wrong = 0, out_of_band = 0, max_abs = 0;
        for (const Constraint& c : cons) {
            Features f;
            derive_features(keys, s, c.digest, f);
            uint8_t raw[TARGET];
            forward(w1, f, raw);
            wrong += std::memcmp(raw, c.target, TARGET) != 0;
            int32_t sums[N_OUT];
            forward_sums(w1, f, sums);
            for (uint32_t i = 0; i < N_OUT; ++i) {
                const int32_t lo = 128 * int32_t(c.target[i]) - 16384;
                out_of_band += sums[i] < lo || sums[i] > lo + 127;
            }
        }
        for (size_t i = 0; i < w1.count(); ++i) max_abs = std::max(max_abs, std::abs(int(w1.data()[i])));
        CHECK_EQ(wrong, 0);
        CHECK_EQ(out_of_band, 0);                                 // the invariant of FORMAT.md 2.4: more than reading back
        CHECK(max_abs <= W_LIMIT);

        // warm start: add a few cells; untouched cells flagged as stored must still read back
        ConstraintList more = cons;
        for (Constraint& c : more) c.fresh = false;
        for (int extra = 0; extra < 5; ++extra) {
            Constraint c;
            uint8_t addr[9];
            for (uint8_t& b : addr) b = uint8_t(rng());
            c.digest = address_digest(keys, addr, sizeof(addr));
            for (uint8_t& b : c.target) b = uint8_t(rng());
            c.fresh = true;
            more.push_back(c);
        }
        std::sort(more.begin(), more.end(), [](const Constraint& x, const Constraint& y) { return x.digest < y.digest; });
        Weights warm = w1;
        const TrainResult rw = train(warm, keys, more, 1);
        CHECK(rw.ok());
        Weights warm_all = w1;                                   // same, but re-examining everything
        ConstraintList all_fresh = more;
        for (Constraint& c : all_fresh) c.fresh = true;
        const TrainResult ra = train(warm_all, keys, all_fresh, 1);
        CHECK(ra.ok());
        CHECK(std::memcmp(warm.data(), warm_all.data(), warm.bytes()) == 0);   // skipping is unobservable
        int wrong2 = 0;
        for (const Constraint& c : more) {
            Features f;
            derive_features(keys, s, c.digest, f);
            uint8_t raw[TARGET];
            forward(warm, f, raw);
            wrong2 += std::memcmp(raw, c.target, TARGET) != 0;
        }
        CHECK_EQ(wrong2, 0);

        // far beyond capacity: training must report failure, never pretend
        Shape so = s;
        so.rho = g_smoke ? 3 : 5;
        const size_t big = size_t(so.rows()) * 3;
        ConstraintList over(big);
        for (size_t i = 0; i < big; ++i) {
            uint8_t addr[8];
            for (uint8_t& b : addr) b = uint8_t(rng());
            over[i].digest = address_digest(keys, addr, sizeof(addr));
            for (uint8_t& b : over[i].target) b = uint8_t(rng());
        }
        std::sort(over.begin(), over.end(), [](const Constraint& x, const Constraint& y) { return x.digest < y.digest; });
        Weights wo(so);
        const TrainResult ro = train(wo, keys, over, 0);
        CHECK(!ro.ok());
    }

    // The training rule itself, against the literal loop of FORMAT.md 2.4: same weights and
    // the same number of passes from zero, from a warm start, and the same failure beyond capacity.
    for (uint32_t k : {8u, 16u, 32u}) {
        Shape s;
        s.k = k;
        s.rho = 5;
        std::mt19937_64 rng(g_seed + 1000 + k);
        auto random_cells_here = [&](size_t count, ConstraintList& out) {
            for (size_t i = 0; i < count; ++i) {
                Constraint c;
                uint8_t addr[10];
                for (uint8_t& b : addr) b = uint8_t(rng());
                c.digest = address_digest(keys, addr, sizeof(addr));
                for (uint8_t& b : c.target) b = uint8_t(rng());
                c.fresh = true;
                out.push_back(c);
            }
            std::sort(out.begin(), out.end(), [](const Constraint& x, const Constraint& y) { return x.digest < y.digest; });
        };
        ConstraintList cons;
        random_cells_here(size_t(s.capacity()), cons);
        Weights fast(s), plain(s);
        uint32_t passes = 0;
        const TrainResult rf = train(fast, keys, cons, 0);
        const bool ok = reference_train(plain, keys, cons, &passes);
        CHECK(rf.ok() && ok);
        CHECK_EQ(rf.epochs, passes);
        CHECK(std::memcmp(fast.data(), plain.data(), fast.bytes()) == 0);
        ConstraintList more = cons;
        for (Constraint& c : more) c.fresh = false;           // already stored: the fast trainer may skip them
        random_cells_here(7, more);
        const TrainResult rf2 = train(fast, keys, more, 0);
        const bool ok2 = reference_train(plain, keys, more, &passes);
        CHECK(rf2.ok() && ok2);
        CHECK_EQ(rf2.epochs, passes);
        CHECK(std::memcmp(fast.data(), plain.data(), fast.bytes()) == 0);
        ConstraintList over;
        Shape tiny = s;
        tiny.rho = 3;
        random_cells_here(size_t(tiny.rows()) * 3, over);
        Weights fast_over(tiny), plain_over(tiny);
        CHECK(!train(fast_over, keys, over, 0).ok());
        CHECK(!reference_train(plain_over, keys, over, &passes));
    }

    // unsorted or duplicated constraints are a programming error, not silently accepted
    {
        Shape s;
        s.rho = 3;
        Weights w(s);
        ConstraintList two(2);
        std::memset(two[0].digest.b, 7, 32);
        std::memset(two[1].digest.b, 7, 32);
        bool threw = false;
        try { train(w, keys, two, 1); } catch (const std::logic_error&) { threw = true; }
        CHECK(threw);
    }
}

// ---------------------------------------------------------------- tests: archive behaviour

static void load_example(Archive& a, RModel& m) {
    auto set = [&](const std::string& id, const std::string& attr, const RVal& v) {
        const StageResult sr = a.stage_set(B(id), B(attr), V(v), WriteMode::Upsert);
        CHECK(sr.code == StageCode::Ok);
        m[id][attr] = v;
    };
    set("Marco", "Et\xC3\xA0", RI(25));
    set("Marco", "Stipendio", RI(1800));
    set("Marco", "Citt\xC3\xA0", RS("Trieste"));
    set("Anna", "Et\xC3\xA0", RI(35));
    set("Anna", "Stipendio", RI(2400));
    const CommitReport r = a.commit();
    CHECK(r.kind == CommitReport::Committed);
}

static void test_basic_and_restart() {
    RModel m;
    {
        auto a = make("basic.ndb");
        CHECK(a != nullptr);
        if (!a) return;
        CHECK(same_as_model(*a, m));                       // empty archive
        CHECK_EQ(a->generation(), uint64_t(1));
        CHECK_EQ(a->root().n_cells, uint64_t(1));
        load_example(*a, m);
        std::string why;
        CHECK(same_as_model(*a, m, &why));
        if (!why.empty()) std::printf("  %s\n", why.c_str());
        CHECK_EQ(a->generation(), uint64_t(2));
        Value v;
        CHECK(a->get(B("Marco"), B("Et\xC3\xA0"), &v) == GetResult::Found && v.type == T_INT && v.i == 25);
        CHECK(a->get(B("Marco"), B("Peso"), &v) == GetResult::NoAttribute);
        CHECK(a->get(B("Luca"), B("Et\xC3\xA0"), &v) == GetResult::NoEntity);
        CHECK(a->get(B("Anna"), B("Citt\xC3\xA0"), &v) == GetResult::NoAttribute);   // other entity's attribute
        CHECK(a->get(B("marco"), B("Et\xC3\xA0"), &v) == GetResult::NoEntity);       // case matters
        CHECK(a->get(B("Marco "), B("Et\xC3\xA0"), &v) == GetResult::NoEntity);      // spaces matter
        CHECK(a->get(B("Marco"), B("Eta"), &v) == GetResult::NoAttribute);           // accents matter
    }
    {
        auto a = reopen("basic.ndb");                      // after close and reopen
        CHECK(a != nullptr);
        if (!a) return;
        std::string why;
        CHECK(same_as_model(*a, m, &why));
        if (!why.empty()) std::printf("  %s\n", why.c_str());
        CHECK_EQ(a->generation(), uint64_t(2));
    }
}

static void test_absent_keys() {
    auto a = make("absent.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    std::mt19937_64 rng(g_seed + 11);
    for (int e = 0; e < 150; ++e) {
        const std::string id = "id" + std::to_string(e);
        for (int j = 0; j < 4; ++j) {
            const std::string attr = "attr" + std::to_string(j);
            const RVal v = RI(int64_t(rng() % 100000));
            CHECK(a->stage_set(B(id), B(attr), V(v), WriteMode::Upsert).code == StageCode::Ok);
            m[id][attr] = v;
        }
    }
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(same_as_model(*a, m));

    // Keys that were never inserted: none may be reported as present.
    const int probes = g_long ? 2000000 : (g_smoke ? 3000 : 200000);
    int false_entities = 0, false_facts = 0, tag_passes = 0;
    Value v;
    const Keys& keys = a->keys();
    CellView raw(a->weights(), keys, nullptr);
    SecBytes addr;
    uint8_t payload[PAYLOAD];
    for (int i = 0; i < probes; ++i) {
        const std::string ghost = "ghost" + std::to_string(rng());
        if (a->entity_exists(B(ghost))) ++false_entities;
        const std::string id = "id" + std::to_string(rng() % 150);
        const std::string attr = "nope" + std::to_string(rng());
        if (a->get(B(id), B(attr), &v) != GetResult::NoAttribute) ++false_facts;
        // how often does an untrained address pass the 64-bit tag at all?
        addr_entity_header(addr, B(ghost));
        if (raw.read(addr, payload)) ++tag_passes;
    }
    CHECK_EQ(false_entities, 0);
    CHECK_EQ(false_facts, 0);
    CHECK_EQ(tag_passes, 0);
    std::printf("  %d absent entities and %d absent attributes probed: 0 accepted; untrained addresses passing the tag: %d\n",
                probes, probes, tag_passes);

    // Near misses of real keys.
    const char* near_misses[] = {"id1 ", " id1", "Id1", "id01", "id1\xE2\x80\x8B", "id", "id1500", "id1/attr0"};
    for (const char* n : near_misses) CHECK(!a->entity_exists(B(n)));
    CHECK(a->get(B("id1"), B("attr0 "), &v) == GetResult::NoAttribute);
    CHECK(a->get(B("id1"), B("attr"), &v) == GetResult::NoAttribute);
    CHECK(a->get(B("id1"), B("attr00"), &v) == GetResult::NoAttribute);
    // An id that concatenates to the same bytes as another (id, attr) pair must not alias.
    CHECK(a->get(B("id1a"), B("ttr0"), &v) == GetResult::NoEntity);
    CHECK(a->get(B("id"), B("1attr0"), &v) == GetResult::NoEntity);
}

static void test_types_and_limits() {
    auto a = make("types.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    auto set = [&](const std::string& id, const std::string& attr, const RVal& v) {
        CHECK(a->stage_set(B(id), B(attr), V(v), WriteMode::Upsert).code == StageCode::Ok);
        m[id][attr] = v;
    };
    set("t", "zero", RI(0));
    set("t", "empty", RS(""));
    set("t", "null", RN());
    set("t", "min", RI(INT64_MIN));
    set("t", "max", RI(INT64_MAX));
    set("t", "minus1", RI(-1));
    set("t", "number as text", RS("25"));
    set("t", "len16", RS(std::string(16, 'a')));          // exactly fills the inline part
    set("t", "len17", RS(std::string(17, 'b')));          // first continuation chunk
    set("t", "len40", RS(std::string(40, 'c')));          // exactly one full chunk
    set("t", "len41", RS(std::string(41, 'd')));
    set("t", "controls", RS(std::string("a\0b\nc\td\"e\\f", 11)));
    set("t", "emoji", RS("\xF0\x9F\x98\x80 caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC"));
    set("t", "spaces", RS("  leading and trailing  "));
    std::string big(MAX_STRING, 'x');
    for (size_t i = 0; i < big.size(); ++i) big[i] = char('a' + (i * 7 + i / 26) % 26);
    set("t", "max string", RS(big));
    set(std::string(MAX_NAME, 'n'), std::string(MAX_NAME, 'm'), RS("longest names"));
    set("name with spaces", "attr \"quoted\"", RI(1));
    set("n22-----------------22", "x", RI(22));           // id of exactly 22 bytes (one chunk)
    set("n23------------------23", "x", RI(23));          // 23 bytes (two chunks)
    set("n46------------------------------------------46", "x", RI(46));   // exactly two chunks
    set("n47-------------------------------------------47", "x", RI(47));
    CHECK(a->commit().kind == CommitReport::Committed);
    std::string why;
    CHECK(same_as_model(*a, m, &why));
    if (!why.empty()) std::printf("  %s\n", why.c_str());

    // absent is not zero, not empty, not NULL
    Value v;
    CHECK(a->get(B("t"), B("zero"), &v) == GetResult::Found && v.type == T_INT && v.i == 0);
    CHECK(a->get(B("t"), B("empty"), &v) == GetResult::Found && v.type == T_STR && v.s.empty());
    CHECK(a->get(B("t"), B("null"), &v) == GetResult::Found && v.type == T_NULL);
    CHECK(a->get(B("t"), B("absent"), &v) == GetResult::NoAttribute);
    CHECK(a->get(B("t"), B("number as text"), &v) == GetResult::Found && v.type == T_STR);

    // rejected inputs: nothing staged, nothing changed
    auto bad = [&](const std::string& id, const std::string& attr, const Value& val) {
        const StageResult sr = a->stage_set(B(id), B(attr), val, WriteMode::Upsert);
        CHECK(sr.code == StageCode::Invalid);
    };
    Value one;
    one.type = T_INT;
    one.i = 1;
    bad("", "a", one);
    bad("a", "", one);
    bad(std::string(MAX_NAME + 1, 'n'), "a", one);
    bad("a", std::string(MAX_NAME + 1, 'n'), one);
    bad("a\nb", "a", one);
    bad("a", std::string("x\0y", 3), one);
    bad("\xC3", "a", one);
    bad("a", "\xED\xA0\x80", one);
    Value too_long;
    too_long.type = T_STR;
    too_long.s = SB(std::string(MAX_STRING + 1, 'x'));
    bad("a", "b", too_long);
    Value bad_utf8;
    bad_utf8.type = T_STR;
    bad_utf8.s = SB("\xFF\xFE");
    bad("a", "b", bad_utf8);
    Value bad_type;
    bad_type.type = 9;
    bad("a", "b", bad_type);
    CHECK_EQ(a->staged_ops(), size_t(0));
    CHECK(a->commit().kind == CommitReport::NoChange);
    CHECK(same_as_model(*a, m));

    a.reset();
    auto b = reopen("types.ndb");
    CHECK(b && same_as_model(*b, m));
}

static void test_updates_and_deletes() {
    auto a = make("updates.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    load_example(*a, m);
    auto commit_ok = [&]() { const CommitReport r = a->commit(); CHECK(r.kind == CommitReport::Committed); return r; };

    // insert-only / update-only semantics
    Value v = V(RI(26));
    CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), v, WriteMode::InsertOnly).code == StageCode::Exists);
    CHECK(a->stage_set(B("Luca"), B("Et\xC3\xA0"), v, WriteMode::UpdateOnly).code == StageCode::NoEntity);
    CHECK(a->stage_set(B("Marco"), B("Peso"), v, WriteMode::UpdateOnly).code == StageCode::NoAttribute);
    CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(25)), WriteMode::Upsert).code == StageCode::Unchanged);
    CHECK(a->stage_create(B("Marco")).code == StageCode::Exists);
    CHECK(a->stage_delete(B("Marco"), B("Peso")).code == StageCode::NoAttribute);
    CHECK(a->stage_delete(B("Luca"), B("Et\xC3\xA0")).code == StageCode::NoEntity);
    CHECK(a->stage_drop(B("Luca")).code == StageCode::NoEntity);
    CHECK_EQ(a->staged_ops(), size_t(0));
    CHECK(same_as_model(*a, m));

    // update changes only its target
    StageResult sr = a->stage_set(B("Marco"), B("Et\xC3\xA0"), v, WriteMode::UpdateOnly);
    CHECK(sr.code == StageCode::Ok && sr.replaced && !sr.entity_created);
    m["Marco"]["Et\xC3\xA0"] = RI(26);
    commit_ok();
    CHECK(same_as_model(*a, m));

    // change of type and of length (short -> long -> short string, string -> int -> null)
    for (const RVal& nv : {RS(std::string(300, 'q')), RS("x"), RI(-5), RN(), RS(std::string(50, 'z')), RS("")}) {
        CHECK(a->stage_set(B("Marco"), B("Citt\xC3\xA0"), V(nv), WriteMode::Upsert).code == StageCode::Ok);
        m["Marco"]["Citt\xC3\xA0"] = nv;
        commit_ok();
        std::string why;
        CHECK(same_as_model(*a, m, &why));
        if (!why.empty()) std::printf("  %s\n", why.c_str());
    }

    // deleting one attribute leaves the others (first, middle and last slot)
    CHECK(a->stage_delete(B("Marco"), B("Et\xC3\xA0")).code == StageCode::Ok);
    m["Marco"].erase("Et\xC3\xA0");
    commit_ok();
    CHECK(same_as_model(*a, m));
    Value got;
    CHECK(a->get(B("Marco"), B("Et\xC3\xA0"), &got) == GetResult::NoAttribute);
    CHECK(a->get(B("Marco"), B("Stipendio"), &got) == GetResult::Found && got.i == 1800);
    CHECK(a->get(B("Anna"), B("Et\xC3\xA0"), &got) == GetResult::Found && got.i == 35);

    // deleting the last attribute leaves an empty entity, which still exists
    CHECK(a->stage_delete(B("Marco"), B("Stipendio")).code == StageCode::Ok);
    CHECK(a->stage_delete(B("Marco"), B("Citt\xC3\xA0")).code == StageCode::Ok);
    m["Marco"].clear();
    commit_ok();
    CHECK(same_as_model(*a, m));
    CHECK(a->entity_exists(B("Marco")));
    FactList facts;
    CHECK(a->get_all(B("Marco"), &facts) && facts.empty());

    // re-adding after deletion
    CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(27)), WriteMode::InsertOnly).code == StageCode::Ok);
    m["Marco"]["Et\xC3\xA0"] = RI(27);
    commit_ok();
    CHECK(same_as_model(*a, m));

    // dropping entities, down to the empty archive, then starting again
    CHECK(a->stage_drop(B("Marco")).code == StageCode::Ok);
    m.erase("Marco");
    commit_ok();
    CHECK(same_as_model(*a, m));
    CHECK(!a->entity_exists(B("Marco")));
    CHECK(a->get(B("Marco"), B("Et\xC3\xA0"), &got) == GetResult::NoEntity);
    CHECK(a->stage_drop(B("Anna")).code == StageCode::Ok);
    m.erase("Anna");
    commit_ok();
    CHECK(same_as_model(*a, m));
    CHECK_EQ(a->root().n_entities, uint32_t(0));
    CHECK_EQ(a->root().n_cells, uint64_t(1));
    load_example(*a, m);
    CHECK(same_as_model(*a, m));

    // removal from a middle slot when the name that moves into it fills its chunks exactly
    {
        const std::string n47(47, 'w'), n22(22, 'v');
        const std::vector<std::pair<std::string, RVal>> wide = {{"first", RI(1)}, {"second", RS(std::string(41, 's'))}, {n22, RI(22)}, {n47, RS("moved")}};
        for (const auto& kv : wide) {
            CHECK(a->stage_set(B("Wide"), B(kv.first), V(kv.second), WriteMode::Upsert).code == StageCode::Ok);
            m["Wide"][kv.first] = kv.second;
        }
        commit_ok();
        CHECK(a->stage_delete(B("Wide"), B("second")).code == StageCode::Ok);     // slot 1 of 4: the 47-byte name moves in
        m["Wide"].erase("second");
        commit_ok();
        CHECK(same_as_model(*a, m));
        CHECK(a->stage_delete(B("Wide"), B("first")).code == StageCode::Ok);      // slot 0 of 3: the 22-byte name moves in
        m["Wide"].erase("first");
        commit_ok();
        CHECK(same_as_model(*a, m));
    }
    // the attribute that moves into the freed slot keeps its value, whatever kind it is; only
    // the slot in its header changes, and the chunks of a long string stay where they are
    for (const RVal& kept : {RS(std::string(100, 'k') + "end"), RS(std::string(17, 'k')), RS(std::string(16, 'k')), RS("short"), RS(""), RI(INT64_MIN), RI(-1), RN()}) {
        CHECK(a->stage_set(B("Mover"), B("x"), V(kept), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(a->stage_set(B("Mover"), B("y"), V(kept), WriteMode::Upsert).code == StageCode::Ok);
        commit_ok();
        // The order of the slots depends on the keys if that commit was a rebuild: free the first
        // slot, whichever of the two is there.
        EntityRef mover;
        FactRef x;
        CellView before(a->weights(), a->keys(), nullptr);
        CHECK(a->entity_exists(B("Mover"), &mover) && find_fact(before, B("Mover"), mover, B("x"), &x));
        const std::string freed = x.slot == 0 ? "x" : "y", moved = x.slot == 0 ? "y" : "x";
        CHECK(a->stage_delete(B("Mover"), B(freed)).code == StageCode::Ok);
        // the freed fact with its chunks, both directory records, the header of the moved fact, the
        // entity: nothing else of the moved fact
        CHECK_EQ(a->staged_cells(), size_t(5) + (kept.type == T_STR ? value_chunks(kept.s.size()) : 0));
        m["Mover"][moved] = kept;
        commit_ok();
        CHECK(same_as_model(*a, m));
        SecBytes addr;
        uint8_t stored[PAYLOAD], expected[PAYLOAD];
        addr_fact(addr, B("Mover"), B(moved));
        CellView after(a->weights(), a->keys(), nullptr);
        CHECK(after.read(addr, stored));
        encode_fact_header(0, V(kept), expected);
        CHECK(std::memcmp(stored, expected, PAYLOAD) == 0);
        CHECK(a->stage_drop(B("Mover")).code == StageCode::Ok);
        m.erase("Mover");
        commit_ok();
    }
    // delete and re-insert inside one transaction: the same content, possibly another layout
    {
        CHECK(a->stage_delete(B("Anna"), B("Et\xC3\xA0")).code == StageCode::Ok);
        CHECK(a->stage_set(B("Anna"), B("Et\xC3\xA0"), V(m["Anna"]["Et\xC3\xA0"]), WriteMode::InsertOnly).code == StageCode::Ok);
        CHECK(a->commit().kind != CommitReport::Rejected);
        CHECK(same_as_model(*a, m));
    }
    // the longest value: stored, shrunk, grown again, shrunk to the inline part, deleted
    {
        std::string big(MAX_STRING, 'x');
        for (size_t i = 0; i < big.size(); ++i) big[i] = char('A' + (i * 11 + i / 7) % 26);
        for (const RVal& nv : {RS(big), RS(big.substr(0, 17)), RS(big), RS(big.substr(0, 16))}) {
            CHECK(a->stage_set(B("Anna"), B("memo"), V(nv), WriteMode::Upsert).code == StageCode::Ok);
            m["Anna"]["memo"] = nv;
            commit_ok();
            CHECK(same_as_model(*a, m));
        }
        CHECK(a->stage_delete(B("Anna"), B("memo")).code == StageCode::Ok);
        m["Anna"].erase("memo");
        commit_ok();
        CHECK(same_as_model(*a, m));
        CHECK(a->vacuum().kind == CommitReport::Committed);
        CHECK(smallest_size(a->stats()));                                         // and the network came down again
        CHECK(same_as_model(*a, m));
    }

    a.reset();
    auto b = reopen("updates.ndb");
    CHECK(b && same_as_model(*b, m));
}

static void test_transactions() {
    auto a = make("tx.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    load_example(*a, m);
    const uint64_t gen = a->generation();
    const std::vector<uint8_t> before = file_bytes(path_of("tx.ndb"));

    // staged changes are not visible to reads, and not on disk
    CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(99)), WriteMode::Upsert).code == StageCode::Ok);
    CHECK(a->stage_set(B("Luca"), B("Et\xC3\xA0"), V(RI(40)), WriteMode::Upsert).code == StageCode::Ok);
    CHECK(a->stage_drop(B("Anna")).code == StageCode::Ok);
    CHECK_EQ(a->staged_ops(), size_t(3));
    CHECK(same_as_model(*a, m));
    CHECK(file_bytes(path_of("tx.ndb")) == before);
    // statements inside the transaction see each other
    CHECK(a->stage_set(B("Luca"), B("Et\xC3\xA0"), V(RI(41)), WriteMode::InsertOnly).code == StageCode::Exists);
    CHECK(a->stage_drop(B("Anna")).code == StageCode::NoEntity);
    CHECK(a->stage_set(B("Anna"), B("Et\xC3\xA0"), V(RI(1)), WriteMode::UpdateOnly).code == StageCode::NoEntity);
    // rollback discards everything
    a->rollback();
    CHECK_EQ(a->staged_ops(), size_t(0));
    CHECK(a->commit().kind == CommitReport::NoChange);
    CHECK(same_as_model(*a, m));
    CHECK_EQ(a->generation(), gen);
    CHECK(file_bytes(path_of("tx.ndb")) == before);

    // a transaction whose net effect is nothing does not write
    CHECK(a->stage_create(B("Temp")).code == StageCode::Ok);
    CHECK(a->stage_set(B("Temp"), B("x"), V(RS(std::string(100, 'k'))), WriteMode::Upsert).code == StageCode::Ok);
    CHECK(a->stage_drop(B("Temp")).code == StageCode::Ok);
    CHECK(a->commit().kind == CommitReport::NoChange);
    CHECK_EQ(a->generation(), gen);
    CHECK(file_bytes(path_of("tx.ndb")) == before);
    CHECK(same_as_model(*a, m));

    // "Unchanged" is decided on cells, not on content (FORMAT.md 7 step 2): putting two
    // attributes back in the other order restores the content and swaps their slots.
    {
        CHECK(a->stage_set(B("Swap"), B("a0"), V(RI(0)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(a->stage_set(B("Swap"), B("a1"), V(RI(0)), WriteMode::Upsert).code == StageCode::Ok);
        m["Swap"]["a0"] = RI(0);
        m["Swap"]["a1"] = RI(0);
        CHECK(a->commit().kind == CommitReport::Committed);
        const uint64_t g1 = a->generation();
        const std::vector<uint8_t> image = file_bytes(path_of("tx.ndb"));
        for (const char* at : {"a0", "a1"}) CHECK(a->stage_delete(B("Swap"), B(at)).code == StageCode::Ok);
        for (const char* at : {"a0", "a1"}) CHECK(a->stage_set(B("Swap"), B(at), V(RI(0)), WriteMode::InsertOnly).code == StageCode::Ok);
        CHECK(a->commit().kind == CommitReport::NoChange);            // same order: every cell is as it was
        CHECK_EQ(a->generation(), g1);
        CHECK(file_bytes(path_of("tx.ndb")) == image);
        for (const char* at : {"a0", "a1"}) CHECK(a->stage_delete(B("Swap"), B(at)).code == StageCode::Ok);
        for (const char* at : {"a1", "a0"}) CHECK(a->stage_set(B("Swap"), B(at), V(RI(0)), WriteMode::InsertOnly).code == StageCode::Ok);
        const CommitReport swapped = a->commit();                      // the other order: same content, other cells
        CHECK(swapped.kind == CommitReport::Committed);
        CHECK_EQ(a->generation(), g1 + 1);
        CHECK(same_as_model(*a, m));
    }
    const uint64_t gen2 = a->generation();

    // many operations, one commit
    for (int i = 0; i < 40; ++i) {
        const std::string id = "p" + std::to_string(i);
        CHECK(a->stage_set(B(id), B("n"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        m[id]["n"] = RI(i);
    }
    CHECK(a->stage_drop(B("p7")).code == StageCode::Ok);
    m.erase("p7");
    CHECK(a->stage_delete(B("Marco"), B("Stipendio")).code == StageCode::Ok);
    m["Marco"].erase("Stipendio");
    const CommitReport r = a->commit();
    CHECK(r.kind == CommitReport::Committed);
    CHECK_EQ(a->generation(), gen2 + 1);
    std::string why;
    CHECK(same_as_model(*a, m, &why));
    if (!why.empty()) std::printf("  %s\n", why.c_str());
}

// Random operations against the reference model, with restarts and vacuums.
static void differential(const std::string& name, uint64_t seed, int commits, bool canonical) {
    Options opts;
    opts.canonical = canonical;
    auto a = make(name, opts);
    if (!a) { CHECK(false); return; }
    RModel m;
    std::mt19937_64 rng(seed);
    std::vector<std::string> ids, attrs;
    for (int i = 0; i < 40; ++i) {
        std::string id = "e" + std::to_string(i);
        if (i % 7 == 3) id += std::string(20 + i, '-') + "long";          // multi-chunk ids
        if (i % 9 == 4) id += " \xC3\xA8\xF0\x9F\x98\x80";               // non-ASCII, with a space
        ids.push_back(id);
    }
    // ids that end exactly at a chunk boundary (22, 23, 46, 47 bytes), and one that is a prefix of another
    for (size_t len : {size_t(22), size_t(23), size_t(46), size_t(47)}) ids.push_back("id" + std::string(len - 2, char('A' + len % 26)));
    ids.push_back("k");
    ids.push_back("ka");
    for (int i = 0; i < 10; ++i) {
        std::string at = "a" + std::to_string(i);
        if (i % 4 == 2) at += std::string(25 + i, '_');
        if (i % 5 == 3) at = "Et\xC3\xA0" + at;
        attrs.push_back(at);
    }
    for (size_t len : {size_t(22), size_t(23), size_t(46)}) attrs.push_back("at" + std::string(len - 2, char('a' + len % 26)));
    attrs.push_back("ab");                                    // ("k", "ab") and ("ka", "b") concatenate to the same bytes
    attrs.push_back("b");
    auto random_value = [&]() {
        switch (rng() % 9) {
            case 0: return RN();
            case 1: return RI(0);
            case 2: return RI((rng() & 1) ? INT64_MAX : INT64_MIN);
            case 3: return RS("");
            case 4: {                                          // short strings, and now and then one of many chunks
                std::string s(size_t(rng() % 8 == 0 ? 64 + rng() % 3000 : rng() % 400), 'x');
                for (char& c : s) c = char(' ' + rng() % 95);
                return RS(s);
            }
            case 5: return RS(std::string(size_t(15 + rng() % 4), char('a' + rng() % 26)));
            case 6: return RS("\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E " + std::to_string(rng() % 1000));
            default: return RI(int64_t(rng() % 2000001) - 1000000);
        }
    };
    int rebuilds = 0, restarts = 0, vacuums = 0;
    for (int c = 0; c < commits; ++c) {
        const int nops = 1 + int(rng() % 6);
        RModel staged = m;
        bool removed = false;                                 // a delete or drop was staged: directory slots may have moved
        // Scripted detours on something that exists, mixed into the random transaction: a fact
        // deleted and inserted again with its own value, an entity dropped and created again.
        if (c % 10 == 5) {
            for (const auto& e : staged) {
                if (e.second.empty()) continue;
                const std::string id = e.first, at = e.second.begin()->first;
                const RVal v = e.second.begin()->second;
                CHECK(a->stage_delete(B(id), B(at)).code == StageCode::Ok);
                CHECK(a->stage_set(B(id), B(at), V(v), WriteMode::InsertOnly).code == StageCode::Ok);
                removed = true;
                break;
            }
        }
        if (c % 10 == 7 && !staged.empty()) {
            const std::string id = staged.begin()->first;
            const RAttrs old = staged.begin()->second;
            CHECK(a->stage_drop(B(id)).code == StageCode::Ok);
            staged.erase(id);
            removed = true;
            if (old.empty()) {
                CHECK(a->stage_create(B(id)).code == StageCode::Ok);
                staged[id];
            } else {
                CHECK(a->stage_set(B(id), B(old.begin()->first), V(old.begin()->second), WriteMode::InsertOnly).code == StageCode::Ok);
                staged[id][old.begin()->first] = old.begin()->second;
            }
        }
        for (int o = 0; o < nops; ++o) {
            const std::string& id = ids[size_t(rng() % ids.size())];
            const std::string& at = attrs[size_t(rng() % attrs.size())];
            const unsigned kind = unsigned(rng() % 100);
            if (kind < 55) {                                            // upsert
                const RVal v = random_value();
                const StageResult sr = a->stage_set(B(id), B(at), V(v), WriteMode::Upsert);
                const bool had_e = staged.count(id) != 0, had_f = had_e && staged[id].count(at) != 0;
                if (had_f && staged[id][at] == v) CHECK(sr.code == StageCode::Unchanged);
                else {
                    CHECK(sr.code == StageCode::Ok);
                    CHECK_EQ(sr.entity_created, !had_e);
                    CHECK_EQ(sr.replaced, had_f);
                    staged[id][at] = v;
                }
            } else if (kind < 65) {                                     // insert only
                const RVal v = random_value();
                const StageResult sr = a->stage_set(B(id), B(at), V(v), WriteMode::InsertOnly);
                if (staged.count(id) && staged[id].count(at)) CHECK(sr.code == StageCode::Exists);
                else { CHECK(sr.code == StageCode::Ok); staged[id][at] = v; }
            } else if (kind < 72) {                                     // update only
                const RVal v = random_value();
                const StageResult sr = a->stage_set(B(id), B(at), V(v), WriteMode::UpdateOnly);
                if (!staged.count(id)) CHECK(sr.code == StageCode::NoEntity);
                else if (!staged[id].count(at)) CHECK(sr.code == StageCode::NoAttribute);
                else if (staged[id][at] == v) CHECK(sr.code == StageCode::Unchanged);
                else { CHECK(sr.code == StageCode::Ok); staged[id][at] = v; }
            } else if (kind < 88) {                                     // delete attribute
                const StageResult sr = a->stage_delete(B(id), B(at));
                if (!staged.count(id)) CHECK(sr.code == StageCode::NoEntity);
                else if (!staged[id].count(at)) CHECK(sr.code == StageCode::NoAttribute);
                else { CHECK(sr.code == StageCode::Ok); staged[id].erase(at); removed = true; }
            } else if (kind < 95) {                                     // drop entity
                const StageResult sr = a->stage_drop(B(id));
                if (!staged.count(id)) CHECK(sr.code == StageCode::NoEntity);
                else { CHECK(sr.code == StageCode::Ok); staged.erase(id); removed = true; }
            } else {                                                    // create empty entity
                const StageResult sr = a->stage_create(B(id));
                if (staged.count(id)) CHECK(sr.code == StageCode::Exists);
                else { CHECK(sr.code == StageCode::Ok); staged[id]; }
            }
        }
        // before the commit the archive still shows the previous state
        if (c % 10 == 0) CHECK(same_as_model(*a, m));
        if (rng() % 12 == 0) {                                          // sometimes abandon the transaction
            a->rollback();
        } else {
            const CommitReport r = a->commit();
            // FORMAT.md 7 step 2 compares cells, not content. Different content is always a commit.
            // Equal content is "unchanged" for certain only if nothing was removed on the way: a
            // fact deleted and inserted again can come back in another slot, which is a real commit.
            if (!(staged == m)) CHECK(r.kind == CommitReport::Committed);
            else if (!removed) CHECK(r.kind == CommitReport::NoChange);
            else CHECK(r.kind == CommitReport::NoChange || r.kind == CommitReport::Committed);
            if (r.kind == CommitReport::Committed) {
                m = staged;
                rebuilds += r.rebuilt ? 1 : 0;
                if (canonical) {                                             // --canonical: every commit is a rebuild in a new epoch
                    CHECK(r.rebuilt);
                    CHECK_EQ(a->epoch(), a->generation());
                }
            }
        }
        std::string why;
        const bool ok = same_as_model(*a, m, &why);
        CHECK(ok);
        if (!ok) { std::printf("  commit %d: %s\n", c, why.c_str()); return; }
        if (c % 16 == 0) {
            const Stats ss = a->stats();
            CHECK(ss.load <= 0.5);                                       // never above the declared load
            CHECK_EQ(fillers_stored(*a), size_t(ss.fillers));            // the fillers of the superposition floor are really stored
            CHECK(ss.epoch >= 1 && ss.epoch <= ss.generation);
        }
        if (c % 10 == 9) {
            // selection and aggregation, compared with values computed from the reference model
            Session q(*a, SessionOptions());
            const std::string& qa = attrs[size_t(c / 10) % attrs.size()];
            const int64_t bound = int64_t(c % 7) * 100000 - 300000;
            uint64_t selected = 0, used = 0;
            I128 sum;
            for (const auto& e : m) {
                const auto it = e.second.find(qa);
                if (it == e.second.end() || it->second.type != T_INT) continue;
                sum.add(it->second.i);
                ++used;
                if (it->second.i > bound) ++selected;
            }
            SecBytes quoted_attr, sum_text;
            append_quoted(quoted_attr, reinterpret_cast<const uint8_t*>(qa.data()), qa.size(), false);
            append_i128(sum_text, sum);
            CHECK_HAS(run(q, "COUNT WHERE " + S(quoted_attr) + " > " + std::to_string(bound)),
                      "OK COUNT = " + std::to_string(selected) + " (of " + std::to_string(m.size()) + " entit");
            CHECK_HAS(run(q, "SUM " + S(quoted_attr)),
                      "OK SUM(" + S(quoted_attr) + ") = " + S(sum_text) + (sum.fits_i64() ? "" : " (exact; exceeds the 64-bit range)") +
                          " over " + std::to_string(used) + " integer value");
        }
        if (rng() % 25 == 0) {
            CHECK(a->vacuum().kind == CommitReport::Committed);
            ++vacuums;
            CHECK(same_as_model(*a, m));
        }
        if (rng() % 20 == 0) {                                          // close and reopen
            a.reset();
            a = reopen(name, opts);
            ++restarts;
            if (!a) { CHECK(false); return; }
            CHECK(same_as_model(*a, m));
        }
    }
    const Stats st = a->stats();
    std::printf("  %s: %d commits, %d rebuilds, %d vacuums, %d restarts; now %u entities, %llu cells, %llu rows, generation %llu\n",
                name.c_str(), commits, rebuilds, vacuums, restarts, st.root.n_entities,
                static_cast<unsigned long long>(st.root.n_cells), static_cast<unsigned long long>(st.shape.rows()),
                static_cast<unsigned long long>(st.generation));
}

static int differential_rounds() { return g_long ? 1500 : (g_smoke ? 30 : 250); }
static void test_differential_1() { differential("diff_incremental.ndb", g_seed + 100, differential_rounds(), false); }
static void test_differential_2() { differential("diff_incremental2.ndb", g_seed + 300, differential_rounds(), false); }
static void test_differential_canonical() { differential("diff_canonical.ndb", g_seed + 200, differential_rounds() / 2, true); }
static void test_differential_fresh() {
    // once with a seed that is new on every run (printed, so that a failure can be repeated)
    const uint64_t clock_seed = g_clock_seed ? g_clock_seed : ((uint64_t(std::random_device{}()) << 32) ^ uint64_t(std::random_device{}()));
    std::printf("  run with a fresh seed: repeat it with --clock-seed %llu\n", static_cast<unsigned long long>(clock_seed));
    differential("diff_fresh_seed.ndb", clock_seed, differential_rounds() / 2, false);
}

// Arms one fault point, runs `change`, and checks that the commit is rejected for the
// stated reason and that nothing at all is left of the attempt.
static void expect_clean_reject(Archive& a, const RModel& m, const std::string& path, const char* point, const char* reason_part,
                                const std::function<CommitReport()>& change) {
    const std::vector<uint8_t> before = file_bytes(path);
    const uint64_t gen = a.generation();
    testhook::arm(point);
    const CommitReport r = change();
    testhook::arm("");
    CHECK(r.kind == CommitReport::Rejected);
    if (r.kind != CommitReport::Rejected) std::printf("  fault point %s: the commit was not rejected\n", point);
    CHECK_HAS(r.reason, reason_part);
    CHECK(!r.session_ended);
    CHECK_EQ(a.generation(), gen);
    CHECK_EQ(a.staged_ops(), size_t(0));
    CHECK(file_bytes(path) == before);                 // the archive file is byte-identical
    CHECK(!fs::exists(path + ".tmp"));                 // no debris
    CHECK(!a.failed());
    CHECK(same_as_model(a, m));                        // memory state unchanged and consistent
}

static void test_failures_keep_state() {
    auto a = make("faults.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    load_example(*a, m);
    const std::string path = path_of("faults.ndb");

    struct Point { const char* name; const char* reason; };
    const Point points[] = {
        {"train_fail", "training failed"},
        {"verify_fail", "verification failed"},
        {"save_create", "cannot create temporary file"},
        {"save_write", "writing the temporary file failed"},
        {"flush_fail", "writing the temporary file failed"},
        {"readback_fail", "does not read back as written"},
        {"readback_mac_fail", "does not read back as written"},
        {"rename_fail", "cannot replace the archive file"},
        // damage that only the checks of FORMAT.md 7 step 5 can catch: nothing else rejects here
        {"corrupt_candidate", "a cell does not read back"},
        {"corrupt_intent", "differs from the intended one"},
        {"duplicate_digest", "share one address digest"},
    };
    // Each point under four kinds of commit: an incremental one, one that removes cells, a
    // rebuild from zero, and a change of passphrase.
    const SecBytes np = SB("another passphrase");
    for (const Point& pt : points) {
        expect_clean_reject(*a, m, path, pt.name, pt.reason, [&]() {
            CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(77)), WriteMode::Upsert).code == StageCode::Ok);
            CHECK(a->stage_set(B("Zoe"), B("Et\xC3\xA0"), V(RI(5)), WriteMode::Upsert).code == StageCode::Ok);
            return a->commit();
        });
        expect_clean_reject(*a, m, path, pt.name, pt.reason, [&]() {
            CHECK(a->stage_delete(B("Marco"), B("Citt\xC3\xA0")).code == StageCode::Ok);
            CHECK(a->stage_drop(B("Anna")).code == StageCode::Ok);
            return a->commit();
        });
        expect_clean_reject(*a, m, path, pt.name, pt.reason, [&]() { return a->vacuum(); });
        expect_clean_reject(*a, m, path, pt.name, pt.reason, [&]() { return a->rekey(np, 10); });
    }
    // the same change goes through once nothing fails
    CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(77)), WriteMode::Upsert).code == StageCode::Ok);
    m["Marco"]["Et\xC3\xA0"] = RI(77);
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(same_as_model(*a, m));

    // if only the incremental attempt fails, the fallback rebuild still commits correctly
    testhook::arm("train_fail_incremental");
    CHECK(a->stage_set(B("Zoe"), B("Et\xC3\xA0"), V(RI(5)), WriteMode::Upsert).code == StageCode::Ok);
    m["Zoe"]["Et\xC3\xA0"] = RI(5);
    CommitReport r = a->commit();
    testhook::arm("");
    CHECK(r.kind == CommitReport::Committed && r.rebuilt);
    CHECK(same_as_model(*a, m));

    // FORMAT.md 7 step 4: a rebuild that does not converge at the smallest size is retried
    // one size up ...
    CHECK(a->vacuum().kind == CommitReport::Committed);
    const uint32_t rho_small = a->shape().rho;
    testhook::arm("train_fail_first_size");
    r = a->vacuum();
    testhook::arm("");
    CHECK(r.kind == CommitReport::Committed && r.rebuilt);
    CHECK_EQ(a->shape().rho, rho_small + 1);
    CHECK(same_as_model(*a, m));
    // ... and is rejected when no larger size is allowed
    a.reset();
    {
        Options tight;
        tight.rho_max = rho_small;
        auto t = reopen("faults.ndb", tight);
        if (!t) { CHECK(false); return; }
        expect_clean_reject(*t, m, path, "train_fail_first_size", "did not converge at the largest allowed network size",
                            [&]() { return t->vacuum(); });
        CHECK(t->vacuum().kind == CommitReport::Committed);       // without the fault: back to the smallest size
        CHECK_EQ(t->shape().rho, rho_small);
        CHECK(same_as_model(*t, m));
    }
    a = reopen("faults.ndb");
    if (!a) { CHECK(false); return; }

    // A replace that reports an error although the new file is in place, and a rename whose
    // directory entry could not be flushed: the commit stands and says what is not confirmed.
    int next_age = 80;
    for (const char* point : {"replace_reports_failure", "dirsync_fail"}) {
        testhook::arm(point);
        CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(next_age)), WriteMode::Upsert).code == StageCode::Ok);
        r = a->commit();
        testhook::arm("");
        m["Marco"]["Et\xC3\xA0"] = RI(next_age);
        ++next_age;
        CHECK(r.kind == CommitReport::Committed);
        CHECK_HAS(r.note, "durability not confirmed");
        CHECK(!fs::exists(path + ".tmp"));
        CHECK(!a->failed());
        CHECK(same_as_model(*a, m));
    }
    a.reset();
    {
        auto b = reopen("faults.ndb");
        CHECK(b && same_as_model(*b, m));
        OpenStatus st = OpenStatus::Ok;
        CHECK(reopen("faults.ndb", Options(), &st, &np) == nullptr);   // every rekey was rejected: the new passphrase opens nothing
    }

    // The two cases in which the commit stands although something is not confirmed, under the
    // same four kinds of commit, each on an archive of its own.
    for (const char* point : {"replace_reports_failure", "dirsync_fail"}) {
        for (int kind = 0; kind < 4; ++kind) {
            auto s = make("stands.ndb");
            if (!s) { CHECK(false); return; }
            RModel sm;
            load_example(*s, sm);
            const uint64_t gen = s->generation();
            if (kind == 0) {
                CHECK(s->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(77)), WriteMode::Upsert).code == StageCode::Ok);
                sm["Marco"]["Et\xC3\xA0"] = RI(77);
            } else if (kind == 1) {
                CHECK(s->stage_drop(B("Anna")).code == StageCode::Ok);
                sm.erase("Anna");
            }
            testhook::arm(point);
            const CommitReport rs = kind < 2 ? s->commit() : (kind == 2 ? s->vacuum() : s->rekey(np, 10));
            testhook::arm("");
            CHECK(rs.kind == CommitReport::Committed);
            CHECK_HAS(rs.note, "durability not confirmed");
            CHECK_EQ(s->generation(), gen + 1);
            CHECK(s->last_commit_unconfirmed());
            testhook::arm("rename_fail");
            CHECK(s->vacuum().kind == CommitReport::Rejected && s->last_commit_unconfirmed());
            testhook::arm("");
            CHECK(!fs::exists(path_of("stands.ndb") + ".tmp"));
            CHECK(!s->failed() && same_as_model(*s, sm));
            s.reset();
            OpenStatus sst = OpenStatus::Ok;
            auto again = reopen("stands.ndb", Options(), &sst, kind == 3 ? &np : nullptr);
            CHECK(again && again->generation() == gen + 1 && same_as_model(*again, sm));
            if (again) CHECK(again->vacuum().kind == CommitReport::Committed && !again->last_commit_unconfirmed());
        }
    }

    // A filler that opens as a cell: refused under the same four kinds of commit. The archive
    // is small enough for every one of them to need fillers.
    {
        auto t = make("faults_tiny.ndb");
        if (!t) { CHECK(false); return; }
        RModel tm;
        CHECK(t->stage_set(B("a"), B("b"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(t->stage_set(B("a"), B("c"), V(RI(2)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(t->commit().kind == CommitReport::Committed);
        tm["a"]["b"] = RI(1);
        tm["a"]["c"] = RI(2);
        const std::string tp = path_of("faults_tiny.ndb");
        const char* const why = "a filler opens as a cell";
        expect_clean_reject(*t, tm, tp, "filler_opens", why, [&]() {          // nothing removed: every filler was already held
            CHECK(t->stage_set(B("a"), B("b"), V(RI(3)), WriteMode::Upsert).code == StageCode::Ok);
            return t->commit();
        });
        expect_clean_reject(*t, tm, tp, "filler_opens", why, [&]() { return t->vacuum(); });
        expect_clean_reject(*t, tm, tp, "filler_opens", why, [&]() { return t->rekey(np, 10); });
        expect_clean_reject(*t, tm, tp, "filler_opens", why, [&]() {          // fewer cells: new fillers are needed
            CHECK(t->stage_delete(B("a"), B("c")).code == StageCode::Ok);
            return t->commit();
        });
        CHECK(t->stage_delete(B("a"), B("c")).code == StageCode::Ok);
        tm["a"].erase("c");
        CHECK(t->commit().kind == CommitReport::Committed && same_as_model(*t, tm));
    }

    // A removed cell that is still stored must be noticed by the verification: the fault
    // trains the removed cells back in instead of overwriting them.
    {
        auto big = make("faults_big.ndb");
        if (!big) { CHECK(false); return; }
        RModel bm;
        for (int i = 0; i < 120; ++i) {
            const std::string id = "t" + std::to_string(i);
            CHECK(big->stage_set(B(id), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
            bm[id]["v"] = RI(i);
        }
        CHECK(big->commit().kind == CommitReport::Committed);
        expect_clean_reject(*big, bm, path_of("faults_big.ndb"), "keep_removed_cell", "a removed cell still opens", [&]() {
            CHECK(big->stage_drop(B("t7")).code == StageCode::Ok);
            return big->commit();
        });
        CHECK(big->stage_drop(B("t7")).code == StageCode::Ok);         // and without the fault the removal is acquired
        bm.erase("t7");
        r = big->commit();
        CHECK(r.kind == CommitReport::Committed && !r.rebuilt && r.scrubbed == 4);
        CHECK(same_as_model(*big, bm));
    }
}

static void test_capacity() {
    Options opts;
    opts.rho_max = 3;                                      // 256 rows: at most 128 cells
    auto a = make("capacity.ndb", opts);
    if (!a) { CHECK(false); return; }
    RModel m;
    int accepted = 0;
    bool rejected = false;
    std::string reason;
    for (int i = 0; i < 200 && !rejected; ++i) {
        const std::string id = "c" + std::to_string(i);
        CHECK(a->stage_set(B(id), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        const CommitReport r = a->commit();
        if (r.kind == CommitReport::Committed) { m[id]["v"] = RI(i); ++accepted; }
        else { CHECK(r.kind == CommitReport::Rejected); rejected = true; reason = r.reason; }
        std::string why;
        const bool ok = same_as_model(*a, m, &why);
        CHECK(ok);
        if (!ok) { std::printf("  %s\n", why.c_str()); return; }
    }
    CHECK(rejected);
    CHECK_HAS(reason, "capacity exhausted");
    CHECK(a->root().n_cells <= 128);
    std::printf("  rho_max=3 (128 cells): %d single-attribute entities accepted, then: %s\n", accepted, reason.c_str());
    // exactly at the limit: 125 cells are held; an entity whose 23-byte id takes two directory
    // chunks makes it 128, which is accepted; nothing more is
    CHECK_EQ(a->root().n_cells, uint64_t(125));
    {
        const std::string id23(23, 'L');
        CHECK(a->stage_create(B(id23)).code == StageCode::Ok);
        CHECK(a->commit().kind == CommitReport::Committed);
        m[id23];
        CHECK_EQ(a->root().n_cells, uint64_t(128));
        CHECK(a->stage_create(B("one too many")).code == StageCode::Ok);
        const CommitReport full = a->commit();
        CHECK(full.kind == CommitReport::Rejected);
        CHECK_HAS(full.reason, "capacity exhausted: 130 cells needed, at most 128 allowed");
        CHECK(same_as_model(*a, m));
        CHECK(a->stage_drop(B(id23)).code == StageCode::Ok);
        m.erase(id23);
        CHECK(a->commit().kind == CommitReport::Committed);
    }
    // still fully usable: reads, updates in place, and room again after deletions
    CHECK(a->stage_set(B("c0"), B("v"), V(RI(-1)), WriteMode::UpdateOnly).code == StageCode::Ok);
    m["c0"]["v"] = RI(-1);
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(a->stage_drop(B("c1")).code == StageCode::Ok);
    m.erase("c1");
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(a->stage_set(B("again"), B("v"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
    m["again"]["v"] = RI(1);
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(same_as_model(*a, m));
    // a value that could never fit is rejected, not truncated
    CHECK(a->stage_set(B("big"), B("v"), V(RS(std::string(5000, 'x'))), WriteMode::Upsert).code == StageCode::Ok);
    CHECK(a->commit().kind == CommitReport::Rejected);
    CHECK(same_as_model(*a, m));
    a.reset();
    auto b = reopen("capacity.ndb", opts);
    CHECK(b && same_as_model(*b, m));
}

static void test_growth() {
    auto a = make("growth.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    const uint32_t rho0 = a->shape().rho;
    const int n = g_long ? 6000 : (g_smoke ? 150 : 1200);
    for (int i = 0; i < n; ++i) {
        const std::string id = "g" + std::to_string(i);
        for (const char* at : {"a", "b", "c"}) {
            const RVal v = (i % 3 == 0) ? RS(id + ":" + at + std::string(size_t(i % 60), '.')) : RI(int64_t(i) * 1000 + at[0]);
            CHECK(a->stage_set(B(id), B(at), V(v), WriteMode::Upsert).code == StageCode::Ok);
            m[id][at] = v;
        }
        if (i % 97 == 96) CHECK(a->commit().kind == CommitReport::Committed);
    }
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(a->shape().rho > rho0);
    std::string why;
    CHECK(same_as_model(*a, m, &why));
    if (!why.empty()) std::printf("  %s\n", why.c_str());
    const Stats st = a->stats();
    CHECK(st.load <= 0.5);
    std::printf("  grew from %u to %llu rows; %llu cells, load %.3f, max |w| %d\n", unsigned(32u << rho0),
                static_cast<unsigned long long>(st.shape.rows()), static_cast<unsigned long long>(st.root.n_cells),
                st.load, st.max_abs_weight);
    a.reset();
    auto b = reopen("growth.ndb");
    CHECK(b && same_as_model(*b, m));
}

static void test_file_protection() {
    RModel m;
    {
        auto a = make("protect.ndb");
        if (!a) { CHECK(false); return; }
        load_example(*a, m);
    }
    const std::string path = path_of("protect.ndb");
    const std::vector<uint8_t> good = file_bytes(path);
    CHECK(good.size() == 128 + 64 * 64 + 32);
    auto u32_at = [](const std::vector<uint8_t>& b, size_t o) {
        return uint32_t(b[o]) | (uint32_t(b[o + 1]) << 8) | (uint32_t(b[o + 2]) << 16) | (uint32_t(b[o + 3]) << 24);
    };
    auto u64_at = [&](const std::vector<uint8_t>& b, size_t o) { return uint64_t(u32_at(b, o)) | (uint64_t(u32_at(b, o + 4)) << 32); };

    OpenStatus st = OpenStatus::Ok;
    // wrong passphrase is told apart from damage
    {
        const SecBytes wrong = SB("correct horse battery stapler");
        auto a = reopen("protect.ndb", Options(), &st, &wrong);
        CHECK(!a && st == OpenStatus::WrongPassphrase);
        const SecBytes empty;
        a = reopen("protect.ndb", Options(), &st, &empty);
        CHECK(!a && st == OpenStatus::WrongPassphrase);
    }

    // What FORMAT.md 8 says a damaged file must be reported as, worked out here from the bytes
    // alone: the header fields in their order of checking and the length (not an archive, or
    // damaged), then what the passphrase depends on (wrong passphrase), then everything the
    // authentication code covers (corrupted).
    auto expected_status = [&](const std::vector<uint8_t>& b) {
        if (b.size() < 160) return OpenStatus::BadFormat;
        if (std::memcmp(b.data(), "NDBWGT02", 8) != 0) return OpenStatus::BadFormat;
        if (u32_at(b, 8) != 128 || u32_at(b, 12) != 32) return OpenStatus::BadFormat;
        const uint32_t rho = u32_at(b, 16);
        if (rho < 1 || rho > 15) return OpenStatus::BadFormat;
        if (u32_at(b, 20) != 32 || u32_at(b, 24) != 16 || u32_at(b, 28) != 128) return OpenStatus::BadFormat;
        const uint32_t logn = u32_at(b, 32);
        if (logn < 10 || logn > 18 || u32_at(b, 36) != 8 || u32_at(b, 40) != 1 || u32_at(b, 44) != 0) return OpenStatus::BadFormat;
        const uint64_t generation = u64_at(b, 48), epoch = u64_at(b, 96);
        if (epoch < 1 || epoch > generation) return OpenStatus::BadFormat;
        for (size_t i = 104; i < 128; ++i) {
            if (b[i] != 0) return OpenStatus::BadFormat;
        }
        if (uint64_t(b.size()) != 128 + (uint64_t(32) << rho) * 64 + 32) return OpenStatus::BadFormat;
        if (logn != u32_at(good, 32) || !std::equal(b.begin() + 56, b.begin() + 96, good.begin() + 56)) return OpenStatus::WrongPassphrase;
        return OpenStatus::Corrupt;
    };
    // every single-bit change in a sample of positions is detected, and reported as what it is
    std::mt19937_64 rng(g_seed + 5);
    int undetected = 0, tried = 0, misreported = 0, n_format = 0, n_pass = 0, n_corrupt = 0;
    std::vector<size_t> positions = {0, 7, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 55, 56, 87, 88, 95, 96, 127,
                                     128, 129, good.size() - 33, good.size() - 32, good.size() - 1};
    for (size_t p = 0; p < 128; ++p) positions.push_back(p);                       // every header byte, one random bit each
    for (int i = 0; i < 60; ++i) positions.push_back(size_t(rng() % good.size()));
    for (size_t pos : positions) {
        std::vector<uint8_t> bad = good;
        bad[pos] ^= uint8_t(1u << (rng() % 8));
        write_bytes(path, bad);
        auto a = reopen("protect.ndb", Options(), &st);
        ++tried;
        if (a) { ++undetected; continue; }
        const OpenStatus want = expected_status(bad);
        if (st != want) {
            ++misreported;
            std::printf("  byte %zu changed: reported as %d, FORMAT.md 8 says %d\n", pos, int(st), int(want));
        }
        n_format += st == OpenStatus::BadFormat;
        n_pass += st == OpenStatus::WrongPassphrase;
        n_corrupt += st == OpenStatus::Corrupt;
    }
    CHECK_EQ(undetected, 0);
    CHECK_EQ(misreported, 0);
    CHECK(n_format > 0 && n_pass > 0 && n_corrupt > 0);
    std::printf("  %d single-bit modifications of the file: %d opened; reported as not-an-archive %d, wrong passphrase %d, corrupted %d "
                "(each as FORMAT.md 8 prescribes for the changed field)\n", tried, undetected, n_format, n_pass, n_corrupt);
    // truncation, extension, emptiness: the length does not fit the header
    for (size_t len : {size_t(0), size_t(10), size_t(159), good.size() - 1, good.size() - 300}) {
        write_bytes(path, std::vector<uint8_t>(good.begin(), good.begin() + std::ptrdiff_t(len)));
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(!a && st == OpenStatus::BadFormat);
    }
    {
        std::vector<uint8_t> longer = good;
        longer.push_back(0);
        write_bytes(path, longer);
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(!a && st == OpenStatus::BadFormat);
    }
    // swapping two weight rows keeps every byte value but is still detected
    {
        std::vector<uint8_t> swapped = good;
        for (size_t i = 0; i < 64; ++i) std::swap(swapped[128 + i], swapped[128 + 64 * 5 + i]);
        if (swapped != good) {
            write_bytes(path, swapped);
            auto a = reopen("protect.ndb", Options(), &st);
            CHECK(!a && st == OpenStatus::Corrupt);
        }
    }
    // an archive of the previous format is named as such, and is not taken for damage
    {
        std::vector<uint8_t> v1 = good;
        v1[7] = '1';
        write_bytes(path, v1);
        std::string err;
        auto a = Archive::open(path, PASS(), Options(), &st, &err);
        CHECK(!a && st == OpenStatus::BadFormat);
        CHECK_HAS(err, "format v1");
    }
    // a weight outside [-32767, 32767] is refused even under a correct authentication code
    // (recomputed here with the file key, as someone who knows the passphrase could)
    {
        write_bytes(path, good);
        Keys k;
        {
            auto a = reopen("protect.ndb", Options(), &st);
            if (!a) { CHECK(false); return; }
            k = a->keys();
        }
        std::vector<uint8_t> forged = good;
        forged[128 + 4] = 0x00;                                // the third weight becomes -32768
        forged[128 + 5] = 0x80;
        HmacKey::Stream ms = k.file.stream();
        ms.update(forged.data(), forged.size() - 32);
        ms.final(forged.data() + forged.size() - 32);
        write_bytes(path, forged);
        std::string err;
        auto a = Archive::open(path, PASS(), Options(), &st, &err);
        CHECK(!a && st == OpenStatus::Corrupt);
        CHECK_HAS(err, "out of range");
    }
    // the intact file still opens and is correct
    write_bytes(path, good);
    {
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(a && st == OpenStatus::Ok && same_as_model(*a, m));
        // while it is open, a second open is refused, and said to be in use
        OpenStatus st2 = OpenStatus::Ok;
        auto second = reopen("protect.ndb", Options(), &st2);
        CHECK(!second && st2 == OpenStatus::Busy);
    }
    // a leftover temporary file from an interrupted commit is discarded and reported ...
    for (size_t cut : {size_t(0), size_t(5), size_t(128), size_t(1000), good.size() - 1}) {
        write_bytes(path + ".tmp", std::vector<uint8_t>(good.begin(), good.begin() + std::ptrdiff_t(cut)));
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(a && st == OpenStatus::Ok && same_as_model(*a, m));
        CHECK(a && !a->open_note().empty());
        CHECK(!fs::exists(path + ".tmp"));
    }
    {   // ... and so is a complete image of the next generation: a commit that died just before its rename
        std::vector<uint8_t> next = good;
        next[48] = uint8_t(next[48] + 1);
        write_bytes(path + ".tmp", next);
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(a && st == OpenStatus::Ok && same_as_model(*a, m));
        CHECK(a && !a->open_note().empty());
        CHECK(!fs::exists(path + ".tmp"));
    }
    // ... but anything else of that name is never deleted, and blocks the open
    {
        std::vector<std::vector<uint8_t>> foreign;
        foreign.push_back(std::vector<uint8_t>(1000, 0xAB));                               // junk
        foreign.push_back(std::vector<uint8_t>(good.size(), 0x00));                        // the right length, all zeros
        foreign.push_back(good);                                                           // a complete copy of the archive itself
        { std::vector<uint8_t> v = good; v.push_back(0); foreign.push_back(v); }           // longer than its own header says
        { std::vector<uint8_t> v = good; v[48] = uint8_t(v[48] + 2); foreign.push_back(v); }   // two generations ahead
        { std::vector<uint8_t> v = good; v[48] = uint8_t(v[48] - 1); foreign.push_back(v); }   // an older generation
        for (const std::vector<uint8_t>& f : foreign) {
            write_bytes(path + ".tmp", f);
            auto a = reopen("protect.ndb", Options(), &st);
            CHECK(!a && st == OpenStatus::Blocked);
            CHECK(file_bytes(path + ".tmp") == f);
            fs::remove(path + ".tmp");
        }
        std::error_code ec;
        fs::create_directory(path + ".tmp", ec);                                           // a directory of that name
        {
            auto a = reopen("protect.ndb", Options(), &st);
            CHECK(!a && st == OpenStatus::Blocked);
            CHECK(fs::is_directory(path + ".tmp"));
        }
        fs::remove(path + ".tmp", ec);
#ifndef _WIN32
        fs::create_symlink(path_of("nowhere"), path + ".tmp", ec);                         // a dangling link of that name
        {
            auto a = reopen("protect.ndb", Options(), &st);
            CHECK(!a && st == OpenStatus::Blocked);
            CHECK(fs::is_symlink(path + ".tmp"));
        }
        fs::remove(path + ".tmp", ec);
#endif
    }
    // a non-empty file with the name of the lock file is not ours either: in the way, not "in use"
    write_bytes(path + ".lock", std::vector<uint8_t>(3, 0x01));
    {
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(!a && st == OpenStatus::Blocked);
        CHECK(file_bytes(path + ".lock").size() == 3);
    }
    fs::remove(path + ".lock");
#ifndef _WIN32
    {   // nor is a link of that name followed: nothing is created or locked through it
        std::error_code ec;
        fs::remove(path_of("elsewhere.lock"), ec);
        fs::create_symlink(path_of("elsewhere.lock"), path + ".lock", ec);
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(!a && st == OpenStatus::Blocked);
        CHECK(!fs::exists(path_of("elsewhere.lock")));
        fs::remove(path + ".lock", ec);
    }
    {   // an archive is opened by its own path, not through a link: the side files are named
        // after the path and a commit would replace the link instead of the file behind it
        std::error_code ec;
        const std::string link = path_of("link.ndb");
        remove_archive(link);
        fs::create_symlink(path, link, ec);
        CHECK(!ec);
        std::string err;
        auto a = Archive::open(link, PASS(), Options(), &st, &err);
        CHECK(!a && st == OpenStatus::BadFormat);
        CHECK_HAS(err, "symbolic link");
        CHECK(!fs::exists(link + ".lock"));
        CreateParams cp;
        cp.kdf_logN = 10;
        CHECK(Archive::create(link, PASS(), cp, Options(), &err) == nullptr);
        CHECK(fs::is_symlink(link) && file_bytes(path) == good);
        fs::remove(link, ec);
    }
#endif
    {
        auto a = reopen("protect.ndb", Options(), &st);
        CHECK(a && st == OpenStatus::Ok && same_as_model(*a, m));
    }
    // a file that is not an archive is refused before anything is created next to it
    {
        const std::string notes = path_of("notes.txt");
        remove_archive(notes);
        const std::vector<uint8_t> text(500, uint8_t('n'));
        write_bytes(notes, text);
        std::string err;
        auto a = Archive::open(notes, PASS(), Options(), &st, &err);
        CHECK(!a && st == OpenStatus::BadFormat);
        CHECK(!fs::exists(notes + ".lock"));
        CreateParams cp;
        cp.kdf_logN = 10;
        CHECK(Archive::create(notes, PASS(), cp, Options(), &err) == nullptr);
        CHECK(!fs::exists(notes + ".lock") && !fs::exists(notes + ".tmp"));
        CHECK(file_bytes(notes) == text);
        a = Archive::open(path_of("no_such_file.ndb"), PASS(), Options(), &st, &err);
        CHECK(!a && st == OpenStatus::NotFound);
        CHECK(!fs::exists(path_of("no_such_file.ndb") + ".lock"));
    }
    CHECK(Archive::create(path, PASS(), CreateParams(), Options(), nullptr) == nullptr);   // never overwrites
    CHECK(file_bytes(path) == good);
}

static void test_canonical_weights() {
    // Same content reached through different histories, same keys: after VACUUM the
    // weights must be bit-identical (nothing about the history survives).
    {
        auto a = make("canon_a.ndb");
        if (!a) { CHECK(false); return; }
    }
    std::error_code ec;
    remove_archive(path_of("canon_b.ndb"));
    fs::copy_file(path_of("canon_a.ndb"), path_of("canon_b.ndb"), ec);
    CHECK(!ec);
    auto a = reopen("canon_a.ndb");
    auto b = reopen("canon_b.ndb");
    if (!a || !b) { CHECK(false); return; }
    RModel m;
    const int n = 60;
    for (int i = 0; i < n; ++i) {
        const std::string id = "h" + std::to_string(i);
        m[id]["x"] = (i % 2) ? RI(i * 3) : RS("v" + std::to_string(i) + std::string(size_t(i), '~'));
        m[id]["y"] = RI(1000 + i);
        m[id]["z"] = RS("z" + std::to_string(i));
    }
    auto set = [&](Archive& ar, const std::string& id, const std::string& at, const RVal& v, WriteMode mode) {
        CHECK(ar.stage_set(B(id), B(at), V(v), mode).code == StageCode::Ok);
    };
    // history A: straightforward, one transaction, attributes in the order x, y, z
    for (const auto& e : m) {
        for (const char* at : {"x", "y", "z"}) set(*a, e.first, at, e.second.at(at), WriteMode::Upsert);
    }
    CHECK(a->commit().kind == CommitReport::Committed);
    // history B: entities in reverse order, attributes in the order z, y, x, one commit per
    // entity, with detours that are undone later
    for (auto it = m.rbegin(); it != m.rend(); ++it) {
        set(*b, it->first, "z", it->second.at("z"), WriteMode::Upsert);
        set(*b, it->first, "y", RI(-1), WriteMode::Upsert);
        set(*b, it->first, "x", RS("temporary value that will be replaced"), WriteMode::Upsert);
        set(*b, it->first, "junk", RI(7), WriteMode::Upsert);
        CHECK(b->commit().kind == CommitReport::Committed);
    }
    set(*b, "doomed", "x", RS("secret that must leave no trace"), WriteMode::Upsert);
    CHECK(b->commit().kind == CommitReport::Committed);
    // a detour through a larger network: the size must come down again
    for (int i = 0; i < 300; ++i) set(*b, "extra" + std::to_string(i), "x", RI(i), WriteMode::Upsert);
    CHECK(b->commit().kind == CommitReport::Committed);
    const uint32_t rho_peak = b->shape().rho;
    for (const auto& e : m) {
        set(*b, e.first, "x", e.second.at("x"), WriteMode::Upsert);
        CHECK(b->stage_delete(B(e.first), B("junk")).code == StageCode::Ok);
        CHECK(b->stage_delete(B(e.first), B("y")).code == StageCode::Ok);          // deleted and put back: it changes slot
        set(*b, e.first, "y", e.second.at("y"), WriteMode::InsertOnly);
    }
    for (int i = 0; i < 300; ++i) CHECK(b->stage_drop(B("extra" + std::to_string(i))).code == StageCode::Ok);
    CHECK(b->stage_drop(B("doomed")).code == StageCode::Ok);
    CHECK(b->commit().kind == CommitReport::Committed);
    CHECK(same_as_model(*a, m));
    CHECK(same_as_model(*b, m));
    // A rebuild starts a new key epoch equal to its generation. Bring both archives to the
    // same generation, then rebuild both: same content, same keys, same epoch.
    while (a->generation() < b->generation()) CHECK(a->vacuum().kind == CommitReport::Committed);
    while (b->generation() < a->generation()) CHECK(b->vacuum().kind == CommitReport::Committed);
    CHECK(a->vacuum().kind == CommitReport::Committed);
    CHECK(b->vacuum().kind == CommitReport::Committed);
    CHECK_EQ(a->generation(), b->generation());
    CHECK_EQ(a->epoch(), a->generation());
    CHECK(a->shape() == b->shape());
    CHECK(a->weights().bytes() == b->weights().bytes() &&
          std::memcmp(a->weights().data(), b->weights().data(), a->weights().bytes()) == 0);
    CHECK(file_bytes(path_of("canon_a.ndb")) == file_bytes(path_of("canon_b.ndb")));   // the whole file, byte for byte
    CHECK(same_as_model(*a, m));
    CHECK(same_as_model(*b, m));
    // a rebuild chooses the smallest network that holds the content, whatever the size was before
    CHECK(smallest_size(a->stats()));
    CHECK(smallest_size(b->stats()));
    CHECK(b->shape().rho < rho_peak);

    // The order of the canonical layout, checked without the code that produces it: entities
    // by the keyed digest of their header address, attributes by that of their fact address
    // (FORMAT.md 6.1) - and therefore not by the names themselves.
    {
        CellView v(a->weights(), a->keys(), nullptr);
        const Root r = read_root(v);
        Digest prev_e;
        std::memset(prev_e.b, 0, sizeof(prev_e.b));
        SecBytes id, prev_id, ad, at, prev_at;
        bool entities_by_name = true;
        uint32_t attrs_by_name = 0;
        for (uint32_t i = 0; i < r.n_entities; ++i) {
            read_record(v, [i](SecBytes& x, uint16_t c) { addr_entity_slot(x, i, c); }, id, true);
            addr_entity_header(ad, Bytes(id));
            const Digest d = address_digest(a->keys(), ad.data(), ad.size());
            if (i > 0) {
                CHECK(prev_e < d);
                entities_by_name = entities_by_name && bytes_less(prev_id, id);
            }
            prev_e = d;
            prev_id = id;
            EntityRef e;
            CHECK(find_entity(v, r, Bytes(id), &e) && e.slot == i && e.n_attrs == 3);
            Digest prev_a;
            std::memset(prev_a.b, 0, sizeof(prev_a.b));
            bool by_name = true;
            const Bytes idb(id);
            for (uint32_t j = 0; j < e.n_attrs; ++j) {
                read_record(v, [&idb, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, idb, j, c); }, at, true);
                addr_fact(ad, idb, Bytes(at));
                const Digest fd = address_digest(a->keys(), ad.data(), ad.size());
                if (j > 0) {
                    CHECK(prev_a < fd);
                    by_name = by_name && bytes_less(prev_at, at);
                }
                prev_a = fd;
                prev_at = at;
            }
            attrs_by_name += by_name ? 1 : 0;
        }
        CHECK_EQ(r.n_entities, uint32_t(n));
        CHECK(!entities_by_name);
        CHECK(attrs_by_name < r.n_entities);
    }

    // Two rebuilds of the same content at different epochs share nothing that shows in this
    // statistic: their weights are uncorrelated. (That they differ would say little: one changed
    // cell already changes nearly all weights, but the two versions stay almost parallel.)
    auto correlation = [](const Weights& x, const Weights& y) {
        double xy = 0, xx = 0, yy = 0;
        for (size_t i = 0; i < x.count(); ++i) { const double p = x.data()[i], q = y.data()[i]; xy += p * q; xx += p * p; yy += q * q; }
        return xy / std::sqrt(xx * yy);
    };
    double same_epoch = 0;
    {
        const Weights w0 = a->weights();
        const std::string probe = "probe entity";
        CHECK(a->stage_create(B(probe)).code == StageCode::Ok);
        CHECK(!a->commit().rebuilt);
        same_epoch = correlation(w0, a->weights());
        CHECK(same_epoch > 0.9);
        CHECK(a->stage_drop(B(probe)).code == StageCode::Ok);
        CHECK(a->commit().kind == CommitReport::Committed);
    }
    Weights w1 = a->weights();
    CHECK(a->vacuum().kind == CommitReport::Committed);
    const double other_epoch = w1.shape() == a->weights().shape() ? correlation(w1, a->weights()) : 0;
    CHECK(w1.shape() == a->weights().shape() && std::fabs(other_epoch) < 0.05);
    std::printf("  correlation between the weights before and after: one more entity %.4f, a rebuild of the same content %.4f\n", same_epoch, other_epoch);
    size_t differing = 0;
    for (size_t i = 0; i < w1.count(); ++i) differing += w1.data()[i] != a->weights().data()[i];
    CHECK(differing > w1.count() / 2);
    CHECK(same_as_model(*a, m));
    // An incremental commit keeps the epoch; a rebuild advances it.
    const uint64_t e0 = a->epoch();
    CHECK(a->stage_set(B("extra"), B("x"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
    const CommitReport inc = a->commit();
    CHECK(inc.kind == CommitReport::Committed && !inc.rebuilt);
    CHECK_EQ(a->epoch(), e0);
}

// DESIGN.md 5: what overwrites a removed cell is stored exactly by the commit that removes it.
// Later commits do not keep it: measured here, commit by commit. It never opens as a cell.
static void traces_of_removed_cells() {
    auto a = make("traces.ndb");
    if (!a) { CHECK(false); return; }
    for (int i = 0; i < 255; ++i) CHECK(a->stage_set(B("r" + std::to_string(i)), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
    CHECK(a->commit().kind == CommitReport::Committed);
    const ConstraintList before = live_cells(*a);
    for (int i = 0; i < 20; ++i) CHECK(a->stage_drop(B("r" + std::to_string(i))).code == StageCode::Ok);
    const CommitReport r = a->commit();
    CHECK(r.kind == CommitReport::Committed && !r.rebuilt);
    std::set<std::string> live;
    for (const Constraint& c : live_cells(*a)) live.insert(hex_of(c.digest.b, 32));
    ConstraintList gone;
    for (Constraint c : before) {
        if (live.count(hex_of(c.digest.b, 32))) continue;
        uint8_t p[PAYLOAD];
        a->keys().scrub.mac(c.digest.b, 32, c.target);
        if (open_cell(a->keys(), c.digest, c.target, p)) c.target[31] ^= 1;
        gone.push_back(c);
    }
    CHECK_EQ(uint64_t(gone.size()), r.scrubbed);
    std::printf("  overwriting patterns of %zu removed cells (%u cells in %llu rows), read again after later one-value commits:\n  ", gone.size(),
                unsigned(before.size()), static_cast<unsigned long long>(a->shape().rows()));
    int done = 0;
    for (int later : {0, 1, 2, 4, 8, 16}) {
        for (; done < later; ++done) {
            CHECK(a->stage_set(B("r" + std::to_string(100 + done)), B("v"), V(RI(9000 + done)), WriteMode::Upsert).code == StageCode::Ok);
            CHECK(!a->commit().rebuilt);
        }
        size_t exact = 0, bytes = 0;
        double distance = 0;
        for (const Constraint& c : gone) {
            Features f;
            uint8_t raw[TARGET], p[PAYLOAD];
            derive_features(a->keys(), a->shape(), c.digest, f);
            forward(a->weights(), f, raw);
            CHECK(!open_cell(a->keys(), c.digest, raw, p));
            exact += std::memcmp(raw, c.target, TARGET) == 0;
            for (size_t i = 0; i < TARGET; ++i) { bytes += raw[i] == c.target[i]; distance += std::abs(int(raw[i]) - int(c.target[i])); }
        }
        if (later == 0) CHECK_EQ(exact, gone.size());
        const double n = double(gone.size());
        std::printf(" after %d: %.0f%% exact, %.0f%% of bytes, %.1f levels away;", later, 100 * double(exact) / n, 100 * double(bytes) / n / TARGET, distance / n / TARGET);
    }
    std::printf("\n");
}

static void test_scrub_and_rekey() {
    traces_of_removed_cells();
    auto a = make("scrub.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    load_example(*a, m);
    for (int i = 0; i < 30; ++i) {
        const std::string id = "s" + std::to_string(i);
        CHECK(a->stage_set(B(id), B("note"), V(RS("confidential note number " + std::to_string(i) + " with some length")), WriteMode::Upsert).code == StageCode::Ok);
        m[id]["note"] = RS("confidential note number " + std::to_string(i) + " with some length");
    }
    CHECK(a->commit().kind == CommitReport::Committed);

    // the cells of a fact open before deletion ...
    auto opens = [&](const SecBytes& addr) {
        CellView v(a->weights(), a->keys(), nullptr);
        uint8_t p[PAYLOAD];
        return v.read(addr, p);
    };
    SecBytes f_addr, v0_addr, v1_addr;
    addr_fact(f_addr, B("s3"), B("note"));
    addr_value(v0_addr, B("s3"), B("note"), 0);
    addr_value(v1_addr, B("s3"), B("note"), 1);
    CHECK(opens(f_addr) && opens(v0_addr) && opens(v1_addr));
    // ... and no longer after an incremental delete (scrubbed), while everything else is intact
    CHECK(a->stage_delete(B("s3"), B("note")).code == StageCode::Ok);
    m["s3"].erase("note");
    CommitReport r = a->commit();
    CHECK(r.kind == CommitReport::Committed && !r.rebuilt);
    CHECK(r.scrubbed >= 3);
    CHECK(!opens(f_addr) && !opens(v0_addr) && !opens(v1_addr));
    CHECK(same_as_model(*a, m));
    CHECK(a->root().n_scrubbed >= 3);
    // a shrinking overwrite scrubs the chunks that are no longer used
    SecBytes w_addr;
    addr_value(w_addr, B("s4"), B("note"), 1);
    CHECK(opens(w_addr));
    CHECK(a->stage_set(B("s4"), B("note"), V(RS("short")), WriteMode::Upsert).code == StageCode::Ok);
    m["s4"]["note"] = RS("short");
    r = a->commit();
    CHECK(r.kind == CommitReport::Committed && r.scrubbed >= 1);
    CHECK(!opens(w_addr));
    CHECK(same_as_model(*a, m));
    // vacuum resets the scrub counter and starts a new key epoch: under the keys of the old
    // epoch nothing opens any more, neither the removed cells nor the ones that are still live
    const Keys old_keys = a->keys();
    const Shape old_shape = a->shape();
    const std::string id_before = a->archive_id();
    SecBytes live_addr;
    addr_fact(live_addr, B("s5"), B("note"));
    CHECK(opens(live_addr));
    CHECK(a->vacuum().kind == CommitReport::Committed);
    CHECK_EQ(a->root().n_scrubbed, uint32_t(0));
    CHECK(opens(live_addr) && !opens(f_addr));
    if (a->shape() == old_shape) {
        CellView old_view(a->weights(), old_keys, nullptr);
        uint8_t p[PAYLOAD];
        CHECK(!old_view.read(live_addr, p) && !old_view.read(f_addr, p) && !old_view.read(v0_addr, p) && !old_view.read(w_addr, p));
    }
    CHECK_TEXT(a->archive_id(), id_before);                   // same passphrase and salt: the same archive
    CHECK(same_as_model(*a, m));

    // rekey: old passphrase stops working, new one opens the same content
    const SecBytes np = SB("a different passphrase");
    const std::vector<uint8_t> old_file = file_bytes(path_of("scrub.ndb"));
    r = a->rekey(np, 10);
    CHECK(r.kind == CommitReport::Committed && r.rebuilt);
    CHECK(a->archive_id() != id_before);                      // new salt and passphrase: a new identity
    CHECK(same_as_model(*a, m));
    a.reset();
    OpenStatus st = OpenStatus::Ok;
    auto old = reopen("scrub.ndb", Options(), &st);
    CHECK(!old && st == OpenStatus::WrongPassphrase);
    auto b = reopen("scrub.ndb", Options(), &st, &np);
    CHECK(b && same_as_model(*b, m));
    const std::vector<uint8_t> new_file = file_bytes(path_of("scrub.ndb"));
    CHECK(old_file.size() == new_file.size() && std::memcmp(old_file.data() + 56, new_file.data() + 56, 32) != 0);   // new salt
}

static void test_unreliable_state() {
    auto a = make("failed.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    load_example(*a, m);
    Session s(*a, SessionOptions());
    Outcome oc;
    CHECK_HAS(run(s, "GET Marco Stipendio", &oc), "OK \"Marco\".\"Stipendio\" = 1800");
    // Damage the model in memory (as a hardware fault or a bug would). The archive must
    // answer with an error, not with wrong data, and must then refuse to continue.
    int16_t* w = const_cast<int16_t*>(a->weights().data());
    for (size_t i = 0; i < a->weights().count(); ++i) w[i] = int16_t(-w[i]);
    const std::string r1 = run(s, "ENTITIES", &oc);
    CHECK(oc == Outcome::ArchiveError);
    CHECK_HAS(r1, "ARCHIVE_ERROR");
    CHECK(r1.find("Marco") == std::string::npos && r1.find("Anna") == std::string::npos);
    CHECK(a->failed());
    for (const char* stmt : {"GET Marco Stipendio", "COUNT", "SET x y = 1", "VERIFY", "STATS", "VACUUM"}) {
        const std::string r = run(s, stmt, &oc);
        CHECK(oc == Outcome::ArchiveError);
        CHECK_HAS(r, "ARCHIVE_ERROR");
    }
    // the file was never touched: reopening gives the committed state back
    a.reset();
    {
        auto b = reopen("failed.ndb");
        CHECK(b && same_as_model(*b, m));
    }                                                    // closed again: the lock is released

    // Partial damage: up to 50 of the 2048 weights replaced by random ones. Every answer must be
    // either exactly right or an explicit error; a wrong value is never acceptable.
    std::mt19937_64 rng(g_seed + 9);
    int wrong = 0, errors = 0, right = 0, absent = 0, verify_missed = 0, reauth_checked = 0;
    const int damaged_models = g_smoke ? 40 : 300;
    for (int trial = 0; trial < damaged_models; ++trial) {
        auto c = reopen("failed.ndb");
        if (!c) { CHECK(false); break; }
        int16_t* cw = const_cast<int16_t*>(c->weights().data());
        const int hits = 1 + int(rng() % 50);
        const std::vector<int16_t> intact(cw, cw + c->weights().count());
        std::vector<std::pair<size_t, int16_t>> done;
        for (int h = 0; h < hits; ++h) {
            const size_t pos = size_t(rng() % c->weights().count());
            const int16_t nv = int16_t(int(rng() % 65535) - 32767);
            cw[pos] = nv;
            done.push_back({pos, nv});
        }
        const bool altered = std::memcmp(intact.data(), cw, intact.size() * sizeof(int16_t)) != 0;   // a later hit may undo an earlier one
        try {
            Value v;
            const GetResult g = c->get(B("Anna"), B("Stipendio"), &v);
            if (g == GetResult::Found && v.type == T_INT && v.i == 2400) ++right;
            else if (g == GetResult::Found) ++wrong;
            else ++absent;                               // a present fact reported absent: see DESIGN.md 4.5
        } catch (const ArchiveError&) {
            ++errors;
        }
        c.reset();
        // Re-authentication (VERIFY, --confirm-absence) compares the weights in memory with the
        // authenticated file image: it must notice every alteration, whatever the read above did.
        // The same damage is applied to a fresh copy, so that this runs in every trial.
        if (altered) {
            auto c2 = reopen("failed.ndb");
            if (!c2) { CHECK(false); break; }
            int16_t* w2 = const_cast<int16_t*>(c2->weights().data());
            for (const auto& h : done) w2[h.first] = h.second;
            bool caught = false;
            try { c2->reauthenticate(); } catch (const ArchiveError&) { caught = true; }
            if (!caught) ++verify_missed;
            ++reauth_checked;
        }
    }
    CHECK_EQ(wrong, 0);
    CHECK_EQ(verify_missed, 0);
    CHECK(reauth_checked >= damaged_models - 2);
    std::printf("  %d randomly damaged in-memory models: %d exact answers, %d errors raised, %d present facts reported absent, "
                "%d wrong values; re-authentication ran on %d of them and missed %d\n",
                damaged_models, right, errors, absent, wrong, reauth_checked, verify_missed);
}

// ---------------------------------------------------------------- tests: statement language

static void test_language() {
    auto a = make("lang.ndb");
    if (!a) { CHECK(false); return; }
    Session s(*a, SessionOptions());
    Outcome oc = Outcome::Ok;
    auto starts = [&](const std::string& stmt, const char* prefix, Outcome want) {
        const std::string r = run(s, stmt, &oc);
        ++g_checks;
        if (oc != want || r.compare(0, std::strlen(prefix), prefix) != 0) {
            ++g_failures;
            std::printf("  FAIL [%s] statement: %s\n    got: %s", g_current.c_str(), stmt.c_str(), r.c_str());
        }
        return r;
    };

    // the example content of the requirements
    starts("SET Marco Et\xC3\xA0 = 25", "COMMITTED set \"Marco\".\"Et\xC3\xA0\" = 25 (new entity)", Outcome::Committed);
    starts("SET Marco Stipendio = 1800", "COMMITTED ", Outcome::Committed);
    starts("SET Marco Citt\xC3\xA0 = \"Trieste\"", "COMMITTED ", Outcome::Committed);
    starts("set Anna Et\xC3\xA0 = 35;", "COMMITTED ", Outcome::Committed);
    starts("  insert   Anna\tStipendio=2400  ", "COMMITTED inserted ", Outcome::Committed);

    // "Qual è l'età di Marco?"
    CHECK_TEXT(run(s, "GET Marco Et\xC3\xA0"), "OK \"Marco\".\"Et\xC3\xA0\" = 25\n");
    // "Quali sono tutti i dati relativi a Marco?"
    CHECK_TEXT(run(s, "GET Marco"),
               "OK entity \"Marco\" has 3 attributes\n  \"Citt\xC3\xA0\" = \"Trieste\"\n  \"Et\xC3\xA0\" = 25\n  \"Stipendio\" = 1800\n");
    // "Quali entità sono presenti nell'archivio?"
    CHECK_TEXT(run(s, "ENTITIES"), "OK 2 entities (complete list)\n  \"Anna\"\n  \"Marco\"\n");
    // "Quali persone hanno più di 30 anni?"
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 30"), "OK 1 of 2 entities selected (complete list)\n  \"Anna\"\n");
    // "... più di 30 anni e uno stipendio di almeno 2000?"
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 30 AND Stipendio >= 2000"), "OK 1 of 2 entities selected (complete list)\n  \"Anna\"\n");
    // conditions must hold on the same entity: Marco is not older than 30, Anna earns 2400
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 < 30 AND Stipendio >= 2000"), "OK 0 of 2 entities selected (complete list)\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 30 AND Stipendio < 2000"), "OK 0 of 2 entities selected (complete list)\n");
    // "Quante persone soddisfano queste condizioni?"
    CHECK_TEXT(run(s, "COUNT WHERE Et\xC3\xA0 > 30 AND Stipendio >= 2000"), "OK COUNT = 1 (of 2 entities)\n");
    CHECK_TEXT(run(s, "COUNT"), "OK COUNT = 2 (of 2 entities)\n");
    // "Qual è la somma o la media degli stipendi delle persone selezionate?"
    CHECK_TEXT(run(s, "SUM Stipendio WHERE Et\xC3\xA0 >= 25"),
               "OK SUM(\"Stipendio\") = 4200 over 2 integer values (entities selected: 2 of 2; attribute absent: 0; not an integer: 0)\n");
    CHECK_TEXT(run(s, "AVG Stipendio WHERE Et\xC3\xA0 >= 25"),
               "OK AVG(\"Stipendio\") = 2100 over 2 integer values (entities selected: 2 of 2; attribute absent: 0; not an integer: 0)\n");
    CHECK_TEXT(run(s, "MIN Stipendio"),
               "OK MIN(\"Stipendio\") = 1800 over 2 integer values (entities selected: 2 of 2; attribute absent: 0; not an integer: 0)\n");
    CHECK_TEXT(run(s, "MAX Et\xC3\xA0"),
               "OK MAX(\"Et\xC3\xA0\") = 35 over 2 integer values (entities selected: 2 of 2; attribute absent: 0; not an integer: 0)\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 20 SHOW Citt\xC3\xA0, Stipendio"),
               "OK 2 of 2 entities selected (complete list)\n  \"Anna\"\n    \"Citt\xC3\xA0\" is absent\n    \"Stipendio\" = 2400\n"
               "  \"Marco\"\n    \"Citt\xC3\xA0\" = \"Trieste\"\n    \"Stipendio\" = 1800\n");

    // absent / invalid are distinct outcomes
    CHECK_TEXT(run(s, "GET Marco Peso", &oc), "NOT_FOUND entity \"Marco\" has no attribute \"Peso\"\n");
    CHECK(oc == Outcome::NotFound);
    CHECK_TEXT(run(s, "GET Luca Et\xC3\xA0", &oc), "NOT_FOUND entity \"Luca\" does not exist\n");
    CHECK(oc == Outcome::NotFound);
    CHECK_TEXT(run(s, "GET Luca", &oc), "NOT_FOUND entity \"Luca\" does not exist\n");
    CHECK_TEXT(run(s, "EXISTS Marco"), "OK entity \"Marco\" exists\n");
    CHECK_TEXT(run(s, "EXISTS Marco Citt\xC3\xA0"), "OK \"Marco\".\"Citt\xC3\xA0\" exists\n");
    CHECK_TEXT(run(s, "EXISTS Anna Citt\xC3\xA0", &oc), "NOT_FOUND entity \"Anna\" has no attribute \"Citt\xC3\xA0\"\n");
    starts("GET", "INVALID ", Outcome::Invalid);
    starts("GET Marco Et\xC3\xA0 extra", "INVALID ", Outcome::Invalid);
    starts("FROB Marco", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 25", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 = Trieste", "INVALID ", Outcome::Invalid);            // unquoted text is not a value
    starts("SET Marco Et\xC3\xA0 = 9223372036854775808", "INVALID ", Outcome::Invalid);  // out of range: never wrapped
    starts("SET Marco Et\xC3\xA0 = 2.5", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 = \"unterminated", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 = \"bad \\q escape\"", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 = \"\\u{D800}\"", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 = \"\\u{110000}\"", "INVALID ", Outcome::Invalid);
    starts("SET Marco \"\" = 1", "INVALID ", Outcome::Invalid);
    starts(std::string("SET Marco bad\xFFname = 1"), "INVALID ", Outcome::Invalid);     // not UTF-8
    starts(std::string("SET Marco \"a\x01") + "b\" = 1", "INVALID ", Outcome::Invalid); // raw control character
    starts("SET \"" + std::string(256, 'n') + "\" a = 1", "INVALID ", Outcome::Invalid);
    starts("SET Marco a = \"" + std::string(65536, 'x') + "\"", "INVALID ", Outcome::Invalid);
    starts("FIND WHERE", "INVALID ", Outcome::Invalid);
    starts("FIND WHERE Et\xC3\xA0 >", "INVALID ", Outcome::Invalid);
    starts("FIND WHERE Et\xC3\xA0 = NULL", "INVALID ", Outcome::Invalid);
    starts("FIND WHERE (Et\xC3\xA0 > 1", "INVALID ", Outcome::Invalid);
    starts("FIND WHERE Et\xC3\xA0 ! 1", "INVALID ", Outcome::Invalid);
    starts("COMMIT", "INVALID ", Outcome::Invalid);
    starts("ROLLBACK", "INVALID ", Outcome::Invalid);
    CHECK(run(s, "", &oc).empty() && oc == Outcome::Empty);
    CHECK(run(s, "   # a comment", &oc).empty() && oc == Outcome::Empty);
    CHECK_TEXT(run(s, "ENTITIES"), "OK 2 entities (complete list)\n  \"Anna\"\n  \"Marco\"\n");   // nothing above changed anything

    // precondition failures of mutations
    starts("INSERT Marco Et\xC3\xA0 = 26", "EXISTS \"Marco\".\"Et\xC3\xA0\" already exists", Outcome::Exists);
    starts("UPDATE Marco Peso = 80", "NOT_FOUND \"Marco\".\"Peso\": the entity has no such attribute", Outcome::NotFound);
    starts("UPDATE Luca Peso = 80", "NOT_FOUND \"Luca\".\"Peso\": the entity does not exist", Outcome::NotFound);
    starts("DELETE Marco Peso", "NOT_FOUND ", Outcome::NotFound);
    starts("DROP Luca", "NOT_FOUND ", Outcome::NotFound);
    starts("CREATE Marco", "EXISTS ", Outcome::Exists);
    starts("SET Marco Et\xC3\xA0 = 25", "UNCHANGED ", Outcome::Unchanged);
    CHECK_TEXT(run(s, "GET Marco Et\xC3\xA0"), "OK \"Marco\".\"Et\xC3\xA0\" = 25\n");

    // types are explicit and never converted; three-valued conditions
    starts("SET Luca Et\xC3\xA0 = \"35\"", "COMMITTED ", Outcome::Committed);            // a string, not a number
    starts("CREATE Empty", "COMMITTED created entity \"Empty\"", Outcome::Committed);
    starts("SET Nina Et\xC3\xA0 = NULL", "COMMITTED ", Outcome::Committed);
    starts("SET Nina Stipendio = 0", "COMMITTED ", Outcome::Committed);
    starts("SET Nina Citt\xC3\xA0 = \"\"", "COMMITTED ", Outcome::Committed);
    CHECK_TEXT(run(s, "GET Luca Et\xC3\xA0"), "OK \"Luca\".\"Et\xC3\xA0\" = \"35\"\n");
    CHECK_TEXT(run(s, "GET Nina"), "OK entity \"Nina\" has 3 attributes\n  \"Citt\xC3\xA0\" = \"\"\n  \"Et\xC3\xA0\" = NULL\n  \"Stipendio\" = 0\n");
    CHECK_TEXT(run(s, "GET Empty"), "OK entity \"Empty\" has 0 attributes\n");
    CHECK_TEXT(run(s, "GET Empty Et\xC3\xA0", &oc), "NOT_FOUND entity \"Empty\" has no attribute \"Et\xC3\xA0\"\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 30"),
               "OK 1 of 5 entities selected, 3 undetermined (complete list)\n  \"Anna\"\n"
               "  undetermined, hence not selected: 3 entities (\"Et\xC3\xA0\": missing in 1, other type in 2)\n");
    CHECK_TEXT(run(s, "FIND WHERE NOT Et\xC3\xA0 > 30"),
               "OK 1 of 5 entities selected, 3 undetermined (complete list)\n  \"Marco\"\n"
               "  undetermined, hence not selected: 3 entities (\"Et\xC3\xA0\": missing in 1, other type in 2)\n");
    // Nina (NULL age) is selected through her salary, so she is not among the undetermined
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 30 OR HAS Stipendio"),
               "OK 3 of 5 entities selected, 2 undetermined (complete list)\n  \"Anna\"\n  \"Marco\"\n  \"Nina\"\n"
               "  undetermined, hence not selected: 2 entities (\"Et\xC3\xA0\": missing in 1, other type in 1)\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 = \"35\""),
               "OK 1 of 5 entities selected, 4 undetermined (complete list)\n  \"Luca\"\n"
               "  undetermined, hence not selected: 4 entities (\"Et\xC3\xA0\": missing in 1, other type in 3)\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 IS NULL"), "OK 1 of 5 entities selected (complete list)\n  \"Nina\"\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 IS NOT NULL"), "OK 3 of 5 entities selected (complete list)\n  \"Anna\"\n  \"Luca\"\n  \"Marco\"\n");
    CHECK_TEXT(run(s, "FIND WHERE NOT HAS Et\xC3\xA0"), "OK 1 of 5 entities selected (complete list)\n  \"Empty\"\n");
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 IS STRING"), "OK 1 of 5 entities selected (complete list)\n  \"Luca\"\n");
    CHECK_TEXT(run(s, "FIND WHERE Stipendio = 0"),
               "OK 1 of 5 entities selected, 2 undetermined (complete list)\n  \"Nina\"\n"
               "  undetermined, hence not selected: 2 entities (\"Stipendio\": missing in 2, other type in 0)\n");
    CHECK_TEXT(run(s, "FIND WHERE Citt\xC3\xA0 = \"\""),
               "OK 1 of 5 entities selected, 3 undetermined (complete list)\n  \"Nina\"\n"
               "  undetermined, hence not selected: 3 entities (\"Citt\xC3\xA0\": missing in 3, other type in 0)\n");
    CHECK_TEXT(run(s, "FIND WHERE (Et\xC3\xA0 >= 25 AND Et\xC3\xA0 <= 35) AND NOT (Stipendio != 1800)"),
               // Nina: age undetermined, but her salary makes the second half FALSE, so the whole is FALSE
               "OK 1 of 5 entities selected, 2 undetermined (complete list)\n  \"Marco\"\n"
               "  undetermined, hence not selected: 2 entities (\"Et\xC3\xA0\": missing in 1, other type in 1; "
               "\"Et\xC3\xA0\": missing in 1, other type in 1; \"Stipendio\": missing in 2, other type in 0)\n");
    CHECK_TEXT(run(s, "FIND WHERE Citt\xC3\xA0 < \"U\""),
               "OK 2 of 5 entities selected, 3 undetermined (complete list)\n  \"Marco\"\n  \"Nina\"\n"
               "  undetermined, hence not selected: 3 entities (\"Citt\xC3\xA0\": missing in 3, other type in 0)\n");
    // aggregates skip and report what they cannot use
    CHECK_TEXT(run(s, "SUM Et\xC3\xA0"),
               "OK SUM(\"Et\xC3\xA0\") = 60 over 2 integer values (entities selected: 5 of 5; attribute absent: 1; not an integer: 2)\n");
    CHECK_TEXT(run(s, "AVG Stipendio"),
               "OK AVG(\"Stipendio\") = 1400 over 3 integer values (entities selected: 5 of 5; attribute absent: 2; not an integer: 0)\n");
    CHECK_TEXT(run(s, "AVG Et\xC3\xA0 WHERE Stipendio >= 0"),
               "OK AVG(\"Et\xC3\xA0\") = 30 over 2 integer values (entities selected: 3 of 5, undetermined: 2; attribute absent: 0; not an integer: 1)\n"
               "  undetermined, hence not selected: 2 entities (\"Stipendio\": missing in 2, other type in 0)\n");
    // empty selections: stated, never reported as zero
    CHECK_TEXT(run(s, "FIND WHERE Et\xC3\xA0 > 1000"),
               "OK 0 of 5 entities selected, 3 undetermined (complete list)\n"
               "  undetermined, hence not selected: 3 entities (\"Et\xC3\xA0\": missing in 1, other type in 2)\n");
    CHECK_HAS(run(s, "AVG Stipendio WHERE Et\xC3\xA0 > 1000"), "OK AVG(\"Stipendio\") is undefined: no integer values to aggregate over 0 integer values");
    CHECK_HAS(run(s, "MIN Peso"), "OK MIN(\"Peso\") is undefined: no integer values to aggregate over 0 integer values (entities selected: 5 of 5; attribute absent: 5; not an integer: 0)");
    CHECK_HAS(run(s, "SUM Peso"), "OK SUM(\"Peso\") = 0 over 0 integer values");
    CHECK_HAS(run(s, "AVG Citt\xC3\xA0"), "is undefined: no integer values to aggregate over 0 integer values (entities selected: 5 of 5; attribute absent: 3; not an integer: 2)");
    // sums beyond 64 bits are exact; averages are exact fractions with a labelled rounding
    starts("SET big1 n = 9223372036854775807", "COMMITTED ", Outcome::Committed);
    starts("SET big2 n = 9223372036854775807", "COMMITTED ", Outcome::Committed);
    starts("SET big3 n = 1", "COMMITTED ", Outcome::Committed);
    CHECK_HAS(run(s, "SUM n"), "OK SUM(\"n\") = 18446744073709551615 (exact; exceeds the 64-bit range) over 3 integer values");
    CHECK_HAS(run(s, "AVG n"), "OK AVG(\"n\") = 6148914691236517205 over 3 integer values");
    starts("SET big3 n = 2", "COMMITTED ", Outcome::Committed);
    CHECK_HAS(run(s, "AVG n"), "OK AVG(\"n\") = 18446744073709551616/3 ~ 6148914691236517205.333333 (exact fraction; decimal rounded half away from zero to 6 places) over 3 integer values");
    starts("SET big1 n = -9223372036854775808", "COMMITTED ", Outcome::Committed);
    starts("SET big2 n = -9223372036854775808", "COMMITTED ", Outcome::Committed);
    CHECK_HAS(run(s, "SUM n"), "OK SUM(\"n\") = -18446744073709551614 (exact; exceeds the 64-bit range)");
    CHECK_HAS(run(s, "MIN n"), "OK MIN(\"n\") = -9223372036854775808 over 3");

    // homonyms: identity is the id, the name is an attribute
    starts("SET p1 Nome = \"Marco Rossi\"", "COMMITTED ", Outcome::Committed);
    starts("SET p2 Nome = \"Marco Rossi\"", "COMMITTED ", Outcome::Committed);
    starts("SET p1 Et\xC3\xA0 = 51", "COMMITTED ", Outcome::Committed);
    starts("SET p2 Et\xC3\xA0 = 19", "COMMITTED ", Outcome::Committed);
    CHECK_TEXT(run(s, "FIND WHERE Nome = \"Marco Rossi\" SHOW Et\xC3\xA0"),
               "OK 2 of 10 entities selected, 8 undetermined (complete list)\n  \"p1\"\n    \"Et\xC3\xA0\" = 51\n  \"p2\"\n    \"Et\xC3\xA0\" = 19\n"
               "  undetermined, hence not selected: 8 entities (\"Nome\": missing in 8, other type in 0)\n");
    // look-alike strings are different keys, and --ascii makes the difference visible
    starts("SET \"Jos\xC3\xA9\" x = 1", "COMMITTED ", Outcome::Committed);              // precomposed é
    starts("SET \"Jose\xCC\x81\" x = 2", "COMMITTED ", Outcome::Committed);             // e + combining accent
    CHECK_TEXT(run(s, "GET \"Jos\xC3\xA9\" x"), "OK \"Jos\xC3\xA9\".\"x\" = 1\n");
    CHECK_TEXT(run(s, "GET \"Jose\xCC\x81\" x"), "OK \"Jose\xCC\x81\".\"x\" = 2\n");
    {
        SessionOptions so;
        so.ascii = true;
        Session sa(*a, so);
        CHECK_TEXT(run(sa, "GET \"Jos\\u{E9}\" x"), "OK \"Jos\\u{E9}\".\"x\" = 1\n");
        CHECK_TEXT(run(sa, "GET \"Jose\\u{301}\" x"), "OK \"Jose\\u{301}\".\"x\" = 2\n");
    }
    // special characters round-trip through the quoted syntax
    starts("SET \"weird id \\\"q\\\" \\\\ =<>()\" \"attr, with; signs\" = \"line1\\nline2\\ttab \\u{1F600} \\0 end\"", "COMMITTED ", Outcome::Committed);
    CHECK_TEXT(run(s, "GET \"weird id \\\"q\\\" \\\\ =<>()\" \"attr, with; signs\""),
               "OK \"weird id \\\"q\\\" \\\\ =<>()\".\"attr, with; signs\" = \"line1\\nline2\\ttab \xF0\x9F\x98\x80 \\u{0} end\"\n");
    // names that look like keywords or numbers
    starts("SET 42 7 = 7", "COMMITTED ", Outcome::Committed);
    CHECK_TEXT(run(s, "GET 42 7"), "OK \"42\".\"7\" = 7\n");
    starts("SET \"WHERE\" \"AND\" = 1", "COMMITTED ", Outcome::Committed);
    CHECK_TEXT(run(s, "FIND WHERE \"AND\" = 1"),
               "OK 1 of 15 entities selected, 14 undetermined (complete list)\n  \"WHERE\"\n"
               "  undetermined, hence not selected: 14 entities (\"AND\": missing in 14, other type in 0)\n");
    CHECK_TEXT(run(s, "COUNT WHERE \"AND\" = 1"), "OK COUNT = 1 (of 15 entities, 14 undetermined)\n"
               "  undetermined, hence not selected: 14 entities (\"AND\": missing in 14, other type in 0)\n");

    // transactions through the language
    starts("BEGIN", "OK transaction started", Outcome::Ok);
    starts("BEGIN", "INVALID ", Outcome::Invalid);
    starts("SET Marco Et\xC3\xA0 = 26", "STAGED set \"Marco\".\"Et\xC3\xA0\" = 26 (replaces the stored value); not acquired until COMMIT", Outcome::Staged);
    starts("DELETE Anna Stipendio", "STAGED deleted \"Anna\".\"Stipendio\"; not acquired until COMMIT", Outcome::Staged);
    starts("VACUUM", "INVALID ", Outcome::Invalid);
    // still the committed values, and the answer says what it leaves out
    CHECK_TEXT(run(s, "GET Marco Et\xC3\xA0"),
               "OK \"Marco\".\"Et\xC3\xA0\" = 25\n  note: this answer reads the committed archive; 2 staged operations are not included\n");
    CHECK_TEXT(run(s, "GET Anna Stipendio"),
               "OK \"Anna\".\"Stipendio\" = 2400\n  note: this answer reads the committed archive; 2 staged operations are not included\n");
    starts("INSERT Marco Et\xC3\xA0 = 1", "EXISTS \"Marco\".\"Et\xC3\xA0\" already exists in the staged state of the open transaction", Outcome::Exists);
    starts("UPDATE Anna Stipendio = 1", "NOT_FOUND \"Anna\".\"Stipendio\": the entity has no such attribute in the staged state of the open transaction", Outcome::NotFound);
    starts("ROLLBACK", "OK rolled back 2 staged operations", Outcome::Ok);
    CHECK_TEXT(run(s, "GET Marco Et\xC3\xA0"), "OK \"Marco\".\"Et\xC3\xA0\" = 25\n");
    starts("BEGIN", "OK ", Outcome::Ok);
    starts("UPDATE Marco Et\xC3\xA0 = 26", "STAGED updated ", Outcome::Staged);
    starts("DELETE Anna Stipendio", "STAGED ", Outcome::Staged);
    starts("DELETE Anna Stipendio", "NOT_FOUND ", Outcome::NotFound);
    starts("COMMIT", "COMMITTED 2 staged operations (1 statement of this transaction was refused and is not part of it); generation ", Outcome::Committed);
    CHECK_TEXT(run(s, "GET Marco Et\xC3\xA0"), "OK \"Marco\".\"Et\xC3\xA0\" = 26\n");
    CHECK_TEXT(run(s, "GET Anna Stipendio", &oc), "NOT_FOUND entity \"Anna\" has no attribute \"Stipendio\"\n");
    CHECK_TEXT(run(s, "GET Anna Et\xC3\xA0"), "OK \"Anna\".\"Et\xC3\xA0\" = 35\n");               // sibling attribute untouched
    starts("BEGIN", "OK ", Outcome::Ok);
    starts("SET tmp x = 1", "STAGED ", Outcome::Staged);
    {
        SecBytes out;
        s.finish(out);
        CHECK_HAS(S(out), "the open transaction was discarded (1 staged operation not committed)");
    }
    CHECK_TEXT(run(s, "GET tmp x", &oc), "NOT_FOUND entity \"tmp\" does not exist\n");

    starts("VERIFY", "OK verified: ", Outcome::Ok);
    starts("STATS", "OK statistics", Outcome::Ok);
    CHECK_HAS(run(s, "STATS"), " of 32767, rms ");
    starts("ATTRIBUTES", "OK ", Outcome::Ok);
    starts("VACUUM", "COMMITTED vacuum", Outcome::Committed);
    CHECK_TEXT(run(s, "GET Marco Citt\xC3\xA0"), "OK \"Marco\".\"Citt\xC3\xA0\" = \"Trieste\"\n");
    starts("HELP", "OK statements", Outcome::Ok);
    CHECK(run(s, "exit", &oc).empty() && oc == Outcome::Exit);
}

// ---------------------------------------------------------------- tests: residue in process memory

// A byte sequence to look for. It is kept XOR-masked so that neither the test nor the scan
// ever holds a plain copy of its own.
struct Needle {
    const char* what;
    std::vector<uint8_t> masked;
};

// Scans the readable memory of this process. Its buffers and its handle on the memory are
// created before any secret exists and the scan itself allocates nothing, so that it cannot
// overwrite what it is looking for. The address range of the scan buffer is excluded exactly
// (and only that range: skipping the whole region around it would blind the scan to the heap).
class MemoryScan {
public:
    MemoryScan() : buf_(size_t(1) << 20), maps_(size_t(1) << 20) {
#if !defined(_WIN32) && !defined(__APPLE__)
        mem_ = ::open("/proc/self/mem", O_RDONLY);
#endif
    }
    ~MemoryScan() {
#ifndef _WIN32
        if (mem_ >= 0) ::close(mem_);
#endif
    }
    MemoryScan(const MemoryScan&) = delete;
    MemoryScan& operator=(const MemoryScan&) = delete;

    // hits[i] receives the number of occurrences of needles[i]. Returns the bytes examined.
    uint64_t count(const Needle* needles, size_t n_needles, uint8_t mask, size_t* hits) {
        for (size_t i = 0; i < n_needles; ++i) hits[i] = 0;
        uint64_t scanned = 0;
        const size_t overlap = 63;                                // longer than any needle
        // `seen` leading bytes were already searched as the tail of the previous chunk: an
        // occurrence that lies entirely inside them has been counted.
        auto search = [&](const uint8_t* p, size_t len, size_t seen) {
            for (size_t q = 0; q < n_needles; ++q) {
                const std::vector<uint8_t>& m = needles[q].masked;
                const size_t n = m.size();
                if (n == 0 || len < n) continue;
                const uint8_t first = uint8_t(m[0] ^ mask);
                for (size_t i = 0; i + n <= len; ++i) {
                    if (p[i] != first || i + n <= seen) continue;
                    size_t j = 1;
                    while (j < n && p[i + j] == uint8_t(m[j] ^ mask)) ++j;
                    if (j == n) ++hits[q];
                }
            }
        };
        const uintptr_t buf_lo = reinterpret_cast<uintptr_t>(buf_.data());
        const uintptr_t buf_hi = buf_lo + buf_.size();
        auto scan_range = [&](uintptr_t lo, uintptr_t hi) {
            size_t seen = 0;
            for (uintptr_t off = lo; off < hi;) {
                if (off >= buf_lo && off < buf_hi) { off = buf_hi; seen = 0; continue; }
                size_t want = size_t(std::min<uintptr_t>(buf_.size(), hi - off));
                if (off < buf_lo && off + want > buf_lo) want = size_t(buf_lo - off);
                const size_t got = read_at(off, want);
                if (got == 0) break;
                search(buf_.data(), got, seen < got ? seen : got);
                scanned += got - (seen < got ? seen : got);
                if (got < want) break;
                if (got > overlap && off + got < hi) { off += got - overlap; seen = overlap; }
                else { off += got; seen = 0; }
            }
        };
#ifdef _WIN32
        MEMORY_BASIC_INFORMATION mbi;
        const uint8_t* addr = nullptr;
        while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            const bool readable = mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_READWRITE | PAGE_READONLY | PAGE_WRITECOPY)) &&
                                  !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS));
            const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            if (readable) scan_range(base, base + mbi.RegionSize);
            const uintptr_t next = base + mbi.RegionSize;
            if (next <= base) break;
            addr = reinterpret_cast<const uint8_t*>(next);
        }
#elif defined(__APPLE__)
        // macOS has no /proc: the kernel lists the regions of this process. Only writable ones
        // are read (nothing the program handles at run time can be elsewhere; the rest is
        // gigabytes of shared system libraries), and only those that have pages in use.
        mach_vm_address_t at = 0;
        natural_t depth = 0;
        for (;;) {
            mach_vm_size_t size = 0;
            vm_region_submap_info_data_64_t info;
            mach_msg_type_number_t fields = VM_REGION_SUBMAP_INFO_COUNT_64;
            if (mach_vm_region_recurse(mach_task_self(), &at, &size, &depth, reinterpret_cast<vm_region_recurse_info_t>(&info), &fields) != KERN_SUCCESS) break;
            if (info.is_submap) { ++depth; continue; }
            const bool wanted = (info.protection & VM_PROT_READ) && (info.protection & VM_PROT_WRITE);
            if (wanted && (info.pages_resident != 0 || info.pages_swapped_out != 0)) scan_range(uintptr_t(at), uintptr_t(at + size));
            if (at + size <= at) break;
            at += size;
        }
#else
        size_t total = 0;
        const int fd = ::open("/proc/self/maps", O_RDONLY);
        if (fd >= 0) {
            while (total + 1 < maps_.size()) {
                const ssize_t got = ::read(fd, maps_.data() + total, maps_.size() - 1 - total);
                if (got <= 0) break;
                total += size_t(got);
            }
            ::close(fd);
        }
        maps_[total] = 0;
        for (char* line = maps_.data(); line < maps_.data() + total;) {
            char* end = std::strchr(line, '\n');
            if (end) *end = 0;
            unsigned long long lo = 0, hi = 0;
            char perms[8] = {0};
            if (std::sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3 && perms[0] == 'r' &&
                !std::strstr(line, "[vvar]") && !std::strstr(line, "[vsyscall]"))
                scan_range(uintptr_t(lo), uintptr_t(hi));
            if (!end) break;
            line = end + 1;
        }
#endif
        return scanned;
    }

private:
    size_t read_at(uintptr_t at, size_t want) {
#ifdef _WIN32
        SIZE_T got = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(at), buf_.data(), want, &got)) return 0;
        return size_t(got);
#elif defined(__APPLE__)
        mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), at, want, reinterpret_cast<mach_vm_address_t>(buf_.data()), &got) != KERN_SUCCESS) return 0;
        return size_t(got);
#else
        const ssize_t got = ::pread(mem_, buf_.data(), want, off_t(at));
        return got > 0 ? size_t(got) : size_t(0);
#endif
    }

    std::vector<uint8_t, WipingAllocator<uint8_t>> buf_;
    std::vector<char> maps_;
#ifndef _WIN32
    int mem_ = -1;
#endif
};

// Stores into `out` (masked) the eight bytes in which the engine keeps the integer whose
// decimal digits are given (masked). The plain value exists only in this function's frame,
// which the caller overwrites right afterwards.
#if defined(_MSC_VER)
__declspec(noinline)
#else
__attribute__((noinline))
#endif
static void masked_integer_bytes(const std::vector<uint8_t>& masked_digits, uint8_t mask, std::vector<uint8_t>& out) {
    uint64_t v = 0;
    for (uint8_t d : masked_digits) v = v * 10 + uint64_t(uint8_t(d ^ mask) - '0');
    for (size_t i = 0; i < 8; ++i) out[i] = uint8_t(uint8_t(v >> (8 * i)) ^ mask);
}

static bool contains_masked(const SecBytes& hay, const std::vector<uint8_t>& masked, uint8_t mask) {
    const size_t n = masked.size();
    for (size_t i = 0; i + n <= hay.size(); ++i) {
        size_t j = 0;
        while (j < n && hay[i + j] == uint8_t(masked[j] ^ mask)) ++j;
        if (j == n) return true;
    }
    return false;
}

static void residue_session(bool workers) {
    MemoryScan scan;                                          // before any secret exists
    // Values that occur nowhere else, built at run time and held masked: a string value (stored
    // as 16 bytes in a fact header plus 24 in a value chunk), an entity id, an attribute name
    // and an integer (as typed, and as the eight bytes that are stored).
    std::mt19937_64 rng(std::random_device{}());
    const uint8_t mask = 0x5A;
    auto letters = [&](size_t n, char base) {
        std::vector<uint8_t> v(n);
        for (uint8_t& b : v) b = uint8_t(uint8_t(base + char(rng() % 26)) ^ mask);
        return v;
    };
    auto slice = [](const std::vector<uint8_t>& v, size_t lo, size_t hi) {
        return std::vector<uint8_t>(v.begin() + std::ptrdiff_t(lo), v.begin() + std::ptrdiff_t(hi));
    };
    const std::vector<uint8_t> value = letters(40, 'A'), id = letters(20, 'a'), attr = letters(20, 'a');
    std::vector<uint8_t> digits(18), binary(8);
    for (size_t i = 0; i < digits.size(); ++i) digits[i] = uint8_t(uint8_t('0' + char(i == 0 ? 1 + rng() % 9 : rng() % 10)) ^ mask);
    masked_integer_bytes(digits, mask, binary);
    scrub_stack();
    const Needle needles[] = {
        {"the whole string value (40 bytes)", value},
        {"its first 16 bytes (the part kept in the fact header)", slice(value, 0, 16)},
        {"its last 24 bytes (one value chunk)", slice(value, 16, 40)},
        {"bytes 12 to 28 of it (across the two cells)", slice(value, 12, 28)},
        {"the entity id", id},
        {"the attribute name", attr},
        {"the integer as typed", digits},
        {"the integer as stored (8 bytes)", binary},
    };
    const size_t N = sizeof(needles) / sizeof(needles[0]);
    size_t hits[8], control[8], after[8], freed[8];

    auto a = make("residue.ndb");
    if (!a) { CHECK(false); return; }
    int statements = 0;
    if (workers) {                                            // company, so that walks are shared out
        for (int i = 0; i < 40; ++i)
            CHECK(a->stage_set(B("w" + std::to_string(i)), B("k"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(a->commit().kind == CommitReport::Committed);
    }
    {
        Session s(*a, SessionOptions());
        SecBytes stmt, out;
        auto plain = [&](const std::vector<uint8_t>& m) { for (uint8_t b : m) stmt.push_back(uint8_t(b ^ mask)); };
        auto text = [&](const char* t) { append(stmt, t); };
        // Runs the statement built so far; the answer must contain `shown` (if given).
        auto exec = [&](Outcome want, const std::vector<uint8_t>* shown) {
            const Outcome oc = s.execute(stmt, out);
            CHECK(oc == want);
            if (shown) CHECK(contains_masked(out, *shown, mask));      // it really was returned
            SecBytes().swap(out);
            SecBytes().swap(stmt);
            ++statements;
        };
        text("SET "); plain(id); text(" "); plain(attr); text(" = \""); plain(value); text("\""); exec(Outcome::Committed, nullptr);
        text("SET "); plain(id); text(" salario = "); plain(digits); exec(Outcome::Committed, nullptr);
        text("GET "); plain(id); text(" "); plain(attr); exec(Outcome::Ok, &value);
        text("GET "); plain(id); exec(Outcome::Ok, &digits);
        text("ENTITIES"); exec(Outcome::Ok, &id);
        text("ATTRIBUTES"); exec(Outcome::Ok, &attr);
        text("FIND WHERE "); plain(attr); text(" >= \"A\" SHOW "); plain(attr); text(", salario"); exec(Outcome::Ok, &value);
        text("SUM salario"); exec(Outcome::Ok, &digits);
        text("AVG salario WHERE salario > 0"); exec(Outcome::Ok, &digits);
        text("MAX salario"); exec(Outcome::Ok, &digits);
        text("EXISTS "); plain(id); text(" "); plain(attr); exec(Outcome::Ok, &attr);
        // a statement that is refused as a whole (the quote is never closed)
        text("SET "); plain(id); text(" "); plain(attr); text(" = \""); plain(value); exec(Outcome::Invalid, nullptr);
        // a transaction that is abandoned
        text("BEGIN"); exec(Outcome::Ok, nullptr);
        text("DELETE "); plain(id); text(" salario"); exec(Outcome::Staged, nullptr);
        text("UPDATE "); plain(id); text(" "); plain(attr); text(" = \"x\""); exec(Outcome::Staged, nullptr);
        text("ROLLBACK"); exec(Outcome::Ok, nullptr);
        // a rebuild from zero decodes the whole content
        text("VACUUM"); exec(Outcome::Committed, nullptr);
        text("GET "); plain(id); text(" "); plain(attr); exec(Outcome::Ok, &value);
        text("DELETE "); plain(id); text(" "); plain(attr); exec(Outcome::Committed, nullptr);
        text("DROP "); plain(id); exec(Outcome::Committed, nullptr);
    }
    const uint64_t scanned = scan.count(needles, N, mask, hits);
    size_t left = 0;
    for (size_t i = 0; i < N; ++i) {
        CHECK_EQ(hits[i], size_t(0));
        if (hits[i]) std::printf("  RESIDUE: %s found %zu time(s)\n", needles[i].what, hits[i]);
        left += hits[i];
    }
    CHECK(scanned > (1u << 20));                              // the scan really looked at memory

    // Negative controls: the scan must find copies that are deliberately left behind in the
    // ordinary heap, in a large block and on the stack - short needles as well as the long one.
    // Without them a blind scan would pass.
    std::vector<char>* small_leak = new std::vector<char>();
    small_leak->reserve(64);
    for (uint8_t b : value) small_leak->push_back(char(b ^ mask));
    std::vector<char>* big_leak = new std::vector<char>(size_t(3) << 20, '.');
    for (size_t i = 0; i < value.size(); ++i) (*big_leak)[(size_t(1) << 20) + i] = char(value[i] ^ mask);
    for (size_t i = 0; i < binary.size(); ++i) (*big_leak)[(size_t(2) << 20) + i] = char(binary[i] ^ mask);
    volatile char stack_leak[64];
    for (size_t i = 0; i < value.size(); ++i) stack_leak[i] = char(value[i] ^ mask);
    scan.count(needles, N, mask, control);
    for (size_t i = 0; i < 4; ++i) CHECK_EQ(control[i], size_t(3));   // the value and each of its parts: three copies
    CHECK_EQ(control[7], size_t(1));                          // the eight bytes of the integer: one copy
    CHECK_EQ(control[4] + control[5] + control[6], size_t(0));   // nothing that was not planted
    CHECK(stack_leak[0] != 0);                                // still there while the scan ran
    for (size_t i = 0; i < value.size(); ++i) stack_leak[i] = 0;
    std::fill(small_leak->begin(), small_leak->end(), char(0));
    std::fill(big_leak->begin(), big_leak->end(), char(0));
    delete small_leak;
    delete big_leak;
    scan.count(needles, N, mask, after);
    size_t after_total = 0;
    for (size_t i = 0; i < N; ++i) after_total += after[i];
    CHECK_EQ(after_total, size_t(0));                         // and nothing once the controls are wiped

    // What a missing overwrite would leave is a copy in memory that was freed as it was: the
    // scan must see that too. Checked where the allocator is known to keep such a block as it
    // is (glibc: a small block goes to a per-thread cache; only its first 16 bytes are reused).
    for (size_t i = 0; i < N; ++i) freed[i] = 0;
#if defined(__GLIBC__)
    {
        char* gone = static_cast<char*>(::operator new(1000));
        std::memset(gone, '.', 1000);
        for (size_t i = 0; i < value.size(); ++i) gone[500 + i] = char(value[i] ^ mask);
        ::operator delete(gone);
        scan.count(needles, N, mask, freed);
        CHECK(freed[0] >= 1 && freed[2] >= 1);
    }
#endif
    // A worker that ends without overwriting its stack leaves what it handled there: the scan
    // must see that as well (glibc keeps the stacks of ended threads for reuse).
    size_t ended = 0;
#if defined(__GLIBC__)
    if (workers) {
        std::thread careless([&]() {
            volatile char frame[2048];
            for (size_t i = 0; i < sizeof(frame); ++i) frame[i] = '.';
            for (size_t i = 0; i < value.size(); ++i) frame[1000 + i] = char(value[i] ^ mask);
        });
        careless.join();
        scan.count(needles, N, mask, freed);
        ended = freed[0];
        CHECK(ended >= 2);                                    // this one and the block freed above
    }
#endif
    std::printf("  %s: %d statements stored, returned, refused, rolled back, rebuilt and deleted a string, an integer, an id and an attribute name;\n"
                "  copies of any of them (or of a 16- or 24-byte part) left in process memory afterwards: %zu (%llu MiB scanned)\n"
                "  controls: 3 deliberate live copies found %zu times, after wiping them %zu\n",
                workers ? "6 threads" : "one thread", statements, left, static_cast<unsigned long long>(scanned >> 20), control[0], after_total);
#if defined(__GLIBC__)
    std::printf("  a copy in freed, un-wiped memory: found %zu time(s)\n", freed[0]);
    if (workers) std::printf("  a copy on the stack of an ended thread that did not overwrite it: found (%zu copies in all)\n", ended);
#else
    (void)ended;
    std::printf("  copies in freed memory and on the stack of an ended thread as controls: not checked with this C library\n");
#endif
    std::printf("  sensitive allocations so far: %llu, page-lock refusals: %llu\n",
                static_cast<unsigned long long>(secure_stats().allocations.load()),
                static_cast<unsigned long long>(secure_stats().lock_failures.load()));
}

// ---------------------------------------------------------------- tests: added after the design review

// Every accepted name and value must survive the trip through the quoted syntax in both
// directions, byte for byte, and must never break a result line.
// The always-escaped set of FORMAT.md 9 as a table of ranges, written independently of text.cpp.
static bool must_be_escaped(uint32_t cp) {
    static const uint32_t ranges[][2] = {
        {0x0000, 0x001F}, {0x007F, 0x00A0}, {0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160}, {0x1680, 0x1680},
        {0x17B4, 0x17B5}, {0x180B, 0x180F}, {0x2000, 0x200F}, {0x2028, 0x202F}, {0x205F, 0x206F}, {0x2800, 0x2800}, {0x3000, 0x3000},
        {0x3164, 0x3164}, {0xFE00, 0xFE0F}, {0xFEFF, 0xFEFF}, {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFFB}, {0x13430, 0x1343F},
        {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A}, {0xE0000, 0xE0FFF},
    };
    for (const auto& r : ranges) {
        if (cp >= r[0] && cp <= r[1]) return true;
    }
    return false;
}

// One result line without its final line feed: well-formed UTF-8 in which no character of
// the always-escaped set appears raw (and nothing above U+007E in --ascii mode).
static bool line_is_clean(const std::string& s, bool ascii) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(s.data());
    for (size_t i = 0; i < s.size();) {
        uint32_t cp = 0;
        const size_t n = utf8_decode(p + i, s.size() - i, &cp);
        if (n == 0 || must_be_escaped(cp) || (ascii && cp > 0x7E)) return false;
        i += n;
    }
    return true;
}

static void test_roundtrip_text() {
    auto a = make("roundtrip.ndb");
    if (!a) { CHECK(false); return; }
    Session s(*a, SessionOptions());
    SessionOptions so;
    so.ascii = true;
    Session sa(*a, so);
    std::mt19937_64 rng(g_seed + 77);
    auto random_text = [&](size_t max_len, bool name) {
        static const uint32_t specials[] = {'"', '\\', ' ', '=', '<', '>', '(', ')', ',', ';', '#', 0x7F, 0x85, 0xA0,
                                            0x2028, 0x2029, 0x200B, 0x202E, 0xFEFF, 0x301, 0x80, 0x9F, 0xAD, 0x61C, 0x200F, 0x202A,
                                            0x2060, 0x2069, 0x206F, 0x3000, 0xFE0F, 0xFFF9, 0xE0001, 0x3164};
        std::string t;
        const size_t n = (name ? 1 : 0) + size_t(rng() % max_len);
        int guard = 0;
        while (t.size() < n && ++guard < 10000) {
            uint32_t cp;
            switch (rng() % 8) {
                case 0: cp = uint32_t(rng() % 0x20); break;                  // C0 control
                case 1: cp = uint32_t(0x20 + rng() % 0x5F); break;           // printable ASCII
                case 2: cp = specials[rng() % (sizeof(specials) / sizeof(specials[0]))]; break;
                case 3: cp = uint32_t(0x80 + rng() % 0x780); break;          // two bytes
                case 4: cp = uint32_t(0x800 + rng() % 0xF800); break;        // three bytes
                case 5: cp = uint32_t(0x10000 + rng() % 0x100000); break;    // four bytes
                default: cp = uint32_t('a' + rng() % 26); break;
            }
            if (cp >= 0xD800 && cp <= 0xDFFF) continue;
            if (name && (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F))) continue;
            SecBytes enc;
            utf8_append(enc, cp);
            if (t.size() + enc.size() > (name ? MAX_NAME : size_t(4000))) break;
            t.append(enc.begin(), enc.end());
        }
        if (name && t.empty()) t = "x";
        return t;
    };
    auto lit = [](const std::string& x, bool ascii) {
        SecBytes o;
        append_quoted(o, reinterpret_cast<const uint8_t*>(x.data()), x.size(), ascii);
        return S(o);
    };
    const int rounds = g_long ? 1500 : (g_smoke ? 40 : 300);
    for (int i = 0; i < rounds; ++i) {
        const std::string id = random_text(40, true), at = random_text(40, true), val = random_text(200, false);
        const bool ascii = (i % 2) == 1;
        Outcome oc = Outcome::Invalid;
        run(s, "SET " + lit(id, ascii) + " " + lit(at, ascii) + " = " + lit(val, ascii), &oc);
        CHECK(oc == Outcome::Committed || oc == Outcome::Unchanged);
        Value v;
        CHECK(a->get(B(id), B(at), &v) == GetResult::Found && v.type == T_STR && S(v.s) == val);
        const std::string shown = run(ascii ? sa : s, "GET " + lit(id, false) + " " + lit(at, false));
        CHECK_TEXT(shown, "OK " + lit(id, ascii) + "." + lit(at, ascii) + " = " + lit(val, ascii) + "\n");
        CHECK(std::count(shown.begin(), shown.end(), '\n') == 1);
        CHECK(!shown.empty() && line_is_clean(shown.substr(0, shown.size() - 1), ascii));
    }
    // a value built to look like another result line stays inside its own literal
    Outcome oc = Outcome::Invalid;
    run(s, "SET forger note = \"Trieste\\n  \\\"Stipendio\\\" = 99999\\nOK COUNT = 7\"", &oc);
    CHECK(oc == Outcome::Committed);
    const std::string all = run(s, "GET forger");
    CHECK_TEXT(all, "OK entity \"forger\" has 1 attribute\n  \"note\" = \"Trieste\\n  \\\"Stipendio\\\" = 99999\\nOK COUNT = 7\"\n");
}

static void test_superposition_floor_and_reserved_names() {
    // even the empty archive is trained on a quarter of its rows' worth of cells
    auto a = make("floor.ndb");
    if (!a) { CHECK(false); return; }
    Stats st = a->stats();
    CHECK_EQ(st.root.n_cells, uint64_t(1));
    CHECK_EQ(st.fillers, uint64_t(15));
    CHECK(st.trained_load >= 0.25);
    CHECK_EQ(fillers_stored(*a), size_t(15));                 // not arithmetic: each filler is read from the weights
    // No input row of the empty archive is a copy of the root cell. A cell trained alone would
    // leave one in each of its 32 rows: 32 times the weights of a row, with the sign of the
    // input, would then read as the cell.
    {
        const Weights& w = a->weights();
        SecBytes addr;
        addr_root(addr);
        Features f;
        uint8_t target[TARGET];
        derive_features(a->keys(), w.shape(), address_digest(a->keys(), addr.data(), addr.size()), f);
        forward(w, f, target);
        size_t used_rows = 0, copies = 0;
        int best = 0;
        for (uint32_t r = 0; r < w.shape().rows(); ++r) {
            bool any = false;
            for (uint32_t i = 0; i < N_OUT; ++i) any = any || w.row(r)[i] != 0;
            used_rows += any;
        }
        for (uint32_t j = 0; j < 32; ++j) {
            int same = 0;
            for (uint32_t i = 0; i < N_OUT; ++i) {
                const int x = w.row(f.row[j] & 0x7fffffffu)[i] * ((f.row[j] >> 31) ? -32 : 32);
                same += std::max(0L, std::min(255L, floor_div(long(x) + 16384, 128))) == long(target[i]);
            }
            best = std::max(best, same);
            copies += same == int(N_OUT);
        }
        CHECK(used_rows > 32);                 // more rows in use than one cell addresses
        CHECK_EQ(copies, size_t(0));
        CHECK(best <= 8);
        std::printf("  empty archive: %zu of %u rows in use; read from one of its 32 rows alone, at most %d of the 32 bytes of the root cell are right\n",
                    used_rows, unsigned(w.shape().rows()), best);
    }
    // fillers never open as cells and are never reachable
    CHECK_EQ(a->verify().n_cells, uint64_t(1));
    NameList ids;
    a->list_entities(&ids);
    CHECK(ids.empty());
    a.reset();

    // The floor is kept by commits as well: incremental ones that fall below it, and rebuilds.
    {
        auto f = make("fillers.ndb");
        if (!f) { CHECK(false); return; }
        for (int i = 0; i < 40; ++i) CHECK(f->stage_set(B("f" + std::to_string(i)), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(f->commit().kind == CommitReport::Committed);   // 161 cells in 512 rows: above the floor of 128
        CHECK_EQ(f->stats().fillers, uint64_t(0));
        uint64_t most = 0;
        for (int i = 0; i < 20; ++i) {
            CHECK(f->stage_drop(B("f" + std::to_string(i))).code == StageCode::Ok);
            const CommitReport r = f->commit();
            CHECK(r.kind == CommitReport::Committed && !r.rebuilt);
            const Stats fs_now = f->stats();
            CHECK_EQ(fs_now.root.n_cells + fs_now.fillers, std::max<uint64_t>(fs_now.root.n_cells, 128));
            CHECK_EQ(fillers_stored(*f), size_t(fs_now.fillers));
            most = std::max(most, fs_now.fillers);
        }
        CHECK_EQ(most, uint64_t(47));                         // 81 cells left: 47 fillers, added a few at a time
        CHECK(f->vacuum().kind == CommitReport::Committed);   // rebuilt at 256 rows: 81 cells, above that floor
        CHECK_EQ(fillers_stored(*f), size_t(f->stats().fillers));
        auto g = make("fillers_small.ndb");
        if (!g) { CHECK(false); return; }
        CHECK(g->stage_set(B("one"), B("v"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(g->commit().kind == CommitReport::Committed);
        CHECK(g->vacuum().kind == CommitReport::Committed);   // 5 cells in 64 rows: 11 fillers trained from zero
        CHECK_EQ(g->stats().fillers, uint64_t(11));
        CHECK_EQ(fillers_stored(*g), size_t(11));
    }

    // reserved names and bad passphrases are refused at creation
    CreateParams cp;
    cp.kdf_logN = 10;
    std::string err;
    CHECK(Archive::create(path_of("thing.tmp"), PASS(), cp, Options(), &err) == nullptr);
    CHECK(Archive::create(path_of("thing.LOCK"), PASS(), cp, Options(), &err) == nullptr);
    CHECK(!fs::exists(path_of("thing.tmp")) && !fs::exists(path_of("thing.LOCK")));
    remove_archive(path_of("nopass.ndb"));
    CHECK(Archive::create(path_of("nopass.ndb"), SecBytes(), cp, Options(), &err) == nullptr);
    CHECK(Archive::create(path_of("nopass.ndb"), SB("\xFF\xFE"), cp, Options(), &err) == nullptr);
    CHECK(!fs::exists(path_of("nopass.ndb")));
    cp.kdf_logN = 19;
    CHECK(Archive::create(path_of("nopass.ndb"), PASS(), cp, Options(), &err) == nullptr);
}

static void test_external_change_and_leftovers() {
    RModel m;
    auto a = make("ext.ndb");
    if (!a) { CHECK(false); return; }
    load_example(*a, m);
    const std::string path = path_of("ext.ndb");
    {
        auto o = make("other.ndb");                       // another archive under the same passphrase
        if (!o) { CHECK(false); return; }
        CHECK(o->stage_set(B("x"), B("y"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(o->commit().kind == CommitReport::Committed);
        CHECK(o->archive_id() != a->archive_id());        // different salt, different identity
    }
    const std::vector<uint8_t> other = file_bytes(path_of("other.ndb"));
    // The file is replaced underneath the open session (a restore, a sync tool, another program).
    write_bytes(path, other);
    CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
    const CommitReport r = a->commit();
    CHECK(r.kind == CommitReport::Rejected);
    CHECK_HAS(r.reason, "changed on disk");
    CHECK(file_bytes(path) == other);                     // the foreign file was not overwritten
    CHECK(!fs::exists(path + ".tmp"));
    CHECK(a->failed());                                   // the session describes a superseded archive: no more answers
    bool refused = false;
    try { a->root(); } catch (const ArchiveError&) { refused = true; }
    CHECK(refused);
    a.reset();

    // A leftover temporary file is discarded only by an open that authenticates the archive.
    RModel m2;
    {
        auto b = make("left.ndb");
        if (!b) { CHECK(false); return; }
        load_example(*b, m2);
    }
    const std::string lp = path_of("left.ndb");
    {
        const std::vector<uint8_t> whole = file_bytes(lp);
        write_bytes(lp + ".tmp", std::vector<uint8_t>(whole.begin(), whole.begin() + 777));   // an interrupted write
    }
    OpenStatus st = OpenStatus::Ok;
    const SecBytes wrong = SB("not the passphrase");
    CHECK(reopen("left.ndb", Options(), &st, &wrong) == nullptr && st == OpenStatus::WrongPassphrase);
    CHECK(fs::exists(lp + ".tmp"));
    {
        auto b = reopen("left.ndb", Options(), &st);
        CHECK(b && st == OpenStatus::Ok && !b->open_note().empty());
        CHECK(!fs::exists(lp + ".tmp"));
        CHECK(b && same_as_model(*b, m2));
    }

    // A diverged copy at the same generation has the same 128-byte header: only the
    // authentication code tells the two apart.
    {
        RModel fm;
        {
            auto f = make("fork.ndb");
            if (!f) { CHECK(false); return; }
            load_example(*f, fm);
        }
        std::error_code ec;
        remove_archive(path_of("fork_b.ndb"));
        fs::copy_file(path_of("fork.ndb"), path_of("fork_b.ndb"), ec);
        CHECK(!ec);
        {
            auto replica = reopen("fork_b.ndb");
            if (!replica) { CHECK(false); return; }
            CHECK(replica->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(50)), WriteMode::Upsert).code == StageCode::Ok);
            const CommitReport rc = replica->commit();
            CHECK(rc.kind == CommitReport::Committed && !rc.rebuilt);
        }
        auto mine = reopen("fork.ndb");
        if (!mine) { CHECK(false); return; }
        CHECK(mine->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(60)), WriteMode::Upsert).code == StageCode::Ok);
        const CommitReport rm = mine->commit();
        CHECK(rm.kind == CommitReport::Committed && !rm.rebuilt);
        const std::vector<uint8_t> fa = file_bytes(path_of("fork.ndb")), fb = file_bytes(path_of("fork_b.ndb"));
        CHECK(fa.size() == fb.size() && fa.size() > 160 && std::equal(fa.begin(), fa.begin() + 128, fb.begin()) && fa != fb);
        write_bytes(path_of("fork.ndb"), fb);                 // a sync tool brings in the other replica's file
        CHECK(mine->stage_set(B("Anna"), B("Et\xC3\xA0"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
        const CommitReport rr = mine->commit();
        CHECK(rr.kind == CommitReport::Rejected && rr.session_ended);
        CHECK_HAS(rr.reason, "changed on disk");
        CHECK(file_bytes(path_of("fork.ndb")) == fb);         // the other replica's change was not overwritten
        CHECK(mine->failed());
        // a commit with nothing staged makes the same check (FORMAT.md 7 step 0 comes first)
        auto idle = reopen("fork_b.ndb");
        if (!idle) { CHECK(false); return; }
        write_bytes(path_of("fork_b.ndb"), fa);
        const CommitReport ri = idle->commit();
        CHECK(ri.kind == CommitReport::Rejected && ri.session_ended && idle->failed());
        Session s(*idle, SessionOptions());
        Outcome oc = Outcome::Ok;
        CHECK_HAS(run(s, "GET Marco", &oc), "ARCHIVE_ERROR");
    }
    // through the statement language the stale session ends with an archive error
    {
        RModel sm;
        auto t = make("stale.ndb");
        if (!t) { CHECK(false); return; }
        load_example(*t, sm);
        write_bytes(path_of("stale.ndb"), other);
        Session s(*t, SessionOptions());
        Outcome oc = Outcome::Ok;
        const std::string line = run(s, "SET Marco Peso = 70", &oc);
        CHECK(oc == Outcome::ArchiveError);
        CHECK_TEXT(line, "REJECTED the archive file changed on disk since this session read it; reopen it; "
                         "nothing was written and this session gives no further answers\n");
        CHECK_HAS(run(s, "GET Marco", &oc), "ARCHIVE_ERROR");
    }
    // A foreign file with the name of the temporary file blocks a commit, and a create, untouched.
    {
        RModel bm;
        auto t = make("blocked.ndb");
        if (!t) { CHECK(false); return; }
        load_example(*t, bm);
        const std::string tp = path_of("blocked.ndb");
        const std::vector<uint8_t> junk(1000, 0xAB), before = file_bytes(tp);
        write_bytes(tp + ".tmp", junk);
        CHECK(t->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(77)), WriteMode::Upsert).code == StageCode::Ok);
        CommitReport rb = t->commit();
        CHECK(rb.kind == CommitReport::Rejected && !rb.session_ended);
        CHECK_HAS(rb.reason, "in the way");
        CHECK(file_bytes(tp + ".tmp") == junk);
        CHECK(file_bytes(tp) == before);
        CHECK(!t->failed() && same_as_model(*t, bm));
        fs::remove(tp + ".tmp");
        CHECK(t->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(77)), WriteMode::Upsert).code == StageCode::Ok);
        bm["Marco"]["Et\xC3\xA0"] = RI(77);
        rb = t->commit();
        CHECK(rb.kind == CommitReport::Committed);
        CHECK(same_as_model(*t, bm));

        const std::string np = path_of("blocked_new.ndb");
        remove_archive(np);
        write_bytes(np + ".tmp", junk);
        CreateParams cp;
        cp.kdf_logN = 10;
        std::string err;
        CHECK(Archive::create(np, PASS(), cp, Options(), &err) == nullptr);
        CHECK_HAS(err, "in the way");
        CHECK(file_bytes(np + ".tmp") == junk);
        CHECK(!fs::exists(np));
        fs::remove(np + ".tmp");
    }
    // The archive file goes away between the writing of the temporary file and the replace
    // (FORMAT.md 7 step 7): nothing is put in its place.
    {
        RModel mm;
        auto t = make("moved.ndb");
        if (!t) { CHECK(false); return; }
        load_example(*t, mm);
        const std::string mp = path_of("moved.ndb");
        const std::vector<uint8_t> before = file_bytes(mp);
        std::error_code ec;
        fs::remove(mp + ".moved", ec);
        testhook::arm("move_archive_before_replace");
        CHECK(t->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(77)), WriteMode::Upsert).code == StageCode::Ok);
        const CommitReport rv = t->commit();
        testhook::arm("");
        CHECK(rv.kind == CommitReport::Rejected && rv.session_ended);
        CHECK_HAS(rv.reason, "changed on disk");
        CHECK(t->failed());
        CHECK(!fs::exists(mp + ".tmp") && !fs::exists(mp));
        CHECK(file_bytes(mp + ".moved") == before);
        fs::remove(mp + ".moved", ec);
    }
}

// ---------------------------------------------------------------- tests: measurable properties claimed in DESIGN.md

static bool by_digest(const Constraint& a, const Constraint& b) { return a.digest < b.digest; }

static void random_cells(const Keys& keys, size_t n, uint64_t seed, bool sealed, ConstraintList& out) {
    std::mt19937_64 rng(seed);
    out.resize(n);
    for (size_t i = 0; i < n; ++i) {
        uint8_t addr[12];
        for (uint8_t& b : addr) b = uint8_t(rng());
        out[i].digest = address_digest(keys, addr, sizeof(addr));
        if (sealed) {
            uint8_t p[PAYLOAD];
            for (uint8_t& b : p) b = uint8_t(rng());
            seal(keys, out[i].digest, p, out[i].target);
        } else {
            for (uint8_t& b : out[i].target) b = uint8_t(rng());
        }
        out[i].fresh = true;
    }
    std::sort(out.begin(), out.end(), by_digest);
}

// DESIGN.md 3.2: what separates this memory from a table (one record, one place) and what it
// has in common with a code without redundancy. The thresholds are deliberately loose; the
// measured values are printed.
static void test_storage_character() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(13 * i + 3);
    Keys keys;
    keys.derive(master);
    Shape s;
    s.k = 32;
    s.rho = 8;                                                // 8192 input rows
    for (double load : {0.25, 0.5}) {
        const size_t n = size_t(load * double(s.rows()));
        ConstraintList cons;
        random_cells(keys, n, 4000 + n, false, cons);
        std::vector<Features> feats(n);
        for (size_t i = 0; i < n; ++i) derive_features(keys, s, cons[i].digest, feats[i]);
        auto sign_of = [&](size_t i, uint32_t j) { return (feats[i].row[j] >> 31) ? -1 : 1; };
        auto row_of = [&](size_t i, uint32_t j) { return size_t(feats[i].row[j] & 0x7fffffffu); };
        // how a set of weights reads, from the first rows_used rows of each cell
        struct Reading { size_t cells = 0; double bytes = 0, distance = 0, top_bit = 0; };
        auto read_all = [&](const Weights& w, uint32_t rows_used) {
            Reading r;
            uint64_t right = 0, dist = 0, top = 0;
            for (size_t i = 0; i < n; ++i) {
                int32_t sums[N_OUT] = {};
                for (uint32_t j = 0; j < rows_used; ++j) for (uint32_t b = 0; b < N_OUT; ++b) sums[b] += sign_of(i, j) * w.row(uint32_t(row_of(i, j)))[b];
                bool all = true;
                for (uint32_t b = 0; b < N_OUT; ++b) {
                    const long v = std::max(0L, std::min(255L, floor_div(long(sums[b]) + 16384, 128))), t = cons[i].target[b];
                    right += v == t;
                    dist += uint64_t(std::labs(v - t));
                    top += (v >= 128) == (t >= 128);
                    all = all && v == t;
                }
                r.cells += all;
            }
            const double total = double(n) * N_OUT;
            r.bytes = double(right) / total; r.distance = double(dist) / total; r.top_bit = double(top) / total;
            return r;
        };

        // T1: a single write of each cell, without looking at what is there, does not store the data
        Weights once(s);
        for (size_t i = 0; i < n; ++i) for (uint32_t j = 0; j < s.k; ++j) for (uint32_t b = 0; b < N_OUT; ++b) {
            int16_t& x = once.data()[row_of(i, j) * N_OUT + b];
            const long step = floor_div(128 * long(cons[i].target[b]) - 16384 + 64 + 16, 32);     // alone, this puts the sum at the centre
            x = int16_t(std::max(-32767L, std::min(32767L, long(x) + sign_of(i, j) * step)));
        }
        const Reading t1 = read_all(once, 32);
        CHECK(double(t1.cells) / double(n) < 0.01);
        CHECK(t1.bytes < 0.10);

        Weights w(s);
        const TrainResult tr = train(w, keys, cons, 0);
        CHECK(tr.ok());
        CHECK(tr.epochs > 2);                                 // more than one corrective pass was needed

        // T2: rows are shared; one weight says almost nothing about the byte it helps to store
        std::vector<uint32_t> share(size_t(s.rows()), 0);
        for (size_t i = 0; i < n; ++i) for (uint32_t j = 0; j < s.k; ++j) ++share[row_of(i, j)];
        size_t exclusive = 0, owners = 0;
        for (uint32_t c : share) exclusive += c == 1;
        for (size_t i = 0; i < n; ++i) {
            bool has = false;
            for (uint32_t j = 0; j < s.k; ++j) has = has || share[row_of(i, j)] == 1;
            owners += has;
        }
        double sxy = 0, sxx = 0, syy = 0;
        uint64_t agree = 0, total = 0;
        for (size_t i = 0; i < n; i += 5) for (uint32_t j = 0; j < s.k; ++j) for (uint32_t b = 0; b < N_OUT; ++b) {
            const double x = sign_of(i, j) * w.row(uint32_t(row_of(i, j)))[b], y = double(cons[i].target[b]) - 127.5;
            sxy += x * y; sxx += x * x; syy += y * y;
            agree += (x > 0) == (y > 0); ++total;
        }
        const double t2_rows = double(exclusive) / double(s.rows()), t2_agree = double(agree) / double(total), t2_corr = sxy / std::sqrt(sxx * syy);
        CHECK(t2_rows < 0.01);
        CHECK(t2_agree > 0.5 && t2_agree < 0.75);
        CHECK(t2_corr > 0 && t2_corr < 0.5);

        // T4: a cell needs all of its rows; from part of them it is not readable, but the bytes
        // that come out are near the stored ones
        const Reading full = read_all(w, 32), most = read_all(w, 31), half = read_all(w, 16);
        CHECK_EQ(full.cells, n);                              // all rows: exact, always
        CHECK(double(most.cells) / double(n) < 0.05);         // no redundancy: one missing row makes the cell unreadable
        CHECK(most.distance > 0 && most.distance < 25);       // of 256 levels; a network that holds nothing is 64 away
        CHECK(most.top_bit > 0.9 && half.top_bit > 0.6);

        // T3: one more cell forces corrections in all the others
        double corrections = 0, rows_changed = 0, weights_changed = 0, cells_corrected = 0;
        const int trials = 5;
        for (int t = 0; t < trials; ++t) {
            ConstraintList more = cons;
            for (Constraint& c : more) c.fresh = false;
            ConstraintList extra;
            random_cells(keys, 1, 900000 + uint64_t(t) + n, false, extra);
            more.push_back(extra[0]);
            std::sort(more.begin(), more.end(), by_digest);
            Weights w2 = w;
            const TrainResult r2 = train(w2, keys, more, 1);
            CHECK(r2.ok());
            size_t changed = 0, single = 0;
            for (uint32_t r = 0; r < s.rows(); ++r) {
                size_t here = 0;
                for (uint32_t b = 0; b < N_OUT; ++b) here += w.row(r)[b] != w2.row(r)[b];
                changed += here != 0;
                single += here;
            }
            corrections += double(r2.updates);
            rows_changed += double(changed);
            weights_changed += double(single);
            // which cells were corrected at least once: from the literal loop, which gives the same weights
            Weights w3 = w;
            uint32_t passes = 0;
            std::vector<char> touched(more.size(), 0);
            CHECK(reference_train(w3, keys, more, &passes, nullptr, 500, &touched) && std::memcmp(w2.data(), w3.data(), w2.bytes()) == 0);
            cells_corrected += double(std::count(touched.begin(), touched.end(), char(1)) - 1);
        }
        const double t3_corr = corrections / trials, t3_rows = rows_changed / trials / double(s.rows()), t3_weights = weights_changed / trials / double(w.count());
        const double t3_cells = cells_corrected / trials / double(n);
        CHECK(t3_cells > 0.9);
        CHECK(t3_rows > 0.9 && t3_weights > 0.5);

        // T5: training approaches the stored bytes gradually: the mean error falls from pass to pass,
        // long before any cell is exact. A network that holds nothing reads 128 everywhere.
        struct Point { uint32_t passes; double distance, exact; };
        std::vector<Point> curve;
        const double untrained = read_all(Weights(s), 32).distance;
        CHECK(untrained > 60 && untrained < 68);
        for (uint32_t passes : {1u, 2u, 4u, 8u, 16u}) {
            Weights part(s);
            uint32_t done = 0;
            (void)reference_train(part, keys, cons, &done, nullptr, passes);
            const Reading now = read_all(part, 32);
            CHECK(now.distance < (curve.empty() ? untrained : curve.back().distance) || curve.back().distance == 0);
            curve.push_back({passes, now.distance, double(now.cells) / double(n)});
        }
        CHECK(curve.front().distance > 5 && curve.back().distance < 0.5);

        std::printf("  load %.2f (%zu cells in %llu rows; trained in %u passes, %llu corrections):\n", load, n,
                    static_cast<unsigned long long>(s.rows()), tr.epochs, static_cast<unsigned long long>(tr.updates));
        std::printf("    T1 one write per cell, no correction: %.2f%% of cells exact, %.2f%% of bytes wrong\n", 100.0 * double(t1.cells) / double(n), 100 * (1 - t1.bytes));
        std::printf("    T2 rows used by exactly one cell: %.3f%% (cells owning such a row: %.2f%%); one weight and its byte: correlation %.2f, top bit right %.1f%%\n",
                    100 * t2_rows, 100.0 * double(owners) / double(n), t2_corr, 100 * t2_agree);
        std::printf("    T3 inserting one cell: %.1f%% of the other cells corrected (%.0f corrections in all), %.1f%% of all rows and %.1f%% of all weights changed\n", 100 * t3_cells, t3_corr, 100 * t3_rows, 100 * t3_weights);
        std::printf("    T4 read from 31 of 32 rows: %.2f%% of cells exact, %.1f%% of bytes; mean distance %.1f of 256 levels, top bit wrong %.1f%%; from 16 rows: distance %.1f, top bit wrong %.1f%%\n",
                    100.0 * double(most.cells) / double(n), 100 * most.bytes, most.distance, 100 * (1 - most.top_bit), half.distance, 100 * (1 - half.top_bit));
        std::printf("    T5 mean distance from the stored byte (untrained: %.1f) after passes 1, 2, 4, 8, 16:", untrained);
        for (const Point& p : curve) std::printf(" %.2f", p.distance);
        std::printf(" levels; cells exact:");
        for (const Point& p : curve) std::printf(" %.1f%%", 100 * p.exact);
        std::printf("\n");
    }
}

// Largest absolute correlation between two output columns of the weight matrix. Uses the
// weights only: this is what someone holding the file, and no key, can compute.
static double max_column_correlation(const Weights& w, int* pairs_above, double threshold) {
    const size_t rows = size_t(w.shape().rows());
    std::vector<double> gram(size_t(N_OUT) * N_OUT, 0.0);
    for (size_t r = 0; r < rows; ++r) {
        const int16_t* row = w.row(uint32_t(r));
        for (uint32_t a = 0; a < N_OUT; ++a) {
            if (row[a] == 0) continue;
            const double x = row[a];
            double* g = &gram[size_t(a) * N_OUT];
            for (uint32_t b = a; b < N_OUT; ++b) g[b] += x * row[b];
        }
    }
    double mx = 0;
    *pairs_above = 0;
    for (uint32_t a = 0; a < N_OUT; ++a) {
        for (uint32_t b = a + 1; b < N_OUT; ++b) {
            const double na = gram[size_t(a) * N_OUT + a], nb = gram[size_t(b) * N_OUT + b];
            if (na == 0 || nb == 0) continue;
            const double c = std::fabs(gram[size_t(a) * N_OUT + b] / std::sqrt(na * nb));
            if (c > mx) mx = c;
            if (c > threshold) ++*pairs_above;
        }
    }
    return mx;
}

// Largest absolute correlation between two of the 256 bits of the targets. The weights are a
// function of the targets and of the keyed rows only: what does not show here cannot be put
// into the weights by training. A constant bit counts as correlated: it shows as well.
static double max_bit_correlation(const ConstraintList& cells) {
    const size_t n = cells.size();
    std::vector<std::vector<int8_t>> bit(256, std::vector<int8_t>(n));
    for (size_t i = 0; i < n; ++i) for (int b = 0; b < 256; ++b) bit[size_t(b)][i] = ((cells[i].target[b >> 3] >> (b & 7)) & 1) ? 1 : -1;
    int mx = 0;
    for (int a = 0; a < 256; ++a) {
        int mean = 0;
        for (size_t i = 0; i < n; ++i) mean += bit[size_t(a)][i];
        mx = std::max(mx, std::abs(mean));
        for (int b = a + 1; b < 256; ++b) {
            int dot = 0;
            for (size_t i = 0; i < n; ++i) dot += bit[size_t(a)][i] * bit[size_t(b)][i];
            mx = std::max(mx, std::abs(dot));
        }
    }
    return double(mx) / double(n);
}

// DESIGN.md 7.2: without sealing, regular plaintext shows in the weights; with sealing the
// weights look like those of random data. The first case is the negative control. Correlating
// whole columns sees offsets and linear relations between bytes, not what hides in their low
// bits; the bits of the targets are therefore examined as well, with a seal that leaves the low
// six bits of every byte in clear as the control for that.
static void test_sealing_hides_structure() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(11 * i + 2);
    Keys keys;
    keys.derive(master);
    Shape s;
    s.k = 32;
    s.rho = 7;
    const size_t n = size_t(s.capacity());
    std::mt19937_64 rng(2025);
    ConstraintList sealed(n), plain(n), uniform(n), half(n);
    static const char* words[] = {"Trieste ", "Udine   ", "Gorizia ", "Venezia ", "Milano  ", "Padova  ", "Verona  ", "Roma    "};
    for (size_t i = 0; i < n; ++i) {
        uint8_t addr[12];
        for (uint8_t& b : addr) b = uint8_t(rng());
        const Digest d = address_digest(keys, addr, sizeof(addr));
        uint8_t p[PAYLOAD];
        for (int w = 0; w < 3; ++w) std::memcpy(p + 8 * w, words[rng() % 8], 8);
        sealed[i].digest = plain[i].digest = uniform[i].digest = half[i].digest = d;
        seal(keys, d, p, sealed[i].target);
        std::memcpy(plain[i].target, p, PAYLOAD);              // the naive design: plaintext bytes as targets
        for (size_t j = PAYLOAD; j < TARGET; ++j) plain[i].target[j] = uint8_t(rng());   // random tag bytes
        for (size_t j = 0; j < TARGET; ++j) half[i].target[j] = j < PAYLOAD ? uint8_t((sealed[i].target[j] & 0xC0) | (p[j] & 0x3F)) : sealed[i].target[j];
        for (uint8_t& b : uniform[i].target) b = uint8_t(rng());
    }
    std::sort(sealed.begin(), sealed.end(), by_digest);
    std::sort(plain.begin(), plain.end(), by_digest);
    std::sort(uniform.begin(), uniform.end(), by_digest);
    Weights wp(s), ws(s), wu(s);
    CHECK(train(wp, keys, plain, 0).ok());
    CHECK(train(ws, keys, sealed, 0).ok());
    CHECK(train(wu, keys, uniform, 0).ok());
    int pp = 0, ps = 0, pu = 0;
    const double cp = max_column_correlation(wp, &pp, 0.2);
    const double cs = max_column_correlation(ws, &ps, 0.2);
    const double cu = max_column_correlation(wu, &pu, 0.2);
    CHECK(cp > 0.4);                                           // unsealed: the regularity is visible in the file
    CHECK(pp > 20);
    CHECK(cs < 0.2);                                           // sealed: nothing stands out ...
    CHECK_EQ(ps, 0);
    CHECK(std::fabs(cs - cu) < 0.08);                          // ... and it looks like random data
    const double bp = max_bit_correlation(plain), bh = max_bit_correlation(half), bs = max_bit_correlation(sealed), bu = max_bit_correlation(uniform);
    CHECK(bp > 0.5 && bh > 0.5);
    CHECK(bs < 0.15 && std::fabs(bs - bu) < 0.05);
    std::printf("  largest correlation between two bits of what is trained: plaintext %.3f; a seal that leaves six bits of each byte in clear %.3f; sealed cells %.3f; random bytes %.3f\n", bp, bh, bs, bu);
    std::printf("  largest correlation between two weight columns, computed without any key (2048 cells of text):\n"
                "    plaintext bytes as targets: %.3f (%d of 496 column pairs above 0.2); sealed cells: %.3f (%d); random bytes: %.3f (%d)\n",
                cp, pp, cs, ps, cu, pu);
}

// DESIGN.md 4.4: a never-sealed address passes a t-bit tag with probability 2^-t. The real
// tag has 64 bits, which cannot be measured; 8 and 12 bits can.
static void test_tag_rate() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(7 * i + 9);
    Keys keys;
    keys.derive(master);
    Shape s;
    s.k = 32;
    s.rho = 7;
    ConstraintList cons;
    random_cells(keys, size_t(s.capacity()), 31337, true, cons);
    Weights trained(s), zero(s);
    CHECK(train(trained, keys, cons, 0).ok());
    const uint64_t probes = g_long ? 3000000 : (g_smoke ? 60000 : 400000);
    // The rate is a property of the keyed codec: for an address that was never sealed the
    // expected tag is a fresh pseudo-random value, whatever the weights return. Shown by
    // measuring it on a trained network and on one that holds nothing.
  for (int which = 0; which < 2; ++which) {
    const Weights& w = which == 0 ? trained : zero;
    uint64_t pass8 = 0, pass12 = 0, pass64 = 0;
    std::mt19937_64 rng(5 + uint64_t(which));
    for (uint64_t i = 0; i < probes; ++i) {
        uint8_t addr[16];
        std::memcpy(addr, "absent:", 8);
        const uint64_t x = rng();
        std::memcpy(addr + 8, &x, 8);
        const Digest d = address_digest(keys, addr, sizeof(addr));
        Features f;
        uint8_t raw[TARGET], pad[32], tag[32], p[PAYLOAD];
        derive_features(keys, s, d, f);
        forward(w, f, raw);
        keys.pad.mac2(d.b, 32, raw + PAYLOAD, 8, pad);
        for (size_t j = 0; j < PAYLOAD; ++j) p[j] = uint8_t(raw[j] ^ pad[j]);
        keys.tag.mac2(d.b, 32, p, PAYLOAD, tag);
        uint64_t got = 0, want = 0;
        std::memcpy(&got, raw + PAYLOAD, 8);
        std::memcpy(&want, tag, 8);
        const uint64_t diff = got ^ want;
        pass8 += (diff & 0xFF) == 0;
        pass12 += (diff & 0xFFF) == 0;
        pass64 += open_cell(keys, d, raw, p) ? 1 : 0;          // the real check, as every read makes it
    }
    const double e8 = double(probes) / 256.0, e12 = double(probes) / 4096.0;
    const double sd8 = std::sqrt(e8 * (255.0 / 256.0)), sd12 = std::sqrt(e12 * (4095.0 / 4096.0));
    CHECK(std::fabs(double(pass8) - e8) < 5 * sd8);
    CHECK(std::fabs(double(pass12) - e12) < 5 * sd12);
    CHECK_EQ(pass64, uint64_t(0));
    std::printf("  %llu never-sealed addresses read from %s: accepted by an 8-bit tag %llu (model %.0f +- %.0f), by a 12-bit tag %llu "
                "(model %.1f +- %.1f), by the real 64-bit tag %llu\n",
                static_cast<unsigned long long>(probes), which == 0 ? "a trained network" : "an empty (all-zero) network",
                static_cast<unsigned long long>(pass8), e8, sd8,
                static_cast<unsigned long long>(pass12), e12, sd12, static_cast<unsigned long long>(pass64));
  }
}

// DESIGN.md 9: the cost formulas, checked by counting network reads, with wall-clock times
// printed for information (one run, this machine; not asserted).
static void test_costs() {
    std::vector<int> sizes = {100, 1000, 10000};
    if (g_long) sizes.push_back(40000);
    if (g_smoke) sizes = {100};
    std::printf("  %8s %8s %8s %10s %7s | %8s %6s | %7s %7s %7s | %8s %8s %8s %8s | %7s\n", "entities", "cells", "rows", "file bytes",
                "x raw", "load s", "passes", "get us", "miss us", "noattr", "update s", "insert s", "delete s", "vacuum s", "open s");
    for (int n : sizes) {
        const std::string name = "costs_" + std::to_string(n) + ".ndb";
        auto a = make(name);
        if (!a) { CHECK(false); return; }
        std::mt19937_64 rng(1234 + uint64_t(n));
        static const char* cities[] = {"Trieste", "Udine", "Gorizia", "Pordenone", "Venezia", "Padova", "Verona", "Milano"};
        uint64_t raw = 0;
        double t0 = plat::now_seconds();
        for (int i = 0; i < n; ++i) {
            const std::string id = "person-" + std::to_string(i);
            const std::string nm = "Nome Cognome " + std::to_string(rng() % 100000), city = cities[rng() % 8];
            Value v;
            v.type = T_STR; v.s = SB(nm);
            CHECK(a->stage_set(B(id), B("name"), v, WriteMode::Upsert).code == StageCode::Ok);
            v.s = SB(city);
            CHECK(a->stage_set(B(id), B("city"), v, WriteMode::Upsert).code == StageCode::Ok);
            v.type = T_INT; v.s.clear(); v.i = int64_t(18 + rng() % 60);
            CHECK(a->stage_set(B(id), B("age"), v, WriteMode::Upsert).code == StageCode::Ok);
            v.i = int64_t(1000 + rng() % 4000);
            CHECK(a->stage_set(B(id), B("salary"), v, WriteMode::Upsert).code == StageCode::Ok);
            v.i = int64_t(1990 + rng() % 35);
            CHECK(a->stage_set(B(id), B("year"), v, WriteMode::Upsert).code == StageCode::Ok);
            raw += id.size() + 4 + 4 + 3 + 6 + 4 + nm.size() + city.size() + 3 * 8;   // keys and values themselves
        }
        const CommitReport load = a->commit();
        const double t_load = plat::now_seconds() - t0;
        CHECK(load.kind == CommitReport::Committed);
        const Stats st = a->stats();
        // size: exactly header + 64 bytes per row + MAC, with the smallest power-of-two size that holds the cells
        CHECK_EQ(st.file_bytes, uint64_t(128) + st.shape.rows() * 64 + 32);
        CHECK_EQ(st.file_bytes, uint64_t(fs::file_size(path_of(name))));
        CHECK(st.root.n_cells <= st.shape.rows() / 2 && (st.shape.rho == 1 || st.root.n_cells > st.shape.rows() / 4));
        CHECK_EQ(st.root.n_entities, uint32_t(n));

        // read counts of point lookups (FORMAT.md 5.1 plus the attribute-directory confirmation)
        Value v;
        const std::string some = "person-" + std::to_string(n / 2);
        uint64_t r0 = a->reads();
        CHECK(a->get(B(some), B("salary"), &v) == GetResult::Found);
        CHECK_EQ(a->reads() - r0, uint64_t(5));               // root, entity header, entity slot, fact header, attribute slot
        r0 = a->reads();
        CHECK(a->get(B(some), B("name"), &v) == GetResult::Found);
        CHECK_EQ(a->reads() - r0, uint64_t(5 + value_chunks(v.s.size())));
        r0 = a->reads();
        CHECK(a->get(B(some), B("nothing"), &v) == GetResult::NoAttribute);
        CHECK_EQ(a->reads() - r0, uint64_t(4 + 5));           // ... fact header fails, then the 5 attribute slots are read
        r0 = a->reads();
        CHECK(a->get(B("ghost"), B("salary"), &v) == GetResult::NoEntity);
        CHECK_EQ(a->reads() - r0, uint64_t(2));               // root, entity header fails

        // timings of point lookups
        const int q = 20000;
        std::mt19937_64 qr(99);
        double t1 = plat::now_seconds();
        for (int i = 0; i < q; ++i) a->get(B("person-" + std::to_string(qr() % uint64_t(n))), B("salary"), &v);
        const double us_hit = (plat::now_seconds() - t1) / q * 1e6;
        t1 = plat::now_seconds();
        for (int i = 0; i < q; ++i) a->get(B("ghost-" + std::to_string(qr())), B("salary"), &v);
        const double us_miss = (plat::now_seconds() - t1) / q * 1e6;
        t1 = plat::now_seconds();
        for (int i = 0; i < q; ++i) a->get(B("person-" + std::to_string(qr() % uint64_t(n))), B("nothing"), &v);
        const double us_noattr = (plat::now_seconds() - t1) / q * 1e6;

        // one statement, one commit: the whole archive is collected once and read back once
        const uint64_t cells = st.root.n_cells;
        v.type = T_INT; v.s.clear(); v.i = 123456;
        CHECK(a->stage_set(B(some), B("salary"), v, WriteMode::UpdateOnly).code == StageCode::Ok);
        t1 = plat::now_seconds();
        const CommitReport up = a->commit();
        const double t_update = plat::now_seconds() - t1;
        CHECK(up.kind == CommitReport::Committed && !up.rebuilt);
        CHECK_EQ(up.reads, 2 * cells + 1 + up.fillers);       // collect N, old root 1, verifying traversal N, fillers
        v.i = 40;
        CHECK(a->stage_set(B("newcomer"), B("age"), v, WriteMode::InsertOnly).code == StageCode::Ok);
        t1 = plat::now_seconds();
        const CommitReport ins = a->commit();
        const double t_insert = plat::now_seconds() - t1;
        CHECK(ins.kind == CommitReport::Committed);
        CHECK(a->stage_delete(B("person-0"), B("city")).code == StageCode::Ok);
        t1 = plat::now_seconds();
        const CommitReport del = a->commit();
        const double t_delete = plat::now_seconds() - t1;
        CHECK(del.kind == CommitReport::Committed && del.scrubbed >= 2);
        t1 = plat::now_seconds();
        const CommitReport vac = a->vacuum();
        const double t_vacuum = plat::now_seconds() - t1;
        CHECK(vac.kind == CommitReport::Committed && vac.rebuilt);
        a.reset();
        t1 = plat::now_seconds();
        a = reopen(name);
        const double t_open = plat::now_seconds() - t1;
        CHECK(a != nullptr);
        if (a) a->verify();
        std::printf("  %8d %8llu %8llu %10llu %7.1f | %8.3f %6u | %7.2f %7.2f %7.2f | %8.3f %8.3f %8.3f %8.3f | %7.3f\n", n,
                    static_cast<unsigned long long>(cells), static_cast<unsigned long long>(st.shape.rows()),
                    static_cast<unsigned long long>(st.file_bytes), double(st.file_bytes) / double(raw), t_load, load.epochs, us_hit,
                    us_miss, us_noattr, t_update, t_insert, t_delete, t_vacuum, t_open);
        std::printf("           load commit: collect %.3f s, train %.3f s (%llu corrections), verify %.3f s, save %.3f s; raw key+value bytes %llu; "
                    "max |w| %d, rms %.2f; update commit: %llu reads, %u passes\n",
                    load.t_collect, load.t_train, static_cast<unsigned long long>(load.updates), load.t_verify, load.t_save,
                    static_cast<unsigned long long>(raw), st.max_abs_weight, st.weight_rms, static_cast<unsigned long long>(up.reads), up.epochs);
        std::fflush(stdout);
        a.reset();
        remove_archive(path_of(name));
    }
    {   // the archives above use a cheap key derivation; this is what opening costs by default
        const std::string path = path_of("default_kdf.ndb");
        remove_archive(path);
        std::string err;
        CHECK(Archive::create(path, PASS(), CreateParams(), Options(), &err) != nullptr);
        double best = 0;
        for (int i = 0; i < 5; ++i) {
            const double t = plat::now_seconds();
            CHECK(reopen("default_kdf.ndb") != nullptr);
            const double took = plat::now_seconds() - t;
            if (i == 0 || took < best) best = took;
        }
        std::printf("  opening an empty archive with the default key derivation (N = 2^%d): %.3f s, best of 5 (the archives above: N = 2^10)\n",
                    int(CreateParams().kdf_logN), best);
        remove_archive(path);
    }
    std::printf("  ('x raw' = file size / bytes of the ids, attribute names and values; times are one run on this machine, for orientation;\n"
                "   peak resident memory of the test process so far: %.0f MiB)\n", double(plat::peak_rss_bytes()) / 1048576.0);
}

// ---------------------------------------------------------------- tests: the capacity limit and lesions

// DESIGN.md 4.1 and 9: up to the operating load of 0.5, and up to the 0.625 an incremental
// commit may reach, everything is stored; training then becomes slower and slower; one cell
// per row and more cannot be stored at all, and that is reported.
static void test_capacity_limit() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(i + 1);
    Keys keys;
    keys.derive(master);
    Shape s;
    s.k = 32;
    s.rho = g_smoke ? 4 : 6;                                  // 2048 input rows (512 in smoke mode)
    double first_fail = 0, last_ok = 0;
    std::printf("  %llu rows, random sealed cells, training from zero:\n  %6s %7s | %-18s %6s %10s %7s\n",
                static_cast<unsigned long long>(s.rows()), "load", "cells", "result", "passes", "corrections", "max|w|");
    for (double load = 0.25; load <= 1.501; load += 0.125) {
        const size_t n = size_t(load * double(s.rows()));
        ConstraintList cons;
        random_cells(keys, n, 777 + n, true, cons);
        Weights w(s);
        const TrainResult r = train(w, keys, cons, 0);
        int mx = 0;
        for (size_t i = 0; i < w.count(); ++i) mx = std::max(mx, std::abs(int(w.data()[i])));
        if (r.ok()) {
            // stored means stored: every cell reads back
            size_t bad = 0;
            for (const Constraint& c : cons) {
                Features f;
                uint8_t raw[TARGET];
                derive_features(keys, s, c.digest, f);
                forward(w, f, raw);
                bad += std::memcmp(raw, c.target, TARGET) != 0;
            }
            CHECK_EQ(bad, size_t(0));
            if (first_fail == 0) last_ok = load;
        } else if (first_fail == 0) {
            first_fail = load;
        }
        if (load <= 0.625 + 1e-9) CHECK(r.ok() && mx < W_LIMIT / 2);   // the operating range, far from the weight bound
        if (load > 1.0 + 1e-9) CHECK(!r.ok());                 // more equations than weights per neuron
        std::printf("  %6.3f %7zu | %-18s %6u %10llu %7d\n", load, n,
                    r.ok() ? "stored" : (r.status == TrainResult::Saturated ? "FAIL (saturated)" : "FAIL (no converg.)"),
                    r.epochs, static_cast<unsigned long long>(r.updates), mx);
    }
    CHECK(first_fail > 0);                                     // the limit exists and is reported
    CHECK(first_fail > 0.75);
    CHECK(last_ok >= 0.75);
    std::printf("  first failing load: %.3f (operating limit of the archive: 0.5)\n", first_fail);
}

// What happens to stored cells when weights are destroyed: readable cells are exact, the
// rest are refused by the tag, and a wrong payload is never accepted.
static void test_lesions() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(3 * i + 5);
    Keys keys;
    keys.derive(master);
    Shape s;
    s.k = 32;
    s.rho = g_smoke ? 5 : 7;
    const size_t n = size_t(s.capacity());
    std::mt19937_64 rng(4242);
    struct Cell { Constraint c; uint8_t payload[PAYLOAD]; };
    std::vector<Cell> cells(n);
    for (Cell& x : cells) {
        uint8_t addr[12];
        for (uint8_t& b : addr) b = uint8_t(rng());
        x.c.digest = address_digest(keys, addr, sizeof(addr));
        for (uint8_t& b : x.payload) b = uint8_t(rng());
        seal(keys, x.c.digest, x.payload, x.c.target);
    }
    std::sort(cells.begin(), cells.end(), [](const Cell& a, const Cell& b) { return a.c.digest < b.c.digest; });
    ConstraintList cons;
    for (const Cell& x : cells) cons.push_back(x.c);
    Weights trained(s);
    CHECK(train(trained, keys, cons, 0).ok());
    auto measure = [&](const Weights& w, size_t* exact, size_t* refused, size_t* wrong) {
        *exact = *refused = *wrong = 0;
        for (const Cell& x : cells) {
            Features f;
            uint8_t raw[TARGET], p[PAYLOAD];
            derive_features(keys, s, x.c.digest, f);
            forward(w, f, raw);
            if (!open_cell(keys, x.c.digest, raw, p)) ++*refused;
            else if (std::memcmp(p, x.payload, PAYLOAD) == 0) ++*exact;
            else ++*wrong;
        }
    };
    std::printf("  %zu sealed cells in %llu rows; share of cells after damage:\n  %-30s %8s | %7s %8s %6s\n", n,
                static_cast<unsigned long long>(s.rows()), "damage", "fraction", "exact", "refused", "WRONG");
    size_t total_wrong = 0;
    double exact_at_1pct_rows = 0, exact_at_half_rows = 1;
    for (int mode = 0; mode < 2; ++mode) {
        for (double frac : {0.0, 0.001, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5}) {
            Weights w = trained;
            std::mt19937_64 dr(900 + uint64_t(mode));
            // positions are drawn without replacement: the stated fraction is the fraction destroyed
            const size_t units = mode == 0 ? w.count() : size_t(s.rows());
            const size_t kill = size_t(frac * double(units));
            std::vector<uint32_t> idx(units);
            std::iota(idx.begin(), idx.end(), 0u);
            for (size_t i = 0; i < kill; ++i) {                    // a partial Fisher-Yates shuffle on the test's own generator
                const size_t j = i + size_t(dr() % (units - i));
                std::swap(idx[i], idx[j]);
                if (mode == 0) w.data()[idx[i]] = 0;
                else std::memset(w.data() + size_t(idx[i]) * N_OUT, 0, N_OUT * sizeof(int16_t));
            }
            size_t exact, refused, wrong;
            measure(w, &exact, &refused, &wrong);
            total_wrong += wrong;
            CHECK_EQ(exact + refused + wrong, n);
            if (frac == 0.0) CHECK_EQ(exact, n);
            if (mode == 1 && frac == 0.01) exact_at_1pct_rows = double(exact) / double(n);
            if (mode == 1 && frac == 0.5) exact_at_half_rows = double(exact) / double(n);
            std::printf("  %-30s %7.1f%% | %6.1f%% %7.1f%% %6zu\n", mode == 0 ? "single weights set to zero" : "whole input rows set to zero",
                        100 * frac, 100.0 * double(exact) / double(n), 100.0 * double(refused) / double(n), wrong);
        }
    }
    CHECK_EQ(total_wrong, size_t(0));                          // the 64-bit tag at work: whatever the network returns, a wrong payload is refused
    CHECK(exact_at_1pct_rows > 0.5);                           // losing 1 % of the rows does not lose most cells ...
    CHECK(exact_at_half_rows < 0.5);                           // ... but losing half of them does: there is no private copy
}

// ---------------------------------------------------------------- tests: the declared maximum

// FORMAT.md 2: the largest network has 1 048 576 input rows and holds at most 524 288 live
// cells (a 64 MiB file). Load an archive right up to that size, check it, change it, reopen
// it, and check that going beyond is refused without damage.
static void test_largest_size() {
    if (g_smoke) { std::printf("  skipped at smoke sizes\n"); return; }
    // the two largest networks take larger portions of work per thread than any other test
    for (uint32_t rho : {14u, 15u}) {
        uint8_t master[32];
        for (int i = 0; i < 32; ++i) master[i] = uint8_t(5 * i + 1);
        Keys keys;
        keys.derive(master);
        Shape s;
        s.k = 32;
        s.rho = rho;
        ConstraintList cons;
        random_cells(keys, size_t(s.capacity()), 60000 + rho, false, cons);
        Weights one(s), many(s);
        const TrainResult r1 = train(one, keys, cons, 1), rn = train(many, keys, cons, 0);
        CHECK(r1.ok() && rn.ok() && r1.epochs == rn.epochs && r1.updates == rn.updates && r1.checks == rn.checks && std::memcmp(one.data(), many.data(), one.bytes()) == 0);
        std::printf("  training %zu cells in %llu rows: the same weights on 1 thread (%.2f s) and on %u (%.2f s), %u passes\n", cons.size(),
                    static_cast<unsigned long long>(s.rows()), r1.seconds, rn.threads, rn.seconds, r1.epochs);
    }
    const std::string name = "largest.ndb";
    auto a = make(name);
    if (!a) { CHECK(false); return; }
    static const char* cities[] = {"Trieste", "Udine", "Gorizia", "Pordenone", "Venezia", "Padova", "Verona", "Milano"};
    // the content is a pure function of the entity number, so it can be re-derived for checking
    auto name_of = [](int i) { return "Nome Cognome " + std::to_string((i * 7919) % 100000); };
    auto city_of = [&](int i) { return std::string(cities[(i * 31) % 8]); };
    auto age_of = [](int i) { return int64_t(18 + (i * 13) % 60); };
    auto salary_of = [](int i) { return int64_t(1000 + (i * 97) % 4000); };
    const int n = 40000;
    double t0 = plat::now_seconds();
    for (int i = 0; i < n; ++i) {
        const std::string id = "person-" + std::to_string(i);
        Value v;
        v.type = T_STR; v.s = SB(name_of(i));
        a->stage_set(B(id), B("name"), v, WriteMode::Upsert);
        v.s = SB(city_of(i));
        a->stage_set(B(id), B("city"), v, WriteMode::Upsert);
        v.type = T_INT; v.s.clear(); v.i = age_of(i);
        a->stage_set(B(id), B("age"), v, WriteMode::Upsert);
        v.i = salary_of(i);
        a->stage_set(B(id), B("salary"), v, WriteMode::Upsert);
        v.i = int64_t(1990 + i % 35);
        a->stage_set(B(id), B("year"), v, WriteMode::Upsert);
    }
    const double t_stage = plat::now_seconds() - t0;
    CHECK_EQ(a->staged_ops(), size_t(5) * size_t(n));
    t0 = plat::now_seconds();
    const CommitReport load = a->commit();
    const double t_load = plat::now_seconds() - t0;
    CHECK(load.kind == CommitReport::Committed);
    if (load.kind != CommitReport::Committed) { std::printf("  load rejected: %s\n", load.reason.c_str()); return; }
    Stats st = a->stats();
    CHECK_EQ(st.shape.rho, uint32_t(RHO_MAX));
    CHECK_EQ(st.shape.rows(), uint64_t(1048576));
    CHECK_EQ(st.root.n_entities, uint32_t(n));
    CHECK(st.root.n_cells > 500000 && st.root.n_cells <= 524288);
    CHECK_EQ(st.file_bytes, uint64_t(128) + uint64_t(1048576) * 64 + 32);
    CHECK(st.max_abs_weight <= W_LIMIT);

    // every sampled fact is exact; absent ones are absent
    std::mt19937_64 rng(g_seed + 40000);
    int wrong = 0, ghosts = 0;
    Value v;
    for (int q = 0; q < 3000; ++q) {
        const int i = int(rng() % uint64_t(n));
        const std::string id = "person-" + std::to_string(i);
        if (a->get(B(id), B("salary"), &v) != GetResult::Found || v.type != T_INT || v.i != salary_of(i)) ++wrong;
        if (a->get(B(id), B("name"), &v) != GetResult::Found || v.type != T_STR || S(v.s) != name_of(i)) ++wrong;
        if (a->get(B(id), B("city"), &v) != GetResult::Found || v.type != T_STR || S(v.s) != city_of(i)) ++wrong;
        if (a->get(B(id), B("age"), &v) != GetResult::Found || v.type != T_INT || v.i != age_of(i)) ++wrong;
        if (a->get(B("person-" + std::to_string(n + int(rng() % 1000000))), B("salary"), &v) != GetResult::NoEntity) ++ghosts;
        if (a->get(B(id), B("height"), &v) != GetResult::NoAttribute) ++ghosts;
    }
    CHECK_EQ(wrong, 0);
    CHECK_EQ(ghosts, 0);
    uint64_t reads = 0;
    t0 = plat::now_seconds();
    const Root vr = a->verify(&reads);                      // every live cell, every back-pointer
    const double t_verify = plat::now_seconds() - t0;
    CHECK_EQ(vr.n_cells, st.root.n_cells);
    CHECK_EQ(reads, st.root.n_cells);

    // a change at this size
    v.type = T_INT; v.s.clear(); v.i = -1;
    CHECK(a->stage_set(B("person-123"), B("salary"), v, WriteMode::UpdateOnly).code == StageCode::Ok);
    t0 = plat::now_seconds();
    const CommitReport up = a->commit();
    const double t_update = plat::now_seconds() - t0;
    CHECK(up.kind == CommitReport::Committed && !up.rebuilt);
    CHECK(a->get(B("person-123"), B("salary"), &v) == GetResult::Found && v.i == -1);
    CHECK(a->get(B("person-124"), B("salary"), &v) == GetResult::Found && v.i == salary_of(124));

    // beyond the maximum: refused as a whole, nothing changed
    const std::vector<uint8_t> head_before = [&] {
        std::ifstream f(path_of(name), std::ios::binary);
        std::vector<uint8_t> h(128);
        f.read(reinterpret_cast<char*>(h.data()), 128);
        return h;
    }();
    const uint64_t gen = a->generation();
    for (int i = 0; i < 2000; ++i) {                        // about 10 000 cells: more than the room left
        const std::string id = "overflow-" + std::to_string(i);
        v.type = T_STR; v.s = SB("this entity does not fit any more");
        a->stage_set(B(id), B("note"), v, WriteMode::Upsert);
    }
    const CommitReport over = a->commit();
    CHECK(over.kind == CommitReport::Rejected);
    CHECK_HAS(over.reason, "capacity exhausted");
    CHECK_EQ(a->generation(), gen);
    CHECK(!a->entity_exists(B("overflow-0")));
    CHECK(a->get(B("person-39999"), B("salary"), &v) == GetResult::Found && v.i == salary_of(39999));
    {
        std::ifstream f(path_of(name), std::ios::binary);
        std::vector<uint8_t> h(128);
        f.read(reinterpret_cast<char*>(h.data()), 128);
        CHECK(h == head_before);                             // same generation, same header on disk
    }

    // restart
    a.reset();
    t0 = plat::now_seconds();
    a = reopen(name);
    const double t_open = plat::now_seconds() - t0;
    CHECK(a != nullptr);
    if (a) {
        CHECK_EQ(a->generation(), gen);
        CHECK(a->get(B("person-123"), B("salary"), &v) == GetResult::Found && v.i == -1);
        CHECK(a->get(B("person-20000"), B("name"), &v) == GetResult::Found && S(v.s) == name_of(20000));
        CHECK_EQ(a->root().n_cells, st.root.n_cells);
        // the largest incremental commit there can be: so many entities replaced that the network
        // trains nearly 5/8 pattern per row, at the size where a failure could not be answered by growing
        const int swapped = 11300;
        for (int i = 0; i < swapped; ++i) {
            CHECK(a->stage_drop(B("person-" + std::to_string(i))).code == StageCode::Ok);
            const std::string id = "second-" + std::to_string(i);
            v.type = T_STR; v.s = SB(name_of(i));
            a->stage_set(B(id), B("name"), v, WriteMode::Upsert);
            v.s = SB(city_of(i));
            a->stage_set(B(id), B("city"), v, WriteMode::Upsert);
            v.type = T_INT; v.s.clear(); v.i = age_of(i);
            a->stage_set(B(id), B("age"), v, WriteMode::Upsert);
            v.i = salary_of(i);
            a->stage_set(B(id), B("salary"), v, WriteMode::Upsert);
            v.i = int64_t(1990 + i % 35);
            a->stage_set(B(id), B("year"), v, WriteMode::Upsert);
        }
        t0 = plat::now_seconds();
        const CommitReport big = a->commit();
        const double t_big = plat::now_seconds() - t0;
        CHECK(big.kind == CommitReport::Committed && !big.rebuilt);
        CHECK(big.cells + big.scrubbed > 650000 && big.cells + big.scrubbed <= 655360);
        for (int i : {0, 7, swapped - 1}) {
            CHECK(a->get(B("second-" + std::to_string(i)), B("salary"), &v) == GetResult::Found && v.i == salary_of(i));
            CHECK(!a->entity_exists(B("person-" + std::to_string(i))));
        }
        CHECK(a->get(B("person-39999"), B("salary"), &v) == GetResult::Found && v.i == salary_of(39999));
        CHECK_EQ(a->verify().n_cells, big.cells);
        std::printf("  the largest incremental commit: %d entities replaced, %llu live and %llu removed cells = %.3f patterns per row; %.1f s, %u passes, largest weight then %d\n",
                    swapped, static_cast<unsigned long long>(big.cells), static_cast<unsigned long long>(big.scrubbed),
                    double(big.cells + big.scrubbed) / 1048576.0, t_big, big.epochs, a->stats().max_abs_weight);
    }
    std::printf("  %d entities, %llu live cells of at most 524288, %llu input rows, file %llu bytes\n", n,
                static_cast<unsigned long long>(st.root.n_cells), static_cast<unsigned long long>(st.shape.rows()),
                static_cast<unsigned long long>(st.file_bytes));
    std::printf("  staging %.1f s; load commit %.1f s (collect %.1f, train %.1f in %u passes and %llu corrections, verify %.1f, save %.1f); "
                "max |w| %d, rms %.2f\n", t_stage, t_load, load.t_collect, load.t_train, load.epochs,
                static_cast<unsigned long long>(load.updates), load.t_verify, load.t_save, st.max_abs_weight, st.weight_rms);
    std::printf("  full verification %.1f s (%llu reads); one-value update %.1f s (%u passes, %llu reads); reopen %.1f s; "
                "2000 more entities: %s; peak resident memory %.0f MiB\n", t_verify, static_cast<unsigned long long>(reads), t_update,
                up.epochs, static_cast<unsigned long long>(up.reads), t_open, over.reason.c_str(),
                double(plat::peak_rss_bytes()) / 1048576.0);
    a.reset();
    remove_archive(path_of(name));
}

// ---------------------------------------------------------------- tests: added after the code review

// FORMAT.md 5.1: a cell that opens is not enough. A header counts only if the directory slot
// it names holds the same name. Perfectly sealed cells are forged at addresses that are not
// live (what a missed scrub or a restored older page would leave) and nothing may come of them.
static void test_forged_cells() {
    auto a = make("forged.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    load_example(*a, m);
    ConstraintList cells = live_cells(*a);
    const size_t live = cells.size();
    CHECK_EQ(live, size_t(15));
    SecBytes ad;
    uint8_t p[PAYLOAD];
    EntityRef e;
    e.slot = 0; e.n_attrs = 1;                               // "Ghost" claims directory slot 0, which holds another name
    encode_entity_header(e, p);
    addr_entity_header(ad, B("Ghost"));
    cells.push_back(sealed_at(a->keys(), ad, p));
    e.slot = 7; e.n_attrs = 0;                               // "Ghost2" claims a slot beyond the count
    encode_entity_header(e, p);
    addr_entity_header(ad, B("Ghost2"));
    cells.push_back(sealed_at(a->keys(), ad, p));
    encode_fact_header(0, V(RI(4242)), p);                   // Marco.Peso claims attribute slot 0 (another name is there)
    addr_fact(ad, B("Marco"), B("Peso"));
    cells.push_back(sealed_at(a->keys(), ad, p));
    encode_fact_header(9, V(RI(4242)), p);                   // Marco.Altezza claims a slot beyond the count
    addr_fact(ad, B("Marco"), B("Altezza"));
    cells.push_back(sealed_at(a->keys(), ad, p));
    CHECK(install_cells(*a, cells));
    {   // the forged cells really are stored and open
        CellView v(a->weights(), a->keys(), nullptr);
        addr_entity_header(ad, B("Ghost"));
        CHECK(v.read(ad, p));
        addr_entity_header(ad, B("Ghost2"));
        CHECK(v.read(ad, p));
        addr_fact(ad, B("Marco"), B("Peso"));
        CHECK(v.read(ad, p));
        addr_fact(ad, B("Marco"), B("Altezza"));
        CHECK(v.read(ad, p));
    }
    Value v;
    CHECK(!a->entity_exists(B("Ghost")) && !a->entity_exists(B("Ghost2")));
    CHECK(a->get(B("Ghost"), B("x"), &v) == GetResult::NoEntity);
    CHECK(a->get(B("Marco"), B("Peso"), &v) == GetResult::NoAttribute);
    CHECK(a->get(B("Marco"), B("Altezza"), &v) == GetResult::NoAttribute);
    CHECK(a->get(B("Marco"), B("Stipendio"), &v) == GetResult::Found && v.i == 1800);
    NameList ids;
    a->list_entities(&ids);
    CHECK_EQ(ids.size(), size_t(2));
    FactList facts;
    CHECK(a->get_all(B("Marco"), &facts) && facts.size() == 3);
    CHECK_EQ(live_cells(*a).size(), live);                   // a full walk reaches exactly the live cells
    CHECK(a->stage_set(B("Marco"), B("Peso"), V(RI(1)), WriteMode::UpdateOnly).code == StageCode::NoAttribute);
    CHECK(a->stage_delete(B("Marco"), B("Peso")).code == StageCode::NoAttribute);
    CHECK(a->stage_drop(B("Ghost")).code == StageCode::NoEntity);
    CHECK(a->stage_set(B("Ghost"), B("x"), V(RI(1)), WriteMode::UpdateOnly).code == StageCode::NoEntity);
    CHECK_EQ(a->staged_ops(), size_t(0));
    Session s(*a, SessionOptions());
    CHECK_TEXT(run(s, "COUNT"), "OK COUNT = 2 (of 2 entities)\n");
    CHECK_TEXT(run(s, "GET Ghost"), "NOT_FOUND entity \"Ghost\" does not exist\n");
    CHECK(!a->failed());
    a.reset();

    // (id, attribute) pairs whose bytes concatenate to the same string are different facts
    auto b = make("alias.ndb");
    if (!b) { CHECK(false); return; }
    RModel bm;
    auto set = [&](const std::string& id, const std::string& at, int64_t x) {
        CHECK(b->stage_set(B(id), B(at), V(RI(x)), WriteMode::Upsert).code == StageCode::Ok);
        bm[id][at] = RI(x);
    };
    set("a", "bcd", 1);
    set("ab", "cd", 2);
    set("abc", "d", 3);
    set("k", "ab", 4);
    set("ka", "b", 5);
    CHECK(b->commit().kind == CommitReport::Committed);
    CHECK(same_as_model(*b, bm));
    CHECK(b->get(B("abcd"), B("x"), &v) == GetResult::NoEntity);
    CHECK(b->get(B("a"), B("bc"), &v) == GetResult::NoAttribute);
    CHECK(b->stage_delete(B("ab"), B("cd")).code == StageCode::Ok);
    bm["ab"].erase("cd");
    CHECK(b->stage_delete(B("k"), B("ab")).code == StageCode::Ok);
    bm["k"].erase("ab");
    CHECK(b->commit().kind == CommitReport::Committed);
    CHECK(same_as_model(*b, bm));
    CHECK(b->get(B("a"), B("bcd"), &v) == GetResult::Found && v.i == 1);
    CHECK(b->get(B("abc"), B("d"), &v) == GetResult::Found && v.i == 3);
    CHECK(b->get(B("ka"), B("b"), &v) == GetResult::Found && v.i == 5);
}

// DESIGN.md 4.5: under damage to the model in memory a present fact must never be answered
// as "no such attribute"; what remains possible ("no such entity") is closed by re-authentication.
static void test_absence_under_damage() {
    RModel m;
    {
        auto a = make("absence.ndb");
        if (!a) { CHECK(false); return; }
        load_example(*a, m);
    }
    // Opens the archive afresh and flips one stored bit of the cell at `addr`.
    auto damaged = [&](const SecBytes& addr) {
        auto a = reopen("absence.ndb");
        if (!a) return a;
        ConstraintList cells = live_cells(*a);
        const Digest d = address_digest(a->keys(), addr.data(), addr.size());
        bool found = false;
        for (Constraint& x : cells) {
            if (x.digest == d) { x.target[0] ^= 1; found = true; }
        }
        CHECK(found);
        CHECK(install_cells(*a, cells));
        return a;
    };
    SecBytes fact, header;
    addr_fact(fact, B("Anna"), B("Stipendio"));
    addr_entity_header(header, B("Anna"));
    auto throws = [](const std::function<void()>& f) {
        try { f(); } catch (const ArchiveError&) { return true; }
        return false;
    };
    Value v;

    // a listed attribute whose fact header no longer opens: an archive error from every path
    {
        auto a = damaged(fact);
        if (!a) { CHECK(false); return; }
        CHECK(throws([&]() { a->get(B("Anna"), B("Stipendio"), &v); }));
        CHECK(a->failed());
    }
    {
        auto a = damaged(fact);
        if (!a) { CHECK(false); return; }
        CHECK(throws([&]() { a->stage_set(B("Anna"), B("Stipendio"), V(RI(1)), WriteMode::UpdateOnly); }));
        CHECK(a->failed());
    }
    {
        auto a = damaged(fact);
        if (!a) { CHECK(false); return; }
        CHECK(throws([&]() { a->stage_delete(B("Anna"), B("Stipendio")); }));
        CHECK(a->failed());
    }
    {
        auto a = damaged(fact);
        if (!a) { CHECK(false); return; }
        EntityRef ref;
        CHECK(a->entity_exists(B("Anna"), &ref));
        CHECK(throws([&]() { a->lookup(B("Anna"), ref, B("Stipendio"), &v); }));
    }
    for (const char* stmt : {"GET Anna Stipendio", "EXISTS Anna Stipendio", "FIND WHERE Stipendio > 0", "SUM Stipendio",
                             "COUNT WHERE HAS Stipendio", "UPDATE Anna Stipendio = 1", "DELETE Anna Stipendio", "GET Anna"}) {
        auto a = damaged(fact);
        if (!a) { CHECK(false); return; }
        Session s(*a, SessionOptions());
        Outcome oc = Outcome::Ok;
        const std::string r = run(s, stmt, &oc);
        CHECK(oc == Outcome::ArchiveError);
        CHECK_HAS(r, "ARCHIVE_ERROR");
        CHECK(r.find("NOT_FOUND") == std::string::npos && r.find("absent") == std::string::npos);
    }
    for (WriteMode mode : {WriteMode::Upsert, WriteMode::InsertOnly}) {      // adding the name again is refused as well
        auto a = damaged(fact);
        if (!a) { CHECK(false); return; }
        CHECK(throws([&]() { a->stage_set(B("Anna"), B("Stipendio"), V(RI(1)), mode); }));
        CHECK(a->failed());
        CHECK_EQ(a->staged_ops(), size_t(0));
    }

    // a damaged entity header: the entity is reported absent (the documented limit) ...
    {
        auto a = damaged(header);
        if (!a) { CHECK(false); return; }
        Session s(*a, SessionOptions());
        Outcome oc = Outcome::Ok;
        CHECK_TEXT(run(s, "GET Anna Stipendio", &oc), "NOT_FOUND entity \"Anna\" does not exist\n");
        CHECK(oc == Outcome::NotFound);
        CHECK_HAS(run(s, "ENTITIES", &oc), "ARCHIVE_ERROR");      // a complete listing does notice
    }
    // ... unless absence is confirmed, which re-authenticates the model: then it is an error
    {
        auto a = damaged(header);
        if (!a) { CHECK(false); return; }
        SessionOptions so;
        so.confirm_absence = true;
        Session s(*a, so);
        Outcome oc = Outcome::Ok;
        const std::string r = run(s, "GET Anna Stipendio", &oc);
        CHECK(oc == Outcome::ArchiveError);
        CHECK_HAS(r, "ARCHIVE_ERROR");
        CHECK(r.find("NOT_FOUND") == std::string::npos);
        CHECK(a->failed());
    }
    {   // on an intact archive the same session answers plain absence, and stays usable
        auto a = reopen("absence.ndb");
        if (!a) { CHECK(false); return; }
        SessionOptions so;
        so.confirm_absence = true;
        Session s(*a, so);
        Outcome oc = Outcome::Ok;
        CHECK_TEXT(run(s, "GET Luca x", &oc), "NOT_FOUND entity \"Luca\" does not exist\n");
        CHECK(oc == Outcome::NotFound);
        CHECK_TEXT(run(s, "GET Anna Peso", &oc), "NOT_FOUND entity \"Anna\" has no attribute \"Peso\"\n");
        CHECK_TEXT(run(s, "GET Anna Stipendio", &oc), "OK \"Anna\".\"Stipendio\" = 2400\n");
        CHECK(!a->failed() && same_as_model(*a, m));
    }
}

// FORMAT.md 3 and 5: every rule the reader must enforce. One well-sealed but malformed cell
// is put at a live address; the walk of the structure, and the ordinary reads that touch the
// cell, must end in an archive error.
static void test_malformed_structure() {
    RModel m;
    {
        auto a = make("malformed.ndb");
        if (!a) { CHECK(false); return; }
        load_example(*a, m);
    }
    auto record = [](const std::string& bytes, size_t declared, uint8_t* p) {       // first chunk of a name record
        std::memset(p, 0, PAYLOAD);
        p[0] = uint8_t(declared);
        p[1] = uint8_t(declared >> 8);
        std::memcpy(p + 2, bytes.data(), bytes.size());
    };
    using Probe = std::function<void(Archive&)>;
    const Probe walk = [](Archive& a) { (void)live_cells(a); };
    const Probe listing = [](Archive& a) { NameList ids; a.list_entities(&ids); };
    const Probe get_age = [](Archive& a) { Value v; (void)a.get(B("Marco"), B("Et\xC3\xA0"), &v); };
    const Probe get_city = [](Archive& a) { Value v; (void)a.get(B("Marco"), B("Citt\xC3\xA0"), &v); };
    const Probe get_all = [](Archive& a) { FactList f; (void)a.get_all(B("Marco"), &f); };
    const Probe any_read = [](Archive& a) { (void)a.root(); };
    struct Case {
        const char* what;
        std::function<void(const Keys&, SecBytes&, uint8_t*)> forge;     // fills the address and the payload
        std::vector<Probe> probes;
    };
    const std::vector<Case> cases = {
        {"root: reserved bytes not zero",
         [](const Keys&, SecBytes& ad, uint8_t* p) { Root r; r.n_entities = 2; r.n_cells = 15; encode_root(r, p); p[20] = 1; addr_root(ad); },
         {walk, any_read, listing, get_age}},
        {"root: wrong magic",
         [](const Keys&, SecBytes& ad, uint8_t* p) { Root r; r.n_entities = 2; r.n_cells = 15; encode_root(r, p); p[0] = 'X'; addr_root(ad); },
         {walk, any_read}},
        {"root: cell count one too high",
         [](const Keys&, SecBytes& ad, uint8_t* p) { Root r; r.n_entities = 2; r.n_cells = 16; encode_root(r, p); addr_root(ad); },
         {walk}},
        {"root: entity count one too high",
         [](const Keys&, SecBytes& ad, uint8_t* p) { Root r; r.n_entities = 3; r.n_cells = 15; encode_root(r, p); addr_root(ad); },
         {walk, listing}},
        {"entity header: reserved byte not zero",
         [](const Keys&, SecBytes& ad, uint8_t* p) { EntityRef e; e.slot = 0; e.n_attrs = 3; encode_entity_header(e, p); p[8] = 1; addr_entity_header(ad, B("Marco")); },
         {walk, listing, get_age}},
        {"entity header: points to another directory slot",
         [](const Keys&, SecBytes& ad, uint8_t* p) { EntityRef e; e.slot = 1; e.n_attrs = 3; encode_entity_header(e, p); addr_entity_header(ad, B("Marco")); },
         {walk, listing}},
        {"entity header: one attribute too many",
         [](const Keys&, SecBytes& ad, uint8_t* p) { EntityRef e; e.slot = 0; e.n_attrs = 4; encode_entity_header(e, p); addr_entity_header(ad, B("Marco")); },
         {walk, get_all}},
        {"fact header: reserved byte not zero",
         [](const Keys&, SecBytes& ad, uint8_t* p) { encode_fact_header(0, V(RI(25)), p); p[5] = 1; addr_fact(ad, B("Marco"), B("Et\xC3\xA0")); },
         {walk, get_age, get_all}},
        {"fact header: integer with length 4",
         [](const Keys&, SecBytes& ad, uint8_t* p) { encode_fact_header(0, V(RI(25)), p); p[6] = 4; addr_fact(ad, B("Marco"), B("Et\xC3\xA0")); },
         {walk, get_age}},
        {"fact header: unknown type",
         [](const Keys&, SecBytes& ad, uint8_t* p) { encode_fact_header(0, V(RI(25)), p); p[4] = 9; addr_fact(ad, B("Marco"), B("Et\xC3\xA0")); },
         {walk, get_age}},
        {"fact header: points to another attribute slot",
         [](const Keys&, SecBytes& ad, uint8_t* p) { encode_fact_header(1, V(RI(25)), p); addr_fact(ad, B("Marco"), B("Et\xC3\xA0")); },
         {walk, get_all}},
        {"fact header: short string with bytes after its end",
         [](const Keys&, SecBytes& ad, uint8_t* p) { encode_fact_header(2, V(RS("Tri")), p); p[8 + 5] = 'x'; addr_fact(ad, B("Marco"), B("Citt\xC3\xA0")); },
         {walk, get_city}},
        {"fact header: NULL with a length",
         [](const Keys&, SecBytes& ad, uint8_t* p) { encode_fact_header(2, V(RN()), p); p[6] = 1; addr_fact(ad, B("Marco"), B("Citt\xC3\xA0")); },
         {walk, get_city}},
        {"directory record: length zero",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record("", 0, p); addr_entity_slot(ad, 0, 0); },
         {walk, listing, get_age}},
        {"directory record: bytes after its end",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record("Marco", 5, p); p[2 + 9] = 1; addr_entity_slot(ad, 0, 0); },
         {walk, listing, get_age}},
        {"directory record: not valid UTF-8",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record("\xC3\x28", 2, p); addr_entity_slot(ad, 0, 0); },
         {walk, listing, get_age}},
        {"directory record: a control character in a name",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record("Mar\x01o", 5, p); addr_entity_slot(ad, 0, 0); },
         {walk, listing}},
        {"directory record: length says a second chunk that does not exist",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record(std::string("Marco") + std::string(17, '-'), 40, p); addr_entity_slot(ad, 0, 0); },
         {walk, listing}},
        {"the same id in two directory slots",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record("Marco", 5, p); addr_entity_slot(ad, 1, 0); },
         {walk, listing}},
        {"the same attribute name in two slots of one entity",
         [&](const Keys&, SecBytes& ad, uint8_t* p) { record("Et\xC3\xA0", 4, p); addr_attr_slot(ad, B("Marco"), 1, 0); },
         {walk, get_all}},
    };
    int checked = 0;
    for (const Case& c : cases) {
        for (const Probe& probe : c.probes) {
            auto a = reopen("malformed.ndb");
            if (!a) { CHECK(false); return; }
            ConstraintList cells = live_cells(*a);
            const size_t before = cells.size();
            SecBytes ad;
            uint8_t p[PAYLOAD];
            c.forge(a->keys(), ad, p);
            put_cell(cells, sealed_at(a->keys(), ad, p));
            CHECK_EQ(cells.size(), before);                  // every forgery replaces a live cell
            if (!install_cells(*a, cells)) { CHECK(false); continue; }
            bool caught = false;
            try { probe(*a); } catch (const ArchiveError&) { caught = true; }
            CHECK(caught);
            if (!caught) std::printf("  not refused: %s\n", c.what);
            ++checked;
        }
    }
    std::printf("  %zu kinds of malformed cell, %d reads: every one ended in an archive error\n", cases.size(), checked);
    auto a = reopen("malformed.ndb");                        // the file was never touched
    CHECK(a && same_as_model(*a, m));
}

// FORMAT.md 7 step 3: when a commit retrains from zero. Deterministic, so that every
// threshold is hit exactly.
static void test_rebuild_triggers() {
    auto a = make("triggers.ndb");
    if (!a) { CHECK(false); return; }
    RModel m;
    const int n = 120;                                        // 1 + 120 * 4 = 481 cells: needs 1024 rows
    for (int i = 0; i < n; ++i) {
        const std::string id = "t" + std::to_string(i);
        CHECK(a->stage_set(B(id), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        m[id]["v"] = RI(i);
    }
    CommitReport r = a->commit();
    CHECK(r.kind == CommitReport::Committed && r.rebuilt);    // growth: the cells no longer fit the creation size
    CHECK_EQ(a->root().n_cells, uint64_t(481));
    CHECK_EQ(a->shape().rows(), uint64_t(1024));
    CHECK_EQ(a->epoch(), a->generation());
    // One transaction that replaces so many entities that the network may just, or just not,
    // train all patterns at once. A replaced entity leaves three cells behind (its directory
    // slot is used again): 481 live and 3 * 53 = 159 removed are 640 patterns, exactly 5/8 of
    // 1024 rows; one entity more, and the commit retrains from zero. The cells scrubbed since
    // the last rebuild alone (162 against floor(481 / 2) + 64 = 304) would not require it.
    for (int swap : {53, 54}) {
        CHECK(a->vacuum().kind == CommitReport::Committed);
        for (int i = 0; i < swap; ++i) {
            CHECK(a->stage_drop(B("t" + std::to_string(i))).code == StageCode::Ok);
            CHECK(a->stage_set(B("u" + std::to_string(i)), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        }
        r = a->commit();
        CHECK(r.kind == CommitReport::Committed && r.cells == 481 && r.rebuilt == (swap == 54));
        CHECK_EQ(r.scrubbed, uint64_t(swap == 53 ? 159 : 0));
        for (int i = 0; i < swap; ++i) {                      // and back
            CHECK(a->stage_drop(B("u" + std::to_string(i))).code == StageCode::Ok);
            CHECK(a->stage_set(B("t" + std::to_string(i)), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        }
        CHECK(a->commit().kind == CommitReport::Committed);
        CHECK(same_as_model(*a, m));
    }
    CHECK(a->vacuum().kind == CommitReport::Committed);
    // The fillers count as well: in 64 rows at most 40 patterns. Dropping 6 of 6 entities leaves
    // the root, 24 removed cells and 15 fillers, 40 in all; with 7 of 7 it is 44.
    for (int n7 : {6, 7}) {
        const std::string name = "triggers_small" + std::to_string(n7) + ".ndb";
        auto b = make(name);
        if (!b) { CHECK(false); return; }
        for (int i = 0; i < n7; ++i) CHECK(b->stage_set(B("g" + std::to_string(i)), B("v"), V(RI(i)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(!b->commit().rebuilt);
        CHECK_EQ(b->shape().rows(), uint64_t(64));
        for (int i = 0; i < n7; ++i) CHECK(b->stage_drop(B("g" + std::to_string(i))).code == StageCode::Ok);
        const CommitReport rb = b->commit();
        CHECK(rb.kind == CommitReport::Committed && rb.cells == 1 && rb.rebuilt == (n7 == 7));
    }
    // What counts is what this commit removes, not what was removed since the last rebuild:
    // 100 commits that replace one entity each have scrubbed 300 cells, and every one of them
    // trains 484 patterns. The next one stays incremental too; the 102nd exceeds 304.
    {
        std::string last = "t0";
        for (int i = 1; i <= 102; ++i) {
            const std::string next = "w" + std::to_string(i);
            CHECK(a->stage_drop(B(last)).code == StageCode::Ok);
            CHECK(a->stage_set(B(next), B("v"), V(RI(0)), WriteMode::Upsert).code == StageCode::Ok);
            r = a->commit();
            CHECK(r.kind == CommitReport::Committed && r.cells == 481 && r.rebuilt == (i == 102));
            last = next;
        }
        CHECK(a->stage_drop(B(last)).code == StageCode::Ok);
        CHECK(a->stage_set(B("t0"), B("v"), V(RI(0)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(a->commit().kind == CommitReport::Committed);
        CHECK(same_as_model(*a, m));
    }
    CHECK(a->vacuum().kind == CommitReport::Committed);
    // Each drop removes exactly four cells. A commit stays incremental while the cells scrubbed
    // since the last rebuild do not exceed half the live cells plus 64; the first one beyond
    // rebuilds: 4 * 51 = 204 > floor(277 / 2) + 64 = 202, while 200 <= floor(281 / 2) + 64 = 204.
    int k = 0;
    for (; k < 50; ++k) {
        const std::string id = "t" + std::to_string(k);
        CHECK(a->stage_drop(B(id)).code == StageCode::Ok);
        m.erase(id);
        r = a->commit();
        CHECK(r.kind == CommitReport::Committed && !r.rebuilt && r.scrubbed == 4);
        CHECK_EQ(a->root().n_scrubbed, uint32_t(4 * (k + 1)));
        CHECK(a->epoch() < a->generation());
    }
    CHECK(same_as_model(*a, m));
    {
        const std::string id = "t" + std::to_string(k++);
        CHECK(a->stage_drop(B(id)).code == StageCode::Ok);
        m.erase(id);
        r = a->commit();
        CHECK(r.kind == CommitReport::Committed && r.rebuilt);
        CHECK_EQ(a->root().n_scrubbed, uint32_t(0));
        CHECK_EQ(a->epoch(), a->generation());
        CHECK(smallest_size(a->stats()));
    }
    CHECK(same_as_model(*a, m));
    // down to ten entities, then a rebuild: the network shrinks to the smallest that holds them
    for (; k < n - 10; ++k) {
        const std::string id = "t" + std::to_string(k);
        CHECK(a->stage_drop(B(id)).code == StageCode::Ok);
        m.erase(id);
    }
    CHECK(a->commit().kind == CommitReport::Committed);
    CHECK(a->vacuum().kind == CommitReport::Committed);
    const Stats st = a->stats();
    CHECK_EQ(st.root.n_cells, uint64_t(41));
    CHECK(smallest_size(st));
    CHECK_EQ(st.shape.rows(), uint64_t(128));
    CHECK(same_as_model(*a, m));

    // --canonical: every commit is a rebuild in a new epoch
    Options canon;
    canon.canonical = true;
    a.reset();
    a = reopen("triggers.ndb", canon);
    if (!a) { CHECK(false); return; }
    CHECK(a->stage_set(B("one"), B("more"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
    m["one"]["more"] = RI(1);
    r = a->commit();
    CHECK(r.kind == CommitReport::Committed && r.rebuilt);
    CHECK_EQ(a->epoch(), a->generation());
    CHECK(same_as_model(*a, m));
}

// FORMAT.md 6: the number of cell changes one transaction may hold is a hard bound, checked
// before a mutation writes its first cell; a refused statement leaves the transaction as it was.
static void test_staging_limit() {
    Options tight;
    tight.stage_limit = 40;
    auto a = make("limit.ndb", tight);
    if (!a) { CHECK(false); return; }
    RModel m;
    int accepted = 0;
    bool limited = false;
    for (int i = 0; i < 30 && !limited; ++i) {
        const std::string id = "s" + std::to_string(i);
        const size_t cells_before = a->staged_cells(), ops_before = a->staged_ops();
        const StageResult sr = a->stage_set(B(id), B("v"), V(RI(i)), WriteMode::Upsert);
        CHECK(a->staged_cells() <= 40);
        if (sr.code == StageCode::Ok) { m[id]["v"] = RI(i); ++accepted; }
        else {
            CHECK(sr.code == StageCode::Limit);
            CHECK_HAS(sr.detail, "more than 40 cell changes");
            CHECK_EQ(a->staged_cells(), cells_before);       // nothing of the refused statement was staged
            CHECK_EQ(a->staged_ops(), ops_before);
            limited = true;
        }
    }
    CHECK(limited);
    CHECK_EQ(accepted, 9);                                   // 4 cells each plus the root: 37 staged, 5 more would be needed
    // at the limit, statements that need no room are still answered for what they are
    CHECK(a->stage_set(B("s0"), B("v"), V(RI(0)), WriteMode::Upsert).code == StageCode::Unchanged);
    CHECK(a->stage_set(B("s0"), B("v"), V(RI(9)), WriteMode::InsertOnly).code == StageCode::Exists);
    CHECK(a->stage_set(B("nobody"), B("v"), V(RI(9)), WriteMode::UpdateOnly).code == StageCode::NoEntity);
    CHECK(a->stage_delete(B("s0"), B("nothing")).code == StageCode::NoAttribute);
    CHECK(a->stage_create(B("s1")).code == StageCode::Exists);
    // one value that needs more cells than the whole bound is refused whatever is staged
    a->rollback();
    CHECK_EQ(a->staged_cells(), size_t(0));
    const StageResult big = a->stage_set(B("huge"), B("v"), V(RS(std::string(2000, 'x'))), WriteMode::Upsert);
    CHECK(big.code == StageCode::Limit);
    CHECK_EQ(a->staged_cells(), size_t(0));
    CHECK_EQ(a->staged_ops(), size_t(0));
    m.clear();
    // through the statement language: REJECTED, the transaction stays open, COMMIT says what happened
    Session s(*a, SessionOptions());
    Outcome oc = Outcome::Ok;
    run(s, "BEGIN");
    int staged = 0;
    std::string refused_line;
    for (int i = 0; i < 30; ++i) {
        const std::string id = "q" + std::to_string(i);
        const std::string r = run(s, "SET " + id + " v = " + std::to_string(i), &oc);
        if (oc == Outcome::Staged) { m[id]["v"] = RI(i); ++staged; }
        else { refused_line = r; break; }
    }
    CHECK(oc == Outcome::Rejected);
    CHECK_HAS(refused_line, "REJECTED limit reached: the transaction would hold more than 40 cell changes");
    CHECK_HAS(refused_line, "nothing was changed");
    CHECK(s.in_transaction());
    const std::string done = run(s, "COMMIT", &oc);
    CHECK(oc == Outcome::Committed);
    CHECK_EQ(staged, 9);
    CHECK_HAS(done, "COMMITTED " + std::to_string(staged) + " staged operations (1 statement of this transaction was refused and is not part of it)");
    CHECK(same_as_model(*a, m));
    CHECK_TEXT(run(s, "BEGIN"), "OK transaction started; changes are staged until COMMIT\n");
    CHECK_HAS(run(s, "INSERT q0 v = 1", &oc), "EXISTS ");
    CHECK_TEXT(run(s, "COMMIT", &oc), "UNCHANGED nothing to commit (1 statement of this transaction was refused)\n");
    CHECK(oc == Outcome::Unchanged);

    // every kind of mutation asks for exactly the room of FORMAT.md 6 before its first write:
    // refused with one cell too few and nothing staged, staged when it is just enough
    {
        auto c = make("limit_kinds.ndb");
        if (!c) { CHECK(false); return; }
        CHECK(c->stage_set(B("e"), B("a"), V(RS(std::string(100, 'y'))), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(c->commit().kind == CommitReport::Committed);
        c.reset();
        struct Kind { size_t need; std::function<StageResult(Archive&)> op; };
        const Kind kinds[] = {
            {3, [](Archive& x) { return x.stage_create(B("x")); }},
            {4, [](Archive& x) { return x.stage_create(B(std::string(23, 'n'))); }},
            {5, [](Archive& x) { return x.stage_set(B("x"), B("v"), V(RI(1)), WriteMode::Upsert); }},
            {3, [](Archive& x) { return x.stage_set(B("e"), B("v"), V(RI(1)), WriteMode::Upsert); }},
            {5, [](Archive& x) { return x.stage_set(B("e"), B("a"), V(RS(std::string(100, 'x'))), WriteMode::Upsert); }},
            {7, [](Archive& x) { return x.stage_delete(B("e"), B("a")); }},
            {9, [](Archive& x) { return x.stage_drop(B("e")); }},
        };
        for (const Kind& k : kinds) {
            Options o;
            o.stage_limit = k.need - 1;
            c = reopen("limit_kinds.ndb", o);
            if (!c) { CHECK(false); return; }
            CHECK(k.op(*c).code == StageCode::Limit);
            CHECK_EQ(c->staged_cells(), size_t(0));
            CHECK_EQ(c->staged_ops(), size_t(0));
            c.reset();
            o.stage_limit = k.need;
            c = reopen("limit_kinds.ndb", o);
            if (!c) { CHECK(false); return; }
            CHECK(k.op(*c).code == StageCode::Ok);
            CHECK_EQ(c->staged_cells(), k.need);
            c.reset();
        }
    }

    // The same when the removal moves the last record into the freed place. That place is
    // written twice, so one cell change fewer is held than was asked for.
    {
        auto c = make("limit_moved.ndb");
        if (!c) { CHECK(false); return; }
        CHECK(c->stage_set(B("e"), B("a"), V(RS(std::string(100, 'y'))), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(c->stage_set(B("e"), B("b"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok);
        CHECK(c->stage_create(B("f")).code == StageCode::Ok);
        CHECK(c->commit().kind == CommitReport::Committed);
        EntityRef er, fr;
        CHECK(c->entity_exists(B("e"), &er) && c->entity_exists(B("f"), &fr) && er.slot == 0 && fr.slot == 1 && er.n_attrs == 2);
        c.reset();
        struct Moved { size_t need, held; std::function<StageResult(Archive&)> op; };
        const Moved cases[] = {
            {10, 9, [](Archive& x) { return x.stage_delete(B("e"), B("a")); }},                               // b moves
            {14, 13, [](Archive& x) { return x.stage_drop(B("e")); }},                                        // f moves
            {5, 5, [](Archive& x) { return x.stage_set(B("e"), B("a"), V(RI(1)), WriteMode::Upsert); }},      // 4 chunks become none
            {5, 5, [](Archive& x) { return x.stage_set(B("e"), B("b"), V(RS(std::string(100, 'z'))), WriteMode::Upsert); }},   // none become 4
        };
        for (const Moved& k : cases) {
            for (const size_t limit : {k.need - 1, k.need}) {
                Options o;
                o.stage_limit = limit;
                c = reopen("limit_moved.ndb", o);
                if (!c) { CHECK(false); return; }
                CHECK(k.op(*c).code == (limit < k.need ? StageCode::Limit : StageCode::Ok));
                CHECK_EQ(c->staged_cells(), limit < k.need ? size_t(0) : k.held);
                c.reset();
            }
        }
    }

    // the bound itself is validated
    CreateParams cp;
    cp.kdf_logN = 10;
    Options bad;
    bad.stage_limit = 0;
    std::string err;
    remove_archive(path_of("limit_bad.ndb"));
    CHECK(Archive::create(path_of("limit_bad.ndb"), PASS(), cp, bad, &err) == nullptr);
    bad.stage_limit = MAX_STAGED_CELLS + 1;
    CHECK(Archive::create(path_of("limit_bad.ndb"), PASS(), cp, bad, &err) == nullptr);
    CHECK(!fs::exists(path_of("limit_bad.ndb")));
}

// ---------------------------------------------------------------- tests: when the system refuses

// ---------------------------------------------------------------- tests: many threads, fast code
//
// The parallel and the vector code may only change how long something takes. Everything here
// compares: with the literal loop of FORMAT.md 2.4, with one thread, with the portable code.

// Thread settings for one block. `force`: use threads for however little work.
class Tuned {
public:
    Tuned(unsigned limit, bool force, bool portable = false) : old_(parallel_tuning()) {
        parallel_tuning().limit = limit;
        parallel_tuning().force = force;
        use_portable_code(portable);
    }
    ~Tuned() { parallel_tuning() = old_; use_portable_code(false); }
    Tuned(const Tuned&) = delete;
    Tuned& operator=(const Tuned&) = delete;
private:
    ParallelTuning old_;
};

static void test_fast_code() {
    std::printf("  this processor: %s; threads: %u\n", acceleration(), plat::hardware_threads());
    std::mt19937_64 rng(g_seed + 4242);
    // SHA-256 and HMAC: every length around the block boundaries, whole and in pieces
    int hashes = 0;
    std::vector<uint8_t> data(5000);
    for (uint8_t& b : data) b = uint8_t(rng());
    HmacKey key;
    key.set(data.data(), 32);
    for (size_t n = 0; n < 5000; n += n < 300 ? 1 : 1 + size_t(rng() % 97)) {
        uint8_t plain[32], fast[32], pieces[32], mac_plain[32], mac_fast[32];
        { Tuned t(0, false, true); sha256(data.data(), n, plain); key.mac(data.data(), n, mac_plain); }
        sha256(data.data(), n, fast);
        key.mac(data.data(), n, mac_fast);
        Sha256 s;
        for (size_t at = 0; at < n;) {
            const size_t take = std::min(n - at, size_t(1 + rng() % 200));
            s.update(data.data() + at, take);
            at += take;
        }
        s.final(pieces);
        CHECK(std::memcmp(plain, fast, 32) == 0 && std::memcmp(plain, pieces, 32) == 0 && std::memcmp(mac_plain, mac_fast, 32) == 0);
        ++hashes;
    }
    // the loops of the network, on arbitrary weights including the largest
    const Kernels& fast = kernels();
    const Kernels* portable = nullptr;
    { Tuned t(0, false, true); portable = &kernels(); }
    int rounds = 0, saturated = 0;
    for (int rep = 0; rep < (g_smoke ? 300 : 4000); ++rep) {
        const uint32_t k = 8u << (rng() % 3);
        const unsigned log2k = k == 8 ? 3 : (k == 16 ? 4 : 5);
        const size_t rows = k * 4;
        std::vector<int16_t> w(rows * N_OUT);
        const int span = rep % 3 == 0 ? W_LIMIT : (rep % 3 == 1 ? 300 : 9000);
        for (int16_t& x : w) x = int16_t(int(rng() % uint64_t(2 * span + 1)) - span);
        if (rep % 5 == 0) for (int16_t& x : w) x = (rng() & 1) ? int16_t(W_LIMIT) : int16_t(-W_LIMIT);
        std::vector<uint32_t> fr(k);
        for (uint32_t j = 0; j < k; ++j) fr[j] = (j * 4 + uint32_t(rng() % 4)) | (uint32_t(rng() & 1) << 31);
        int32_t s1[N_OUT], s2[N_OUT], d1[N_OUT], d2[N_OUT];
        portable->sums(w.data(), fr.data(), k, s1);
        fast.sums(w.data(), fr.data(), k, s2);
        CHECK(std::memcmp(s1, s2, sizeof(s1)) == 0);
        uint8_t target[N_OUT], b1[N_OUT], b2[N_OUT];
        for (uint8_t& b : target) b = uint8_t(rng());
        if (rep % 2) {                                    // sums at every kind of edge of the target's band
            static const int at[] = {0, -1, 127, 128, 64, 63, -16, -17, 144, 145, -15, 143};
            for (uint32_t i = 0; i < N_OUT; ++i) s1[i] = 128 * int(target[i]) - 16384 + at[rng() % 12];
        }
        portable->bands(s1, b1);
        fast.bands(s1, b2);
        CHECK(std::memcmp(b1, b2, N_OUT) == 0);
        const int a1 = portable->corrections(s1, target, k, log2k, d1);
        const int a2 = fast.corrections(s1, target, k, log2k, d2);
        CHECK(a1 == a2 && std::memcmp(d1, d2, sizeof(d1)) == 0);
        // and against the text of FORMAT.md 2.2 and 2.4
        bool any = false, open = false, same = true;
        for (uint32_t i = 0; i < N_OUT; ++i) {
            const long K = long(k), S = s1[i], lo = 128 * long(target[i]) - 16384, e = lo + 64 - S;
            const long d = lo <= S && S <= lo + 127 ? 0 : (std::labs(e) > 80 ? floor_div(3 * e + K, 2 * K) : ceil_div(lo + (128 - K) / 2 - S, K));
            same = same && d == d1[i] && long(b1[i]) == std::max(0L, std::min(255L, floor_div(S + 16384, 128)));
            any = any || d != 0;
            open = open || S + K * d < lo || S + K * d > lo + 127;
        }
        CHECK(same && a1 == (any ? (open ? 3 : 1) : 0));
        std::vector<int16_t> w1 = w, w2 = w;
        const int o1 = portable->apply(w1.data(), fr.data(), k, d1);
        const int o2 = fast.apply(w2.data(), fr.data(), k, d1);
        CHECK((o1 != 0) == (o2 != 0));
        if (o1 == 0) CHECK(w1 == w2);                     // after a failure the weights are thrown away
        saturated += o1 != 0;
        ++rounds;
    }
    CHECK(saturated > 0 && saturated < rounds);
    std::printf("  portable and fast code agree: %d hash lengths, %d rounds of the network loops (%d of them past the weight limit)\n",
                hashes, rounds, saturated);
}

// How many threads a forced training of this shape really uses (net.cpp, train).
static unsigned threads_used(const Shape& s, unsigned asked) { return std::min(asked, std::max(2u, s.R() / 8)); }

static bool same_training(const TrainResult& a, const TrainResult& b, const Weights& wa, const Weights& wb) {
    return a.ok() && b.ok() && a.epochs == b.epochs && a.updates == b.updates && a.checks == b.checks && a.skipped == b.skipped &&
           std::memcmp(wa.data(), wb.data(), wa.bytes()) == 0;
}

static void test_training_many_threads() {
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(7 * i + 11);
    Keys keys;
    keys.derive(master);
    const std::vector<unsigned> counts = g_smoke ? std::vector<unsigned>{2, 7, 20} : std::vector<unsigned>{2, 3, 4, 5, 7, 8, 13, 20, 33};
    int runs = 0;
    unsigned most[33] = {};
    for (uint32_t k : {8u, 16u, 32u}) {
        Shape s;
        s.k = k;
        s.rho = (k == 8 ? 8u : (k == 16 ? 7u : 6u)) - (g_smoke ? 1u : 0u);          // 2048 rows
        for (const double load : {0.02, 0.5, 0.625}) {
            ConstraintList cons;
            random_cells(keys, std::max<size_t>(1, size_t(load * double(s.rows()))), 31 + k + uint64_t(load * 100), true, cons);
            Weights literal(s), one(s);
            uint32_t passes = 0;
            uint64_t corrected = 0;
            CHECK(reference_train(literal, keys, cons, &passes, &corrected));
            const TrainResult r1 = train(one, keys, cons, 1);
            CHECK(r1.ok() && r1.epochs == passes && r1.updates == corrected && r1.checks + r1.skipped == uint64_t(passes) * cons.size() && std::memcmp(one.data(), literal.data(), one.bytes()) == 0);
            // the same cells already stored, and a few new ones: most of the work is skipping
            ConstraintList more = cons, extra;
            for (Constraint& c : more) c.fresh = false;
            random_cells(keys, 5, 977 + k, true, extra);
            more.insert(more.end(), extra.begin(), extra.end());
            std::sort(more.begin(), more.end(), by_digest);
            Weights warm_one = one;
            const TrainResult rw1 = train(warm_one, keys, more, 1);
            CHECK(rw1.ok());
            for (unsigned t : counts) {
                for (int portable = 0; portable < 2; ++portable) {
                    if (portable && t != 7) continue;
                    Tuned tuned(0, true, portable != 0);
                    Weights w(s);
                    const TrainResult r = train(w, keys, cons, t);
                    CHECK(same_training(r1, r, one, w));
                    CHECK_EQ(r.threads, cons.size() < 2 ? 1u : threads_used(s, t));
                    most[k] = std::max(most[k], r.threads);
                    Weights warm = one;
                    const TrainResult rw = train(warm, keys, more, t);
                    CHECK(same_training(rw1, rw, warm_one, warm));
                    runs += 2;
                }
            }
        }
        // beyond capacity every number of threads must report failure
        Shape tiny = s;
        tiny.rho = 3;
        ConstraintList over;
        random_cells(keys, size_t(tiny.rows()) * 5 / 4, 5 + k, true, over);
        for (unsigned t : g_smoke ? std::vector<unsigned>{1, 9} : std::vector<unsigned>{1, 4, 9, 20}) {
            Tuned tuned(0, true);
            Weights w(tiny);
            CHECK(!train(w, keys, over, t).ok());
        }
        // one cell per row: a weight runs into its limit, on several threads as on one
        ConstraintList wall;
        random_cells(keys, size_t(s.rows()), 15 + k, true, wall);
        TrainResult alone;
        { Weights w(s); alone = train(w, keys, wall, 1); }
        CHECK(!alone.ok());
        for (unsigned t : {4u, 8u}) { Tuned tuned(0, true); Weights w(s); CHECK(train(w, keys, wall, t).status == alone.status); }
    }
    // More than 256 passes, at which the one-byte marks of the threads start again: the first
    // load above 0.86 that is stored, but only after so many.
    {
        Shape s;
        s.k = 32;
        s.rho = g_smoke ? 5 : 6;
        ConstraintList cons;
        Weights one(s);
        TrainResult r1;
        double load = 0.86;
        for (; load < 0.97; load += 0.01) {
            cons.clear();
            random_cells(keys, size_t(load * double(s.rows())), 4711, true, cons);
            one = Weights(s);
            r1 = train(one, keys, cons, 1);
            if (r1.ok() && r1.epochs > 256) break;
        }
        CHECK(r1.ok() && r1.epochs > 256);
        Weights literal(s);
        uint32_t passes = 0;
        CHECK(reference_train(literal, keys, cons, &passes) && passes == r1.epochs && std::memcmp(one.data(), literal.data(), one.bytes()) == 0);
        unsigned used = 0;
        for (unsigned t : {2u, 7u}) {
            Tuned tuned(0, true);
            Weights w(s);
            const TrainResult r = train(w, keys, cons, t);
            CHECK(same_training(r1, r, one, w));
            CHECK_EQ(r.threads, threads_used(s, t));
            used = r.threads;
        }
        std::printf("  a training of %u passes (load %.2f): the same on 1, 2 and %u threads and by the literal loop\n", r1.epochs, load, used);
    }
    // large enough for many threads to be used without being forced
    {
        Shape s;
        s.k = 32;
        s.rho = g_smoke ? 9 : 11;
        ConstraintList cons;
        random_cells(keys, size_t(s.capacity()), 90210, true, cons);
        Weights one(s), many(s), plain(s);
        const TrainResult r1 = train(one, keys, cons, 1), r20 = train(many, keys, cons, 20);
        CHECK(same_training(r1, r20, one, many));
        { Tuned t(0, false, true); const TrainResult rp = train(plain, keys, cons, 20); CHECK(same_training(r1, rp, one, plain)); }
        CHECK_EQ(r20.threads, std::min(20u, s.R() / 64));
        std::printf("  %d trainings on several threads (up to %u with 8 inputs per cell, %u with 16, %u with 32) equal to one thread and to the literal loop (weights and all counters);\n"
                    "  %zu cells on %u threads: the same %u passes, %llu corrections, %llu examinations as on one\n",
                    runs, most[8], most[16], most[32], cons.size(), r20.threads, r20.epochs, static_cast<unsigned long long>(r20.updates), static_cast<unsigned long long>(r20.checks));
    }
}

static bool same_content(const EntityList& a, const EntityList& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].id != b[i].id || a[i].facts.size() != b[i].facts.size()) return false;
        for (size_t j = 0; j < a[i].facts.size(); ++j)
            if (a[i].facts[j].attr != b[i].facts[j].attr || !a[i].facts[j].value.same(b[i].facts[j].value)) return false;
    }
    return true;
}
static bool same_cells(const ConstraintList& a, const ConstraintList& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i].digest != b[i].digest || std::memcmp(a[i].target, b[i].target, TARGET) != 0 || a[i].fresh != b[i].fresh) return false;
    return true;
}

static void test_walks_many_threads() {
    auto a = make("walks.ndb");
    if (!a) { CHECK(false); return; }
    std::mt19937_64 rng(g_seed + 808);
    const int n = g_smoke ? 60 : 300;
    for (int i = 0; i < n; ++i) {
        const std::string id = "entity " + std::string(size_t(rng() % 40), 'e') + std::to_string(i);
        const int m = int(rng() % 7);
        if (m == 0) CHECK(a->stage_create(B(id)).code == StageCode::Ok);
        for (int j = 0; j < m; ++j) {
            const RVal v = rng() % 3 ? RI(int64_t(rng())) : RS(std::string(size_t(rng() % 90), char('a' + rng() % 26)));
            CHECK(a->stage_set(B(id), B("attribute " + std::to_string(j * j)), V(v), WriteMode::Upsert).code == StageCode::Ok);
        }
    }
    CHECK(a->commit().kind == CommitReport::Committed);
    struct Walk { ConstraintList cells; EntityList content; uint64_t reads = 0; std::string error; };
    auto walk = [&](const Weights& w, unsigned threads, Walk& out) {
        CellView v(w, a->keys(), nullptr);
        try { traverse(v, &out.cells, &out.content, true, threads); } catch (const ArchiveError& e) { out.error = e.what(); }
        out.reads = v.reads();
    };
    Walk one;
    walk(a->weights(), 1, one);
    CHECK(one.error.empty() && one.content.size() == size_t(n));
    int walks = 0;
    for (unsigned t : {2u, 3u, 5u, 8u, 20u, 64u}) {
        for (int rep = 0; rep < 3; ++rep) {
            Tuned tuned(0, true);
            Walk many;
            walk(a->weights(), t, many);
            CHECK(many.error.empty() && many.reads == one.reads);
            CHECK(same_cells(one.cells, many.cells) && same_content(one.content, many.content));
            ++walks;
        }
    }
    // damage: many threads must report exactly what one thread reports
    std::map<std::string, int> kinds;
    const int trials = g_smoke ? 30 : 250;
    int failed = 0;
    for (int i = 0; i < trials; ++i) {
        Weights w = a->weights();
        const int hits = 1 + int(rng() % (i % 2 ? 40 : 3));
        for (int h = 0; h < hits; ++h) {
            int16_t* row = w.data() + size_t(rng() % w.shape().rows()) * N_OUT;
            for (uint32_t b = 0; b < N_OUT; ++b) row[b] = int16_t(-row[b]);
        }
        Walk s1, s2;
        walk(w, 1, s1);
        { Tuned tuned(0, true); walk(w, 7, s2); }
        CHECK_TEXT(s2.error, s1.error);
        if (s1.error.empty()) CHECK(same_cells(s1.cells, s2.cells));
        else ++failed;
        ++kinds[s1.error];
    }
    CHECK(failed > trials / 4 && kinds.size() >= 3);
    std::printf("  %d walks of %zu cells with 2 to 64 threads: same cells, content and read count as one thread;\n"
                "  %d damaged models: the same outcome as one thread each time (%d errors, %zu different outcomes)\n",
                walks, one.cells.size(), trials, failed, kinds.size());
}

// Whole archives: the same statements on the same file must give the same bytes after every
// commit, whatever the number of threads and whichever version of the inner loops runs.
static void test_files_any_threads() {
    const std::string base = "threads_base.ndb", work = "threads_run.ndb";
    { auto a = make(base); if (!a) { CHECK(false); return; } }
    const std::vector<uint8_t> start = file_bytes(path_of(base));
    std::vector<std::string> script;
    std::mt19937_64 rng(g_seed + 515);
    auto fact = [&](int i) {
        return "SET person" + std::to_string(i) + " a" + std::to_string(rng() % 5) + " = " +
               (rng() % 2 ? std::to_string(int64_t(rng() % 100000)) : "\"" + std::string(size_t(rng() % 60), char('a' + rng() % 26)) + "\"");
    };
    script.push_back("BEGIN");
    for (int i = 0; i < (g_smoke ? 80 : 400); ++i) script.push_back(fact(i % 97));
    script.push_back("COMMIT");
    for (int i = 0; i < (g_smoke ? 5 : 20); ++i) {
        script.push_back(fact(int(rng() % 120)));
        script.push_back("DROP person" + std::to_string(rng() % 97));
        if (i % 7 == 3) script.push_back("VACUUM");
    }
    script.push_back("BEGIN");
    for (int i = 0; i < (g_smoke ? 60 : 900); ++i) script.push_back(fact(1000 + i));          // growth: a rebuild
    script.push_back("COMMIT");
    script.push_back("BEGIN");
    for (int i = 0; i < 40; ++i) script.push_back("DROP person" + std::to_string(1000 + i));   // many cells to overwrite
    script.push_back("COMMIT");
    script.push_back("VERIFY");
    script.push_back("SUM a1");
    script.push_back("ENTITIES");
    struct Config { unsigned threads; bool force, portable; };
    const Config configs[] = {{1, false, true}, {1, false, false}, {4, true, false}, {7, true, false}, {20, true, false}, {13, true, true}, {0, false, false}};
    std::vector<std::string> hashes, answers;
    int compared = 0;
    for (const Config& c : configs) {
        write_bytes(path_of(work), start);
        std::error_code ec;
        fs::remove(path_of(work) + ".lock", ec);
        Tuned tuned(0, c.force, c.portable);
        Options o;
        o.threads = c.threads;
        auto a = reopen(work, o);
        if (!a) { CHECK(false); return; }
        Session s(*a, SessionOptions());
        size_t step = 0;
        for (const std::string& stmt : script) {
            const uint64_t g = a->generation();
            std::string text = run(s, stmt);
            const size_t sec = text.find(" s, state ");              // the only thing that may differ: the time taken
            if (sec != std::string::npos) text.erase(text.rfind(' ', sec - 1), sec - text.rfind(' ', sec - 1));
            const std::string hash = a->generation() != g ? sha256_of_file(path_of(work)) : std::string();
            if (&c == configs) { hashes.push_back(hash); answers.push_back(text); }
            else {
                CHECK_TEXT(text, answers[step]);
                CHECK_TEXT(hash, hashes[step]);
                if (!hash.empty()) ++compared;
            }
            ++step;
        }
    }
    CHECK(compared > 20);
    std::printf("  %zu statements under 7 settings (1 to 20 threads, fast and portable code): %d committed files byte-identical, all answers equal\n",
                script.size(), compared);
}

// How long a commit takes with more and more threads. Printed, not asserted; what is
// asserted is that every setting writes the same bytes.
static void test_speed() {
    if (g_smoke) { std::printf("  skipped at smoke sizes\n"); return; }
    const std::string base = "speed_base.ndb", work = "speed_run.ndb";
    const int n = 10000;
    {
        auto a = make(base);
        if (!a) { CHECK(false); return; }
        std::mt19937_64 rng(77);
        for (int i = 0; i < n; ++i) {
            const std::string id = "person-" + std::to_string(i);
            CHECK(a->stage_set(B(id), B("name"), V(RS("Nome Cognome " + std::to_string(rng() % 100000))), WriteMode::Upsert).code == StageCode::Ok);
            CHECK(a->stage_set(B(id), B("city"), V(RS("Gorizia")), WriteMode::Upsert).code == StageCode::Ok);
            for (const char* attr : {"age", "salary", "year"})
                CHECK(a->stage_set(B(id), B(attr), V(RI(int64_t(rng() % 5000))), WriteMode::Upsert).code == StageCode::Ok);
        }
        CHECK(a->commit().kind == CommitReport::Committed);
    }
    const std::vector<uint8_t> start = file_bytes(path_of(base));
    const unsigned all = plat::hardware_threads();
    struct Config { unsigned threads; bool portable; };
    std::vector<Config> configs = {{4, true}, {1, false}, {2, false}, {4, false}, {8, false}};
    for (unsigned t : {12u, 14u, 16u}) if (all > t) configs.push_back({t, false});
    if (all > 8) configs.push_back({all, false});
    // What the memory itself can deliver, for comparison: rows of 64 bytes read at random
    // places of the model, which is what training mostly does.
    {
        Shape s;
        s.k = 32;
        s.rho = 13;
        Weights w(s);
        std::printf("  random rows read from %zu MiB, GB/s:", w.bytes() >> 20);
        for (unsigned t : {1u, 2u, 4u, 8u, 12u, 14u, 16u, 20u}) {
            if (t > all) break;
            const int rounds = 60000;
            std::vector<uint64_t> sums(size_t(t) * 16);
            const double t0 = plat::now_seconds();
            auto job = [&](unsigned me) {
                uint64_t x = 88172645463325252ull + me * 977, sum = 0;
                for (int i = 0; i < rounds; ++i) {
                    const int16_t* rows[32];
                    for (const int16_t*& r : rows) {
                        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                        r = w.row(uint32_t(x % s.rows()));
                        prefetch(r);
                    }
                    for (const int16_t* r : rows) sum += uint64_t(r[0]);
                }
                sums[size_t(me) * 16] = sum;
            };
            run_workers(t, job);
            const double dt = plat::now_seconds() - t0;
            std::printf(" %u threads %.1f,", t, double(t) * rounds * 32 * 64 / dt / 1e9);
        }
        std::printf("\n");
    }
    std::printf("  automatic number of threads: %u of %u; %d entities, 129 901 cells; seconds\n  %-22s | %7s %8s %7s %7s %7s | %8s %8s %7s %7s | %7s\n", resolve_threads(0), all, n, "threads", "update",
                "collect", "train", "verify", "save", "rebuild", "train", "verify", "save", "VERIFY");
    std::string h_update, h_rebuild;
    for (const Config& c : configs) {
        write_bytes(path_of(work), start);
        Tuned tuned(0, false, c.portable);
        Options o;
        o.threads = c.threads;
        auto a = reopen(work, o);
        if (!a) { CHECK(false); return; }
        CHECK(a->stage_set(B("person-5000"), B("salary"), V(RI(123456)), WriteMode::UpdateOnly).code == StageCode::Ok);
        double t = plat::now_seconds();
        const CommitReport up = a->commit();
        const double t_up = plat::now_seconds() - t;
        CHECK(up.kind == CommitReport::Committed && !up.rebuilt);
        const std::string h1 = sha256_of_file(path_of(work));
        t = plat::now_seconds();
        const CommitReport re = a->vacuum();
        const double t_re = plat::now_seconds() - t;
        CHECK(re.kind == CommitReport::Committed && re.rebuilt);
        const std::string h2 = sha256_of_file(path_of(work));
        t = plat::now_seconds();
        a->verify();
        const double t_v = plat::now_seconds() - t;
        if (h_update.empty()) { h_update = h1; h_rebuild = h2; }
        CHECK_TEXT(h1, h_update);
        CHECK_TEXT(h2, h_rebuild);
        const std::string what = std::to_string(c.threads) + (c.portable ? ", portable code" : std::string(", ") + acceleration());
        std::printf("  %-22s | %7.3f %8.3f %7.3f %7.3f %7.3f | %8.3f %8.3f %7.3f %7.3f | %7.3f\n", what.c_str(), t_up, up.t_collect,
                    up.t_train, up.t_verify, up.t_save, t_re, re.t_train, re.t_verify, re.t_save, t_v);
        std::fflush(stdout);
    }
    std::printf("  every setting wrote the same bytes, for the update and for the rebuild\n");
#ifndef _WIN32
    {   // are the weights on large pages? (a hint the system may ignore)
        std::ifstream policy("/sys/kernel/mm/transparent_hugepage/enabled");
        std::string line, huge = "unknown";
        std::getline(policy, line);
        auto a = reopen(base);
        std::ifstream maps("/proc/self/smaps_rollup");
        for (std::string l; std::getline(maps, l);) if (l.compare(0, 14, "AnonHugePages:") == 0) huge = l.substr(14);
        std::printf("  large pages: policy \"%s\"; in use with this archive open:%s\n", line.c_str(), huge.c_str());
    }
#endif
    remove_archive(path_of(base));
    remove_archive(path_of(work));
}

struct SweepTotals { uint64_t points = 0, rejected = 0, committed = 0, in_doubt = 0, lost = 0, answered = 0, nothing_done = 0; };

struct SweepCase {
    const char* what;
    std::vector<std::string> before;                 // executed first, with memory to spare
    std::string statement;                           // executed with one allocation failing
    Outcome normal;                                  // its outcome when nothing fails
    const RModel* after;                             // the content once it is acquired (null: a query)
    bool rekey;
    const char* point = "";                          // a fault point armed at the same time
};

// Runs one statement again and again, each time with another of its allocations failing, and
// checks that every answer is true: rejected and nothing changed, or acquired and everything
// there, or explicitly undecided with a file that is intact.
static void memory_sweep(const std::string& name, const RModel& base, const SweepCase& sc, bool rest, SweepTotals& tot) {
    const std::string path = path_of(name);
    const std::vector<uint8_t> image = file_bytes(path);
    const SecBytes line = SB(sc.statement), np = SB("a passphrase for the memory sweep");
    std::unique_ptr<Archive> a;
    std::unique_ptr<Session> s;
    auto fresh = [&]() {
        s.reset();
        a.reset();
        std::error_code ec;
        fs::remove(path + ".tmp", ec);
        fs::remove(path + ".moved", ec);
        write_bytes(path, image);
        a = reopen(name);
        if (a) s.reset(new Session(*a, SessionOptions(), [&np](SecBytes& p, std::string*) { p = np; return true; }));
        CHECK(a != nullptr);
        return a != nullptr;
    };
    if (!fresh()) return;
    for (const std::string& b : sc.before) run(*s, b);
    uint64_t total = 0;
    std::string normal_text;
    {
        SecBytes out;
        testhook::arm(sc.point);
        AllocFault count(UINT64_MAX, false);
        const Outcome oc = s->execute(line, out);
        total = count.stop();
        testhook::arm("");
        CHECK(oc == sc.normal);
        normal_text = S(out);
    }
    if (!fresh()) return;
    const int failures_before = g_failures;
    std::vector<uint64_t> points = fault_points(total);
    // Once a replace has left neither file, nothing is allocated any more until the answer is
    // complete, so no failing allocation falls there; one run without any shows that answer.
    // (An allocation added there would be answered as undecided, and fail the checks below.)
    if (std::string(sc.point) == "replace_loses_file") points.push_back(total + 1);
    for (uint64_t at : points) {
        const uint64_t g0 = a->generation();
        for (const std::string& b : sc.before) run(*s, b);
        SecBytes out;
        Outcome oc = Outcome::Empty;
        bool escaped = false;
        testhook::arm(sc.point);
        {
            AllocFault fault(at, rest);
            try { oc = s->execute(line, out); } catch (const std::bad_alloc&) { escaped = true; }
        }
        testhook::arm("");
        const std::string text = S(out);
        if (at <= total) ++tot.points;
        bool renew = true;
        if (escaped) {
            // only before anything was done: the room for the answer could not be had
            ++tot.nothing_done;
            CHECK_EQ(at, uint64_t(1));
            CHECK(text.empty() && a->generation() == g0 && !a->failed());
            CHECK(file_bytes(path) == image && same_as_model(*a, base));
        } else if (oc == Outcome::Rejected) {
            ++tot.rejected;
            CHECK(text.compare(0, 9, "REJECTED ") == 0 && text.find("the archive is unchanged") != std::string::npos);
            if (!sc.before.empty()) CHECK(text.find("discarded") != std::string::npos);
            CHECK(!s->in_transaction() && a->staged_ops() == 0 && a->staged_cells() == 0);
            CHECK(a->generation() == g0 && !a->failed());
            CHECK(file_bytes(path) == image);
            CHECK(!fs::exists(path + ".tmp"));
            CHECK(same_as_model(*a, base));
            renew = false;                                    // the same session simply goes on
        } else if (oc == Outcome::Committed && sc.after) {
            ++tot.committed;
            CHECK(text.compare(0, 10, "COMMITTED ") == 0);
            CHECK(a->generation() == g0 + 1 && !a->failed());
            CHECK_HAS(text, "state " + a->state_id());
            if (std::string(sc.point) == "dirsync_fail") CHECK_HAS(text, "durability not confirmed");      // never lost with the report
            CHECK(!fs::exists(path + ".tmp"));
            CHECK(same_as_model(*a, *sc.after));
            s.reset();
            a.reset();
            OpenStatus st = OpenStatus::Ok;
            auto b = reopen(name, Options(), &st, sc.rekey ? &np : nullptr);
            CHECK(b && b->generation() == g0 + 1 && same_as_model(*b, *sc.after));
        } else if (oc == Outcome::ArchiveError && !a->commit_in_doubt() && std::string(sc.point) == "replace_loses_file") {
            // neither image is in place, and that was seen: no answer may suggest otherwise
            ++tot.lost;
            CHECK(a->failed() && at == total + 1);
            CHECK_HAS(text, "in an unknown state after a failed replace");
            CHECK(!fs::exists(path) && file_bytes(path + ".moved") == image && fs::exists(path + ".tmp"));
        } else if (oc == Outcome::ArchiveError && sc.after) {
            ++tot.in_doubt;
            CHECK(a->failed() && a->commit_in_doubt());
            CHECK_HAS(text, "the file is either the previous or the new state");
            s.reset();
            a.reset();
            OpenStatus st = OpenStatus::Ok;
            auto b = reopen(name, Options(), &st);             // which of the two? the generation tells
            if (!b && sc.rekey) b = reopen(name, Options(), &st, &np);
            CHECK(b != nullptr);
            if (b) CHECK(b->generation() == g0 ? same_as_model(*b, base) : (b->generation() == g0 + 1 && same_as_model(*b, *sc.after)));
        } else {
            ++tot.answered;                                    // the failed allocation was not needed for the answer
            CHECK(oc == sc.normal && !sc.after && text == normal_text);
            renew = !sc.before.empty();
        }
        if (g_failures > failures_before + 5) { std::printf("  %s, allocation %llu: giving up\n", sc.what, static_cast<unsigned long long>(at)); return; }
        if (renew && !fresh()) return;
    }
    s.reset();
    a.reset();
    write_bytes(path, image);
}

static void test_out_of_memory() {
    const std::string name = "memory.ndb";
    RModel base;
    {
        auto a = make(name);
        if (!a) { CHECK(false); return; }
        load_example(*a, base);
    }
    RModel with_set = base, with_tx = base;
    const std::string text40(40, 'm');
    with_set["Marco"]["note"] = RS(text40);
    with_tx.erase("Anna");
    with_tx["Marco"].erase("Citt\xC3\xA0");
    with_tx["Luca"]["Et\xC3\xA0"] = RI(50);
    const std::vector<std::string> tx = {"BEGIN", "DROP Anna", "DELETE Marco Citt\xC3\xA0", "SET Luca Et\xC3\xA0 = 50"};
    const std::vector<SweepCase> cases = {
        {"SET", {}, "SET Marco note = \"" + text40 + "\"", Outcome::Committed, &with_set, false},
        {"COMMIT of a transaction", tx, "COMMIT", Outcome::Committed, &with_tx, false},
        {"SET with an unflushed directory", {}, "SET Marco note = \"" + text40 + "\"", Outcome::Committed, &with_set, false, "dirsync_fail"},
        {"SET whose replace leaves neither file", {}, "SET Marco note = \"" + text40 + "\"", Outcome::ArchiveError, &with_set, false, "replace_loses_file"},
        {"VACUUM", {}, "VACUUM", Outcome::Committed, &base, false},
        {"REKEY", {}, "REKEY", Outcome::Committed, &base, true},
        {"SET inside a transaction", tx, "SET Marco note = \"" + text40 + "\"", Outcome::Staged, nullptr, false},
        {"DROP inside a transaction", {"BEGIN", "SET Luca Et\xC3\xA0 = 50"}, "DROP Marco", Outcome::Staged, nullptr, false},
        {"FIND", {}, "FIND WHERE Stipendio > 1000 SHOW Citt\xC3\xA0, Et\xC3\xA0", Outcome::Ok, nullptr, false},
        {"GET", {}, "GET Marco", Outcome::Ok, nullptr, false},
        {"VERIFY", {}, "VERIFY", Outcome::Ok, nullptr, false},
    };
    SweepTotals tot;
    for (const SweepCase& sc : cases) {
        for (bool rest : {false, true}) memory_sweep(name, base, sc, rest, tot);
    }
    CHECK(tot.rejected > 0 && tot.committed > 0 && tot.in_doubt > 0 && tot.lost > 0);          // each kind of answer was really produced
    std::printf("  statements: %llu runs, each with one allocation failing (half of them with all later ones failing too): %llu rejected "
                "with nothing changed,\n  %llu acquired in full, %llu undecided with an intact file, %llu answered all the same, %llu not begun;\n  "
                "a replace that left neither file: said so in %llu runs, with no allocation left to fail by then\n",
                static_cast<unsigned long long>(tot.points), static_cast<unsigned long long>(tot.rejected),
                static_cast<unsigned long long>(tot.committed), static_cast<unsigned long long>(tot.in_doubt),
                static_cast<unsigned long long>(tot.answered), static_cast<unsigned long long>(tot.nothing_done),
                static_cast<unsigned long long>(tot.lost));

    // The same with the walks and the training spread over threads, although the archive is
    // small: which allocation fails, and in which thread, now differs from run to run; that
    // every answer is true may not.
    {
        SweepTotals many;
        for (const SweepCase& sc : cases) {
            if (*sc.point || (sc.after == nullptr && std::string(sc.what) != "VERIFY")) continue;
            Tuned tuned(6, true);
            for (bool rest : {false, true}) memory_sweep(name, base, sc, rest, many);
        }
        CHECK(many.rejected > 0 && many.committed > 0);
        std::printf("  with 6 threads: %llu runs, %llu rejected with nothing changed, %llu acquired in full, %llu undecided, %llu answered, %llu not begun\n",
                    static_cast<unsigned long long>(many.points), static_cast<unsigned long long>(many.rejected),
                    static_cast<unsigned long long>(many.committed), static_cast<unsigned long long>(many.in_doubt),
                    static_cast<unsigned long long>(many.answered), static_cast<unsigned long long>(many.nothing_done));
    }

    // the library itself: half a mutation is never kept, and the caller may go on
    {
        auto a = reopen(name);
        if (!a) { CHECK(false); return; }
        const Value v = V(RS(std::string(200, 'v')));
        uint64_t total = 0, failed = 0;
        auto stage_two = [&]() { return a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(1)), WriteMode::Upsert).code == StageCode::Ok; };
        CHECK(stage_two());
        { AllocFault count(UINT64_MAX, false); a->stage_set(B("Anna"), B("memo"), v, WriteMode::Upsert); total = count.stop(); }
        a->rollback();
        for (uint64_t at : fault_points(total)) {
            CHECK(stage_two());
            bool threw = false;
            {
                AllocFault fault(at, false);
                try { a->stage_set(B("Anna"), B("memo"), v, WriteMode::Upsert); } catch (const std::bad_alloc&) { threw = true; }
            }
            CHECK(threw && a->staged_cells() == 0 && a->staged_ops() == 0 && !a->failed());
            failed += threw;
            a->rollback();
        }
        CHECK(failed > 10 && same_as_model(*a, base));
    }

    // creating and opening
    CreateParams cp;
    cp.kdf_logN = 10;
    const std::string np = path_of("memory_new.ndb");
    uint64_t total = 0, creations = 0, opens = 0;
    remove_archive(np);
    { std::string err; AllocFault count(UINT64_MAX, false); auto a = Archive::create(np, PASS(), cp, Options(), &err); total = count.stop(); CHECK(a != nullptr); }
    for (uint64_t at : fault_points(total)) {
        remove_archive(np);
        std::string err;
        err.reserve(256);
        std::unique_ptr<Archive> a;
        { AllocFault fault(at, false); a = Archive::create(np, PASS(), cp, Options(), &err); }
        CHECK(a || (!err.empty() && !fs::exists(np)));
        CHECK(!fs::exists(np + ".tmp"));
        if (a) CHECK(same_as_model(*a, RModel()));
        ++creations;
    }
    { AllocFault count(UINT64_MAX, false); auto a = reopen(name); total = count.stop(); CHECK(a != nullptr); }
    for (uint64_t at : fault_points(total)) {
        OpenStatus st = OpenStatus::Ok;
        std::string err;
        err.reserve(256);
        std::unique_ptr<Archive> a;
        const std::string path = path_of(name);
        { AllocFault fault(at, false); a = Archive::open(path, PASS(), Options(), &st, &err); }
        CHECK(a || (st == OpenStatus::IoError && !err.empty()));      // never taken for damage or a wrong passphrase
        ++opens;
    }
    auto a = reopen(name);
    CHECK(a && same_as_model(*a, base));
    std::printf("  %llu creations and %llu openings with one allocation failing: an archive or a clean refusal, never debris, never \"damaged\"\n",
                static_cast<unsigned long long>(creations), static_cast<unsigned long long>(opens));
}

// Conditions that only the operating system can produce, produced for real where this user's
// rights allow it: a thread that cannot be started, a file that cannot be read, a file that
// cannot be deleted; and what a session leaves in its directory.
static void test_system_refusals() {
    // after a failed replace neither image is at the path: said so, and the new image is kept
    {
        RModel lm;
        auto a = make("lost.ndb");
        if (!a) { CHECK(false); return; }
        load_example(*a, lm);
        const std::string path = path_of("lost.ndb");
        const std::vector<uint8_t> before = file_bytes(path);
        std::error_code ec;
        fs::remove(path + ".moved", ec);
        Session s(*a, SessionOptions());
        Outcome oc = Outcome::Ok;
        testhook::arm("replace_loses_file");
        const std::string text = run(s, "SET Marco Peso = 70", &oc);
        testhook::arm("");
        CHECK(oc == Outcome::ArchiveError);
        CHECK_HAS(text, "ARCHIVE_ERROR the archive file is in an unknown state after a failed replace");
        CHECK(a->failed());
        CHECK(!fs::exists(path) && file_bytes(path + ".moved") == before);
        CHECK(fs::exists(path + ".tmp"));                          // possibly the only copy left: not deleted
        a.reset();
        fs::rename(path + ".moved", path, ec);                    // put back by hand, the archive opens at its last state
        auto b = reopen("lost.ndb");
        CHECK(b && same_as_model(*b, lm));
    }
    // nothing but the archive and its lock file is ever left in the directory
    {
        std::error_code ec;
        const fs::path dir = g_dir / "alone";
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        auto a = make("alone/only.ndb");
        if (!a) { CHECK(false); return; }
        RModel m;
        load_example(*a, m);
        Session s(*a, SessionOptions());
        for (const char* stmt : {"DELETE Marco Stipendio", "VACUUM", "BEGIN", "SET x y = 1", "ROLLBACK", "FIND SHOW Stipendio", "VERIFY", "BOGUS"}) run(s, stmt);
        std::set<std::string> names;
        for (const auto& entry : fs::directory_iterator(dir)) names.insert(entry.path().filename().string());
        CHECK(names == std::set<std::string>({"only.ndb", "only.ndb.lock"}));
    }
#ifndef _WIN32
    // a refused thread: the workers that exist train everything, with the same result
    {
        uint8_t master[32];
        for (int i = 0; i < 32; ++i) master[i] = uint8_t(5 * i + 1);
        Keys keys;
        keys.derive(master);
        Shape s;
        s.k = 32;
        s.rho = 7;
        ConstraintList cons;
        random_cells(keys, size_t(s.capacity()), 606, true, cons);        // 2048 cells: enough to use threads
        Weights alone(s), refused(s);
        CHECK(train(alone, keys, cons, 1).ok());
        bool blocked = false;
#ifndef __APPLE__                                             // there the limit is on processes, not threads, and cannot be raised again
        struct rlimit old;
        if (getrlimit(RLIMIT_NPROC, &old) == 0) {
            struct rlimit low = old;
            low.rlim_cur = 1;
            if (setrlimit(RLIMIT_NPROC, &low) == 0) {
                try { std::thread probe([]() {}); probe.join(); } catch (const std::system_error&) { blocked = true; }
                if (blocked) {
                    Tuned tuned(0, true);
                    CHECK(train(refused, keys, cons, 9).ok());
                    // and a whole commit: every phase falls back to the calling thread
                    RModel tm;
                    auto t = make("nothreads.ndb");
                    CHECK(t != nullptr);
                    if (t) {
                        load_example(*t, tm);
                        CHECK(t->vacuum().kind == CommitReport::Committed);
                        t->verify();
                        CHECK(same_as_model(*t, tm));
                    }
                }
                (void)setrlimit(RLIMIT_NPROC, &old);
            }
        }
#endif
        if (blocked) CHECK(std::memcmp(alone.data(), refused.data(), alone.bytes()) == 0);
        std::printf("  training when the system refuses every new thread: %s\n", blocked ? "same weights as with one thread" : "not checked (threads are not limited here)");
    }
    // memory running out while a passphrase is being typed: echo and signals are put back
    {
        const int master = posix_openpt(O_RDWR | O_NOCTTY);
        const bool ready = master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0;
        const std::string slave = ready ? std::string(ptsname(master)) : std::string();
        CHECK(ready);
        const pid_t pid = ready ? fork() : -1;
        if (pid == 0) {
            alarm(30);
            (void)signal(SIGINT, SIG_DFL);                               // a run started in the background may inherit it ignored
            (void)setsid();
            const int fd = open(slave.c_str(), O_RDWR);
            if (fd < 0) _exit(90);
            (void)ioctl(fd, TIOCSCTTY, 0);
            if (dup2(fd, 0) != 0 || dup2(fd, 2) != 2) _exit(91);
            int code = 0;
            for (int round = 0; round < 2; ++round) {                    // with the fault, then without it
                SecBytes typed;
                bool threw = false, got = false;
                {
                    AllocFault fault(round ? UINT64_MAX : 1, true);
                    try { got = plat::read_passphrase("type: ", typed); } catch (const std::bad_alloc&) { threw = true; }
                }
                struct termios t;
                struct sigaction sa;
                if (threw != (round == 0) || got == threw) code |= 1;
                if (got && S(typed) != "secret") code |= 8;               // nothing of the first line is left over
                if (tcgetattr(0, &t) != 0 || !(t.c_lflag & tcflag_t(ECHO))) code |= 2;
                if (sigaction(SIGINT, nullptr, &sa) != 0 || sa.sa_handler != SIG_DFL) code |= 4;
            }
            _exit(code);
        }
        CHECK(pid > 0);
        if (pid > 0) {
            std::string shown;
            size_t from = 0;
            int answered = 0, st = -1;
            for (int i = 0; i < 300 && waitpid(pid, &st, WNOHANG) == 0; ++i) {
                struct pollfd pf = {master, POLLIN, 0};
                char b[256];
                if (poll(&pf, 1, 100) > 0) {
                    const ssize_t n = read(master, b, sizeof(b));
                    if (n > 0) shown.append(b, size_t(n));
                    else usleep(10000);
                }
                const size_t p = shown.find("type: ", from);
                if (p == std::string::npos) continue;
                from = p + 6;
                ++answered;
                CHECK(write(master, "secret\n", 7) == 7);
            }
            CHECK_EQ(answered, 2);
            CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) std::printf("  prompt test: child status %d (1 result, 2 echo, 4 signal, 8 leftover)\n", st);
            CHECK(shown.find("secret") == std::string::npos);
        }
        if (master >= 0) close(master);
    }
    // FORMAT.md 7 step 0, second outcome: a file that cannot be read is not a changed file
    {
        RModel um;
        auto u = make("unread.ndb");
        if (!u) { CHECK(false); return; }
        load_example(*u, um);
        const std::string up = path_of("unread.ndb");
        const std::vector<uint8_t> before = file_bytes(up);
        std::error_code ec;
        const fs::perms old = fs::status(up).permissions();
        fs::permissions(up, fs::perms::none, ec);
        const bool blocked = !ec && !std::ifstream(up, std::ios::binary).is_open();
        if (blocked) {
            CHECK(u->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(78)), WriteMode::Upsert).code == StageCode::Ok);
            const CommitReport ur = u->commit();
            fs::permissions(up, old, ec);
            CHECK(ur.kind == CommitReport::Rejected && !ur.session_ended);
            CHECK_HAS(ur.reason, "could not be read to check it");
            CHECK(!u->failed() && u->staged_ops() == 0);
            CHECK(file_bytes(up) == before && !fs::exists(up + ".tmp"));
            CHECK(same_as_model(*u, um));
            CHECK(u->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(78)), WriteMode::Upsert).code == StageCode::Ok);
            um["Marco"]["Et\xC3\xA0"] = RI(78);
            CHECK(u->commit().kind == CommitReport::Committed);
            CHECK(same_as_model(*u, um));
        }
        fs::permissions(up, old, ec);
        std::printf("  archive file unreadable at commit: %s\n", blocked ? "rejected, session continued, next commit accepted" : "not checked (this user can read any file)");
    }
    // the remains of an interrupted commit that cannot be deleted block, and are not called discarded
    {
        std::error_code ec;
        const fs::path dir = g_dir / "locked";
        fs::permissions(dir, fs::perms::owner_all, ec);
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        RModel lm;
        {
            auto a = make("locked/held.ndb");
            if (!a) { CHECK(false); return; }
            load_example(*a, lm);
        }
        const std::string path = path_of("locked/held.ndb");
        const std::vector<uint8_t> image = file_bytes(path);
        const std::vector<uint8_t> partial(image.begin(), image.begin() + 777);
        write_bytes(path + ".tmp", partial);
        fs::permissions(dir, fs::perms::owner_read | fs::perms::owner_exec, ec);
        const bool blocked = !ec && !std::ofstream((dir / "probe").string()).is_open();
        if (blocked) {
            OpenStatus st = OpenStatus::Ok;
            std::string err;
            CHECK(Archive::open(path, PASS(), Options(), &st, &err) == nullptr && st == OpenStatus::Blocked);
            CHECK_HAS(err, "cannot be removed");
            CHECK(file_bytes(path + ".tmp") == partial);
            fs::permissions(dir, fs::perms::owner_all, ec);
            auto a = Archive::open(path, PASS(), Options(), &st, &err);
            CHECK(a && !a->open_note().empty() && !fs::exists(path + ".tmp"));
            if (a) {
                write_bytes(path + ".tmp", partial);                  // the same during a session
                fs::permissions(dir, fs::perms::owner_read | fs::perms::owner_exec, ec);
                CHECK(a->stage_set(B("Marco"), B("Et\xC3\xA0"), V(RI(3)), WriteMode::Upsert).code == StageCode::Ok);
                const CommitReport r = a->commit();
                fs::permissions(dir, fs::perms::owner_all, ec);
                CHECK(r.kind == CommitReport::Rejected && !r.session_ended && !a->failed());
                CHECK_HAS(r.reason, "cannot be removed");
                CHECK(file_bytes(path) == image && same_as_model(*a, lm));
                CHECK(a->vacuum().kind == CommitReport::Committed && same_as_model(*a, lm));
            }
        }
        fs::permissions(dir, fs::perms::owner_all, ec);
        std::printf("  leftover that cannot be deleted: %s\n", blocked ? "blocks open and commit, nothing changed" : "not checked (this user can write anywhere)");
    }
#endif
}

// FORMAT.md 9: rules of the statement language that no earlier test touches.
static void test_language_rules() {
    auto a = make("rules.ndb");
    if (!a) { CHECK(false); return; }
    int rekeys = 0;
    Session s(*a, SessionOptions(), [&rekeys](SecBytes& p, std::string* why) {
        ++rekeys;
        if (rekeys == 1) return false;                         // none supplied
        if (rekeys == 2) { *why = "the two passphrases differ"; return false; }
        p = SB("another one");
        return true;
    });
    Outcome oc = Outcome::Ok;
    run(s, "BEGIN");
    // x = (a, b, c): every combination of three yes/no attributes
    for (int i = 0; i < 8; ++i) {
        const std::string id = std::string("x") + char('0' + (i >> 2)) + char('0' + ((i >> 1) & 1)) + char('0' + (i & 1));
        run(s, "SET " + id + " a = " + std::to_string(i >> 2));
        run(s, "SET " + id + " b = " + std::to_string((i >> 1) & 1));
        run(s, "SET " + id + " c = " + std::to_string(i & 1));
    }
    CHECK_HAS(run(s, "REKEY", &oc), "INVALID REKEY is not allowed inside a transaction");
    CHECK(oc == Outcome::Invalid && rekeys == 0);
    CHECK_HAS(run(s, "VACUUM", &oc), "INVALID VACUUM is not allowed inside a transaction");
    SecBytes line_out;
    CHECK(s.refuse_line("the line is longer than 1 MiB", line_out) == Outcome::Invalid);
    {   // with room for the answer, refusing a line needs no memory at all
        SecBytes room;
        room.reserve(512);
        Session other(*a, SessionOptions());
        Outcome refused = Outcome::Ok;
        bool threw = false;
        {
            AllocFault none(1, true);
            try { refused = other.refuse_line("the line is longer than 1 MiB", room); } catch (const std::bad_alloc&) { threw = true; }
        }
        CHECK(!threw && refused == Outcome::Invalid);
        CHECK_TEXT(S(room), "INVALID the line is longer than 1 MiB\n");
    }
    CHECK_TEXT(S(line_out), "INVALID the line is longer than 1 MiB\n");
    CHECK_HAS(run(s, "COMMIT", &oc), "COMMITTED 24 staged operations (3 statements of this transaction were refused and are not part of it)");
    // the same selections computed here with C++'s own operators and explicit parentheses
    struct Rule { const char* cond; std::function<bool(bool, bool, bool)> f; };
    const Rule rules[] = {
        {"a = 1 OR b = 1 AND c = 1", [](bool x, bool y, bool z) { return x || (y && z); }},
        {"a = 1 AND b = 1 OR c = 1", [](bool x, bool y, bool z) { return (x && y) || z; }},
        {"NOT a = 1 AND b = 1", [](bool x, bool y, bool) { return (!x) && y; }},
        {"NOT a = 1 OR b = 1 AND NOT c = 1", [](bool x, bool y, bool z) { return (!x) || (y && !z); }},
        {"NOT (a = 1 OR b = 1) AND c = 1", [](bool x, bool y, bool z) { return !(x || y) && z; }},
        {"(a = 1 OR b = 1) AND c = 1", [](bool x, bool y, bool z) { return (x || y) && z; }},
    };
    for (const Rule& r : rules) {
        std::string want;
        int n = 0;
        for (int i = 0; i < 8; ++i) {
            if (!r.f((i >> 2) != 0, ((i >> 1) & 1) != 0, (i & 1) != 0)) continue;
            want += std::string("  \"x") + char('0' + (i >> 2)) + char('0' + ((i >> 1) & 1)) + char('0' + (i & 1)) + "\"\n";
            ++n;
        }
        CHECK_TEXT(run(s, std::string("FIND WHERE ") + r.cond), "OK " + std::to_string(n) + " of 8 entities selected (complete list)\n" + want);
    }
    // nesting: 64 levels are accepted, the 65th is refused with a reason
    auto nested = [](int n) { return "COUNT WHERE " + std::string(size_t(n), '(') + "a = 1" + std::string(size_t(n), ')'); };
    CHECK_TEXT(run(s, nested(64)), "OK COUNT = 4 (of 8 entities)\n");
    CHECK_HAS(run(s, nested(65), &oc), "INVALID the condition is nested too deeply");
    CHECK(oc == Outcome::Invalid);
    // lists are in the order of the name bytes, also beyond ASCII
    for (int i = 0; i < 8; ++i) run(s, "DROP x" + std::string(1, char('0' + (i >> 2))) + char('0' + ((i >> 1) & 1)) + char('0' + (i & 1)));
    for (const char* id : {"\xE4\xB8\xAD", "z", "\xC3\xA9", "Z", "\xF0\x9F\x98\x80", "a", "\xC3\x89", "\xEF\xBC\xA1"}) run(s, std::string("CREATE ") + id);
    CHECK_TEXT(run(s, "ENTITIES"), "OK 8 entities (complete list)\n  \"Z\"\n  \"a\"\n  \"z\"\n  \"\xC3\x89\"\n  \"\xC3\xA9\"\n  \"\xE4\xB8\xAD\"\n  \"\xEF\xBC\xA1\"\n  \"\xF0\x9F\x98\x80\"\n");
    // REKEY says what was wrong with the new passphrase
    CHECK_TEXT(run(s, "REKEY"), "INVALID no new passphrase was supplied\n");
    CHECK_TEXT(run(s, "REKEY"), "INVALID the new passphrase was not accepted: the two passphrases differ\n");
    const uint32_t work_factor = a->kdf_logN();
    const uint64_t reads_before = a->reads();
    CHECK_HAS(run(s, "REKEY", &oc), "COMMITTED rekey");
    // the reads of the commit and the one that looks at the root first; the work factor stays
    const uint64_t reads_after = a->reads();
    CHECK_EQ(reads_after - reads_before, a->stats().last_commit.reads + 1);
    CHECK_EQ(a->kdf_logN(), work_factor);
    CHECK(oc == Outcome::Committed);
}

// DESIGN.md 7.4: superseded, rejected and closed models, staged cells and the tables of a
// commit are overwritten. The needles are pieces of the model itself, not of the content.
static void test_memory_residue() {
    if (kAddressSanitizer) {
        std::printf("  skipped: the process-memory scan is meaningless under AddressSanitizer\n");
        return;
    }
    { Tuned tuned(6, true); residue_session(true); }
    { Tuned tuned(1, false); residue_session(false); }
}

// Copies a file through a buffer that is overwritten afterwards. The library's own copy may
// leave the content, here a whole model, in freed memory (on macOS it goes through the heap),
// where the scan would take it for something the program had left.
#ifdef _MSC_VER
#  pragma warning(push)
#  pragma warning(disable : 4996)              // fopen: fine here
#endif
static bool copy_and_wipe(const std::string& from, const std::string& to) {
    std::vector<uint8_t, WipingAllocator<uint8_t>> buf(size_t(1) << 16);
    std::FILE* in = std::fopen(from.c_str(), "rb");
    std::FILE* out = in ? std::fopen(to.c_str(), "wb") : nullptr;
    bool ok = out && std::setvbuf(in, nullptr, _IONBF, 0) == 0 && std::setvbuf(out, nullptr, _IONBF, 0) == 0;
    while (ok) {
        const size_t n = std::fread(buf.data(), 1, buf.size(), in);
        if (n == 0) { ok = !std::ferror(in); break; }
        ok = std::fwrite(buf.data(), 1, n, out) == n;
    }
    if (out && std::fclose(out) != 0) ok = false;
    if (in) std::fclose(in);
    return ok;
}
#ifdef _MSC_VER
#  pragma warning(pop)
#endif

static void wiped_tables();
static void test_wiped_tables() {
    { Tuned tuned(6, true); wiped_tables(); }
    if (!kAddressSanitizer) { Tuned tuned(1, false); wiped_tables(); }
}
static void wiped_tables() {
    if (kAddressSanitizer) {
        std::printf("  skipped: the process-memory scan is meaningless under AddressSanitizer\n");
        return;
    }
    MemoryScan scan;
    const uint8_t mask = 0x5A;
    RModel m;
    {
        auto a = make("wiped.ndb");
        if (!a) { CHECK(false); return; }
        load_example(*a, m);
    }
    remove_archive(path_of("wiped_b.ndb"));
    CHECK(copy_and_wipe(path_of("wiped.ndb"), path_of("wiped_b.ndb")));   // same keys, same model
    const size_t N = 8, LEN = 48;
    // 48 bytes out of each of eight weight rows, masked
    auto rows_of = [&](Archive& x) {
        std::vector<Needle> v;
        for (uint32_t i = 0; i < N; ++i) {
            const uint8_t* row = reinterpret_cast<const uint8_t*>(x.weights().row(3 + 8 * i)) + 8;
            std::vector<uint8_t> b(LEN);
            for (size_t j = 0; j < LEN; ++j) b[j] = uint8_t(row[j] ^ mask);
            v.push_back({"a piece of a weight row", b});
        }
        return v;
    };
    auto still_live = [&](Archive& x, const Needle& n, uint32_t i) {
        const uint8_t* row = reinterpret_cast<const uint8_t*>(x.weights().row(3 + 8 * i)) + 8;
        for (size_t j = 0; j < LEN; ++j) if (uint8_t(row[j] ^ mask) != n.masked[j]) return false;
        return true;
    };
    size_t hits[8];
    // the model that a certain change leads to, taken from the twin archive
    std::vector<Needle> candidate;
    {
        auto b = reopen("wiped_b.ndb");
        if (!b) { CHECK(false); return; }
        Session sb(*b, SessionOptions());
        CHECK_HAS(run(sb, "SET Marco Et\xC3\xA0 = 26"), "COMMITTED");
        candidate = rows_of(*b);
        scan.count(candidate.data(), N, mask, hits);
        for (size_t i = 0; i < N; ++i) CHECK(hits[i] >= 1);                 // control: a live model is found
    }
    scan.count(candidate.data(), N, mask, hits);
    size_t closed = 0, rejected = 0, tried = 0, superseded = 0, compared = 0;
    for (size_t i = 0; i < N; ++i) closed += hits[i];
    CHECK_EQ(closed, size_t(0));                                          // a closed archive leaves no model behind
    auto a = reopen("wiped.ndb");
    if (!a) { CHECK(false); return; }
    Session s(*a, SessionOptions());
    testhook::arm("verify_fail");                                         // trained, then rejected
    CHECK_HAS(run(s, "SET Marco Et\xC3\xA0 = 26"), "REJECTED");
    testhook::arm("");
    scan.count(candidate.data(), N, mask, hits);
    for (uint32_t i = 0; i < N; ++i) {
        if (still_live(*a, candidate[i], i)) continue;                    // this piece is the same before and after
        rejected += hits[i];
        ++tried;
    }
    CHECK_EQ(rejected, size_t(0));
    CHECK(tried >= 1);
    for (const char* stmt : {"SET Marco Et\xC3\xA0 = 26", "VACUUM"}) {     // an incremental commit, a rebuild
        const std::vector<Needle> old = rows_of(*a);
        CHECK_HAS(run(s, stmt), "COMMITTED");
        if (stmt[0] == 'S')                                               // so the rejected model really was the one looked for
            for (uint32_t i = 0; i < N; ++i) CHECK(still_live(*a, candidate[i], i));
        scan.count(old.data(), N, mask, hits);
        for (uint32_t i = 0; i < N; ++i) {
            if (still_live(*a, old[i], i)) continue;                      // this piece did not change
            superseded += hits[i];
            ++compared;
        }
    }
    CHECK_EQ(superseded, size_t(0));
    CHECK(compared >= N);
    // a sealed cell: present while it is staged, gone after ROLLBACK and after COMMIT
    std::vector<Needle> cell(1);
    auto seal_into = [&]() {
        EntityRef e;
        CHECK(a->entity_exists(B("Marco"), &e));
        uint8_t p[PAYLOAD], t[TARGET];
        encode_fact_header(e.n_attrs, V(RI(123456789)), p);
        SecBytes ad;
        addr_fact(ad, B("Marco"), B("codice"));
        seal(a->keys(), address_digest(a->keys(), ad.data(), ad.size()), p, t);
        cell[0].what = "a staged cell";
        cell[0].masked.resize(TARGET);
        for (size_t i = 0; i < TARGET; ++i) cell[0].masked[i] = uint8_t(t[i] ^ mask);
        secure_zero(t, sizeof(t));
    };
    seal_into();
    scrub_stack();
    size_t staged = 0, rolled_back = 0, committed = 0;
    run(s, "BEGIN");
    CHECK_HAS(run(s, "SET Marco codice = 123456789"), "STAGED");
    scan.count(cell.data(), 1, mask, &staged);
    CHECK(staged >= 1);                                                   // control: the staged cell is found
    run(s, "ROLLBACK");
    scan.count(cell.data(), 1, mask, &rolled_back);
    CHECK_EQ(rolled_back, size_t(0));
    CHECK_HAS(run(s, "SET Marco codice = 123456789"), "incremental");      // same epoch: the same sealed cell, in every table of the commit
    scan.count(cell.data(), 1, mask, &committed);
    CHECK_EQ(committed, size_t(0));
    std::printf("  pieces of weight rows left in memory after closing: %zu, after a rejected commit: %zu (of %zu that differ), after being superseded: %zu (of %zu that changed);\n"
                "  a sealed cell found while staged: %zu, after ROLLBACK: %zu, after the commit that stored it: %zu\n",
                closed, rejected, tried, superseded, compared, staged, rolled_back, committed);
}

// Byte-exact comparison with two independent models. tools/reference/refvec.js and ref.js were
// written from the text of FORMAT.md by agents that saw neither this program nor each other;
// for a fixed passphrase and salt they both give the archive id, the state id after each commit and the SHA-256
// of the whole file. The files in tests/vectors were written by ref.js and are read here.
static void test_reference_vectors() {
    uint8_t salt[32];
    for (int i = 0; i < 32; ++i) salt[i] = uint8_t(i);
    CreateParams cp;
    cp.kdf_logN = 10;
    cp.fixed_salt = salt;
    struct Step {
        std::vector<std::string> statements;
        uint64_t generation, epoch, cells, scrubbed;
        uint32_t rho, epochs;
        bool rebuilt;
        const char* state;
        const char* sha256;
    };
    auto run_steps = [&](const std::string& name, const std::vector<Step>& steps) {
        const std::string path = path_of(name);
        remove_archive(path);
        std::string err;
        auto a = Archive::create(path, PASS(), cp, Options(), &err);
        if (!a) { CHECK(false); std::printf("  create failed: %s\n", err.c_str()); return; }
        CHECK_TEXT(a->archive_id(), "0c297aaa");
        CHECK_TEXT(a->state_id(), "a0fad80d1df96c5f");
        CHECK_TEXT(hex_of(file_bytes(path).data() + 88, 8), "0427e711eb162ef0");          // key check value in the header
        CHECK_TEXT(sha256_of_file(path), "14842c3bce9c262d9cf52c25ce7ae3874cd168f961b4d25d064b61adbd71194e");
        Session s(*a, SessionOptions());
        int number = 1;
        for (const Step& st : steps) {
            Outcome oc = Outcome::Ok;
            for (const std::string& stmt : st.statements) run(s, stmt, &oc);
            CHECK(oc == Outcome::Committed);
            const Stats now = a->stats();
            CHECK_EQ(now.generation, st.generation);
            CHECK_EQ(now.epoch, st.epoch);
            CHECK_EQ(now.shape.rho, st.rho);
            CHECK_EQ(now.root.n_cells, st.cells);
            CHECK_EQ(now.last_commit.rebuilt, st.rebuilt);
            CHECK_EQ(now.last_commit.epochs, st.epochs);
            CHECK_EQ(now.last_commit.scrubbed, st.scrubbed);
            CHECK_TEXT(a->state_id(), st.state);
            CHECK_TEXT(sha256_of_file(path), st.sha256);
            if (a->state_id() != st.state) std::printf("  %s: first difference from the reference model at commit %d\n", name.c_str(), number);
            ++number;
        }
    };
    std::vector<std::string> twenty = {"BEGIN"};
    for (int i = 1; i <= 20; ++i) twenty.push_back("SET e" + std::to_string(i) + " v = " + std::to_string(i));
    twenty.push_back("COMMIT");
    std::vector<std::string> swap = {"BEGIN"}, drop = {"BEGIN"};
    for (int i = 1; i <= 18; ++i) swap.push_back("DROP e" + std::to_string(i));
    for (int i = 1; i <= 23; ++i) swap.push_back("SET f" + std::to_string(i) + " v = " + std::to_string(i));
    swap.push_back("COMMIT");
    for (int i = 1; i <= 10; ++i) drop.push_back("DROP f" + std::to_string(i));
    drop.push_back("COMMIT");
    run_steps("vectors_a.ndb", {
        {{"BEGIN", "SET Marco Et\xC3\xA0 = 25", "SET Marco Citt\xC3\xA0 = \"Trieste\"", "SET Anna Et\xC3\xA0 = 35",
          "SET Anna note = \"0123456789012345678901234567890123456789\"", "CREATE Vuoto", "COMMIT"},
         2, 1, 16, 0, 1, 13, false, "ba9d09b55c61a5e7", "0953a8580a05ea2be959dde8878a4d9faa75ac27985aeae7a7461eb057429777"},
        {{"DELETE Marco Et\xC3\xA0"},
         3, 1, 14, 2, 1, 15, false, "a6bc0cbc58f9c8d8", "0b5c0e7868f47f7093f70d385d08178a0dfb4ce49df78b255d1caaab6b27986a"},
        {{"DROP Anna"},
         4, 1, 7, 7, 1, 15, false, "f520b28455c4ff9d", "cab5eb47377e1b808f691f21ff6efecf40a4bd015f6372c89d4cbdf770b4dcd9"},
        {{"VACUUM"},
         5, 5, 7, 0, 1, 13, true, "1439534a0a2dfe8d", "7e6ce09b129e285333751c88cfa7f5bec12b49e54ca785962cc750f0d95aabe4"},
        {twenty,
         6, 6, 87, 0, 3, 15, true, "981a5c989689f3bc", "cc4da56ea10737aa52716e75cc8f1ef09fa87776650b0fe089d298534a03735e"},
        {swap, 7, 7, 107, 0, 3, 19, true, "9c2130670e43dc28", "062d1b673de7b00578454557a693c88a95e4ddca6316d44cc21ba51b3d25c6eb"},
        {drop, 8, 7, 67, 40, 3, 17, false, "73b27424b4de98d1", "acbb61c6c6ad8e870db2a9a690b4220ebc0a8f8ad5a5771b6ac307fb19b1e3e0"},
    });
    CHECK_EQ(uint64_t(fs::file_size(path_of("vectors_a.ndb"))), uint64_t(16544));
    run_steps("vectors_b.ndb", {
        {{"SET Marco Et\xC3\xA0 = 25"},
         2, 1, 5, 0, 1, 13, false, "2b41ccc695762175", "2e1d2bbee2b32602ea0f88846d44bb91253764e1b246ab4bce757cca3f4f6bf1"},
        {{"VACUUM"},
         3, 3, 5, 0, 1, 12, true, "646407b5807ea4c0", "980f9ac485f8bbe736c61b347904dd335d804010e86af6378c544ce12670b788"},
    });
    std::vector<std::string> seven = {"BEGIN"}, none = {"BEGIN"}, many = {"BEGIN"};
    for (int i = 1; i <= 7; ++i) { seven.push_back("SET g" + std::to_string(i) + " v = " + std::to_string(i)); none.push_back("DROP g" + std::to_string(i)); }
    for (int i = 1; i <= 400; ++i) many.push_back("SET h" + std::to_string(i) + " v = " + std::to_string(i));
    for (auto* v : {&seven, &none, &many}) v->push_back("COMMIT");
    const std::string X = "\"a name of more than twenty-two bytes\"";
    run_steps("vectors_c.ndb", {
        {seven, 2, 1, 29, 0, 1, 17, false, "87dc75a7dc3eaaf3", "139a83aba79d16cb5411aa3aef5d69b049b2fd0b1e1e3bb605f7d126640730e6"},
        {none, 3, 3, 1, 0, 1, 13, true, "4faae40ecc149dad", "73de41ba1875f608596800161051809392b8004a7482c3bd50f548b8df7b8245"},
        {{"BEGIN", "SET " + X + " long = \"012345678901234567890123456789012345678901234567890123456789\"", "SET " + X + " empty = \"\"",
          "SET " + X + " none = NULL", "SET " + X + " minus = -1", "COMMIT"},
         4, 3, 14, 0, 1, 13, false, "b43c08355ba0cd88", "b49048dc35e9b351e00d8fbcbed8063c4e7826a876bbbc66fa0fd5c6c34ce489"},
        {{"BEGIN", "SET " + X + " long = \"short\"", "SET " + X + " minus = 7", "COMMIT"},
         5, 3, 12, 2, 1, 12, false, "1ddf8f2fd136ec1e", "99792cef813aac055cfcecac736a354388df11343e09236096259a16dcff284d"},
        {many, 6, 6, 1612, 0, 7, 21, true, "8914b8c38e731563", "e7c9d936966152961d50ac163f4527a820fdb16dcc487e8ca94d50780da43d76"},
        {{"SET h200 v = -200"}, 7, 6, 1612, 0, 7, 17, false, "58e09615c2d679ab", "12320e3c6a2ee9d630199d3818f3ade09dbb49161c597dcb04fad7eaa4ee3471"},
    });

    // the other direction: files written by the reference model are read by this program
    struct Ref { const char* file; const char* state; uint64_t generation, epoch; uint32_t entities; uint64_t cells; };
    const Ref refs[] = {
        {"ref_state1.ndb", "a0fad80d1df96c5f", 1, 1, 0, 1},
        {"ref_state2.ndb", "2b41ccc695762175", 2, 1, 1, 5},
        {"ref_state3.ndb", "646407b5807ea4c0", 3, 3, 1, 5},
    };
    for (const Ref& ref : refs) {
        const std::string src = g_vectors + "/" + ref.file;
        const std::vector<uint8_t> bytes = file_bytes(src);
        if (bytes.empty()) {
            CHECK(false);
            std::printf("  reference file %s not found: run from the project directory or pass --vectors DIR\n", src.c_str());
            continue;
        }
        const std::string copy = path_of(ref.file);
        remove_archive(copy);
        write_bytes(copy, bytes);
        OpenStatus st = OpenStatus::Ok;
        std::string err;
        auto a = Archive::open(copy, PASS(), Options(), &st, &err);
        CHECK(a != nullptr);
        if (!a) { std::printf("  %s does not open: %s\n", ref.file, err.c_str()); continue; }
        CHECK_TEXT(a->archive_id(), "0c297aaa");
        CHECK_TEXT(a->state_id(), ref.state);
        CHECK_EQ(a->generation(), ref.generation);
        CHECK_EQ(a->epoch(), ref.epoch);
        const Root r = a->verify();                           // re-authenticates and walks the whole structure
        CHECK_EQ(r.n_entities, ref.entities);
        CHECK_EQ(r.n_cells, ref.cells);
        CHECK_EQ(fillers_stored(*a), size_t(16 - ref.cells)); // 64 rows: topped up to 16 trained cells
        if (ref.entities == 1) {
            Session s(*a, SessionOptions());
            CHECK_TEXT(run(s, "GET Marco Et\xC3\xA0"), "OK \"Marco\".\"Et\xC3\xA0\" = 25\n");
            CHECK_TEXT(run(s, "GET Marco"), "OK entity \"Marco\" has 1 attribute\n  \"Et\xC3\xA0\" = 25\n");
            CHECK_TEXT(run(s, "GET Anna"), "NOT_FOUND entity \"Anna\" does not exist\n");
        }
    }
    std::printf("  15 commits and 3 foreign files: archive id, state ids and file hashes equal to both independent models\n");
}

// ---------------------------------------------------------------- main

int main(int argc, char** argv) {
    std::string only;
    bool list = false;
    int index = -1;
    g_dir = "ndb_test_tmp";
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--only" && i + 1 < argc) only = argv[++i];
        else if (arg == "--index" && i + 1 < argc) index = std::atoi(argv[++i]);
        else if (arg == "--list") list = true;
        else if (arg == "--seed" && i + 1 < argc) g_seed = std::stoull(argv[++i]);
        else if (arg == "--clock-seed" && i + 1 < argc) g_clock_seed = std::stoull(argv[++i]);
        else if (arg == "--vectors" && i + 1 < argc) g_vectors = argv[++i];
        else if (arg == "--threads" && i + 1 < argc) parallel_tuning().limit = unsigned(std::atoi(argv[++i]));
        else if (arg == "--long") g_long = true;
        else if (arg == "--smoke") g_smoke = true;
        else g_dir = arg;
    }
    std::error_code ec;
    if (!list) fs::create_directories(g_dir, ec);

    struct Test { const char* name; void (*fn)(); };
    const Test tests[] = {
        {"crypto known answers", test_crypto},
        {"byte-exact agreement with the independent reference model", test_reference_vectors},
        {"text: UTF-8, quoting, integers, exact sums", test_text},
        {"network and cell codec", test_net_and_codec},
        {"fast code and portable code compute the same", test_fast_code},
        {"training on many threads gives the same weights", test_training_many_threads},
        {"walks on many threads give the same result, errors included", test_walks_many_threads},
        {"files do not depend on the number of threads", test_files_any_threads},
        {"basic content and restart", test_basic_and_restart},
        {"absent keys are never invented", test_absent_keys},
        {"forged cells at non-live addresses are not believed", test_forged_cells},
        {"types, limits and rejected input", test_types_and_limits},
        {"updates and deletions", test_updates_and_deletes},
        {"transactions", test_transactions},
        {"random operations against a reference model, part 1", test_differential_1},
        {"random operations against a reference model, part 2", test_differential_2},
        {"random operations with --canonical", test_differential_canonical},
        {"random operations with a seed that is new on every run", test_differential_fresh},
        {"failures leave the previous state intact", test_failures_keep_state},
        {"memory running out at any point of a statement", test_out_of_memory},
        {"refusals by the operating system", test_system_refusals},
        {"capacity exhaustion", test_capacity},
        {"growth", test_growth},
        {"when a commit rebuilds from zero", test_rebuild_triggers},
        {"the staging limit is a hard bound", test_staging_limit},
        {"file protection", test_file_protection},
        {"canonical weights after vacuum", test_canonical_weights},
        {"scrubbing and rekeying", test_scrub_and_rekey},
        {"unreliable state is reported, not answered", test_unreliable_state},
        {"absence is never the echo of a damaged cell", test_absence_under_damage},
        {"malformed cells end in an archive error", test_malformed_structure},
        {"statement language", test_language},
        {"statement language: precedence, nesting, order, REKEY", test_language_rules},
        {"text round trip through the quoted syntax", test_roundtrip_text},
        {"superposition floor, reserved names, passphrase rules", test_superposition_floor_and_reserved_names},
        {"external change of the file, leftover temporary files", test_external_change_and_leftovers},
        {"storage is learned and distributed (T1-T5)", test_storage_character},
        {"sealing hides plaintext structure in the weights", test_sealing_hides_structure},
        {"tag acceptance rate at untrained addresses", test_tag_rate},
        {"capacity limit is reported and lies above the operating load", test_capacity_limit},
        {"lesions: exact or refused, never a wrong payload", test_lesions},
        {"cost formulas and timings", test_costs},
        {"speed by number of threads", test_speed},
        {"the declared maximum size", test_largest_size},
        {"no plaintext residue in process memory", test_memory_residue},
        {"superseded models and staged cells are overwritten", test_wiped_tables},
    };
    int ran = 0, number = -1;
    for (const Test& t : tests) {
        ++number;
        if (list) { std::printf("%d %s\n", number, t.name); continue; }
        if (index >= 0 && index != number) continue;
        if (!only.empty() && std::string(t.name).find(only) == std::string::npos) continue;
        g_current = t.name;
        const int before_fail = g_failures, before_checks = g_checks;
        const double t0 = plat::now_seconds();
        std::printf("[ RUN  ] %s\n", t.name);
        std::fflush(stdout);
        try {
            t.fn();
        } catch (const std::exception& e) {
            ++g_failures;
            std::printf("  FAIL unexpected exception: %s\n", e.what());
        }
        std::printf("[ %s ] %s (%d checks, %.2f s)\n", g_failures == before_fail ? " OK " : "FAIL", t.name,
                    g_checks - before_checks, plat::now_seconds() - t0);
        std::fflush(stdout);
        ++ran;
    }
    if (list) return 0;
    std::printf("\n%d tests, %d checks, %d failures (seed %llu%s%s)\n", ran, g_checks, g_failures,
                static_cast<unsigned long long>(g_seed), g_long ? ", long" : "", g_smoke ? ", smoke sizes" : "");
    return g_failures == 0 ? 0 : 1;
}
