#include "crypto.hpp"
#include "secure.hpp"
#include "simd.hpp"

#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <stdexcept>
#include <vector>

namespace ndb {

// ---------------------------------------------------------------- SHA-256 (FIPS 180-4)

namespace {

const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
inline uint32_t rotl(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }

inline uint32_t load_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline uint32_t load_le32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}

void compress_portable(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = load_be32(block + 4 * i);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    secure_zero(w, sizeof(w));
}

void compress(uint32_t h[8], const uint8_t* p, size_t blocks) {
    if (const Sha256Blocks fast = sha256_accelerated()) { fast(h, p, blocks); return; }
    for (; blocks; --blocks, p += 64) compress_portable(h, p);
}

} // namespace

void Sha256::reset() {
    h[0] = 0x6a09e667; h[1] = 0xbb67ae85; h[2] = 0x3c6ef372; h[3] = 0xa54ff53a;
    h[4] = 0x510e527f; h[5] = 0x9b05688c; h[6] = 0x1f83d9ab; h[7] = 0x5be0cd19;
    total = 0;
    buflen = 0;
}

void Sha256::update(const void* data, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    total += n;
    if (buflen) {
        size_t take = 64 - buflen;
        if (take > n) take = n;
        std::memcpy(buf + buflen, p, take);
        buflen += take; p += take; n -= take;
        if (buflen == 64) { compress(h, buf, 1); buflen = 0; }
    }
    if (n >= 64) { compress(h, p, n / 64); p += n / 64 * 64; n %= 64; }
    if (n) { std::memcpy(buf, p, n); buflen = n; }
}

void Sha256::final(uint8_t out[32]) {
    uint64_t bits = total * 8;
    buf[buflen++] = 0x80;
    if (buflen > 56) {
        std::memset(buf + buflen, 0, 64 - buflen);
        compress(h, buf, 1);
        buflen = 0;
    }
    std::memset(buf + buflen, 0, 56 - buflen);
    for (int i = 0; i < 8; ++i) buf[56 + i] = uint8_t(bits >> (56 - 8 * i));
    compress(h, buf, 1);
    for (int i = 0; i < 8; ++i) store_be32(out + 4 * i, h[i]);
    secure_zero(this, sizeof(*this));
}

void sha256(const void* data, size_t n, uint8_t out[32]) {
    Sha256 s;
    s.update(data, n);
    s.final(out);
}

// ---------------------------------------------------------------- HMAC (RFC 2104)

HmacKey::~HmacKey() {
    secure_zero(&inner_, sizeof(inner_));
    secure_zero(&outer_, sizeof(outer_));
}

void HmacKey::set(const uint8_t* key, size_t n) {
    uint8_t k[64];
    std::memset(k, 0, sizeof(k));
    if (n > 64) sha256(key, n, k);
    else if (n) std::memcpy(k, key, n);
    uint8_t pad[64];
    for (int i = 0; i < 64; ++i) pad[i] = uint8_t(k[i] ^ 0x36);
    inner_.reset();
    inner_.update(pad, 64);
    for (int i = 0; i < 64; ++i) pad[i] = uint8_t(k[i] ^ 0x5c);
    outer_.reset();
    outer_.update(pad, 64);
    secure_zero(k, sizeof(k));
    secure_zero(pad, sizeof(pad));
    set_ = true;
}

void HmacKey::mac(const void* a, size_t an, uint8_t out[32]) const {
    mac2(a, an, nullptr, 0, out);
}

void HmacKey::mac2(const void* a, size_t an, const void* b, size_t bn, uint8_t out[32]) const {
    if (!set_) throw std::logic_error("HMAC key used before it was set");
    uint8_t ih[32];
    Sha256 s = inner_;
    if (an) s.update(a, an);
    if (bn) s.update(b, bn);
    s.final(ih);
    Sha256 o = outer_;
    o.update(ih, 32);
    o.final(out);
    secure_zero(ih, sizeof(ih));
}

HmacKey::Stream HmacKey::stream() const {
    if (!set_) throw std::logic_error("HMAC key used before it was set");
    Stream st;
    st.inner_ = inner_;
    st.outer_ = outer_;
    st.live_ = true;
    return st;
}

HmacKey::Stream::~Stream() {
    secure_zero(&inner_, sizeof(inner_));
    secure_zero(&outer_, sizeof(outer_));
}

void HmacKey::Stream::update(const void* data, size_t n) {
    if (!live_) throw std::logic_error("HMAC stream used after final");
    inner_.update(data, n);
}

void HmacKey::Stream::final(uint8_t out[32]) {
    if (!live_) throw std::logic_error("HMAC stream used after final");
    uint8_t ih[32];
    inner_.final(ih);
    outer_.update(ih, 32);
    outer_.final(out);
    secure_zero(ih, sizeof(ih));
    live_ = false;
}

// ---------------------------------------------------------------- PBKDF2 (RFC 8018)

void pbkdf2_hmac_sha256(const uint8_t* pass, size_t passlen, const uint8_t* salt, size_t saltlen,
                        uint32_t iterations, uint8_t* out, size_t outlen) {
    HmacKey key;
    key.set(pass, passlen);
    uint8_t u[32], t[32], ctr[4];
    uint32_t block = 1;
    while (outlen > 0) {
        store_be32(ctr, block);
        key.mac2(salt, saltlen, ctr, 4, u);
        std::memcpy(t, u, 32);
        for (uint32_t i = 1; i < iterations; ++i) {
            key.mac(u, 32, u);
            for (int j = 0; j < 32; ++j) t[j] ^= u[j];
        }
        size_t take = outlen < 32 ? outlen : 32;
        std::memcpy(out, t, take);
        out += take; outlen -= take; ++block;
    }
    secure_zero(u, sizeof(u));
    secure_zero(t, sizeof(t));
}

// ---------------------------------------------------------------- scrypt (RFC 7914)

namespace {

void salsa20_8(uint32_t B[16]) {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i) x[i] = B[i];
    for (int i = 0; i < 8; i += 2) {
        x[4] ^= rotl(x[0] + x[12], 7);   x[8] ^= rotl(x[4] + x[0], 9);
        x[12] ^= rotl(x[8] + x[4], 13);  x[0] ^= rotl(x[12] + x[8], 18);
        x[9] ^= rotl(x[5] + x[1], 7);    x[13] ^= rotl(x[9] + x[5], 9);
        x[1] ^= rotl(x[13] + x[9], 13);  x[5] ^= rotl(x[1] + x[13], 18);
        x[14] ^= rotl(x[10] + x[6], 7);  x[2] ^= rotl(x[14] + x[10], 9);
        x[6] ^= rotl(x[2] + x[14], 13);  x[10] ^= rotl(x[6] + x[2], 18);
        x[3] ^= rotl(x[15] + x[11], 7);  x[7] ^= rotl(x[3] + x[15], 9);
        x[11] ^= rotl(x[7] + x[3], 13);  x[15] ^= rotl(x[11] + x[7], 18);
        x[1] ^= rotl(x[0] + x[3], 7);    x[2] ^= rotl(x[1] + x[0], 9);
        x[3] ^= rotl(x[2] + x[1], 13);   x[0] ^= rotl(x[3] + x[2], 18);
        x[6] ^= rotl(x[5] + x[4], 7);    x[7] ^= rotl(x[6] + x[5], 9);
        x[4] ^= rotl(x[7] + x[6], 13);   x[5] ^= rotl(x[4] + x[7], 18);
        x[11] ^= rotl(x[10] + x[9], 7);  x[8] ^= rotl(x[11] + x[10], 9);
        x[9] ^= rotl(x[8] + x[11], 13);  x[10] ^= rotl(x[9] + x[8], 18);
        x[12] ^= rotl(x[15] + x[14], 7); x[13] ^= rotl(x[12] + x[15], 9);
        x[14] ^= rotl(x[13] + x[12], 13); x[15] ^= rotl(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) B[i] += x[i];
    secure_zero(x, sizeof(x));
}

// B and Y hold 2r blocks of 16 words. Result is written back to B.
void blockmix(uint32_t* B, uint32_t* Y, uint32_t r) {
    uint32_t X[16];
    std::memcpy(X, B + (2 * r - 1) * 16, sizeof(X));
    for (uint32_t i = 0; i < 2 * r; ++i) {
        for (int j = 0; j < 16; ++j) X[j] ^= B[i * 16 + j];
        salsa20_8(X);
        // even blocks go to the first half, odd blocks to the second half
        uint32_t dst = (i % 2 == 0) ? (i / 2) : (r + i / 2);
        std::memcpy(Y + dst * 16, X, sizeof(X));
    }
    std::memcpy(B, Y, size_t(2) * r * 16 * sizeof(uint32_t));
    secure_zero(X, sizeof(X));
}

} // namespace

bool scrypt(const uint8_t* pass, size_t passlen, const uint8_t* salt, size_t saltlen,
            unsigned logN, uint32_t r, uint32_t p, uint8_t* out, size_t outlen) {
    if (logN < 1 || logN > 24 || r == 0 || r > 32 || p == 0 || p > 64) return false;
    const uint64_t N = uint64_t(1) << logN;
    const size_t words = size_t(2) * r * 16;          // 32-bit words per scrypt block
    const size_t blockBytes = words * 4;              // 128 * r
    if (N > (SIZE_MAX / sizeof(uint32_t)) / words) return false;      // the work memory would not be addressable
    std::vector<uint8_t> B;
    std::unique_ptr<uint32_t[]> V, X, Y;
    try {
        B.resize(size_t(p) * blockBytes);
        V.reset(new uint32_t[size_t(N) * words]);
        X.reset(new uint32_t[words]);
        Y.reset(new uint32_t[words]);
    } catch (const std::bad_alloc&) {
        return false;
    }
    pbkdf2_hmac_sha256(pass, passlen, salt, saltlen, 1, B.data(), B.size());
    for (uint32_t i = 0; i < p; ++i) {
        uint8_t* Bi = B.data() + size_t(i) * blockBytes;
        for (size_t w = 0; w < words; ++w) X[w] = load_le32(Bi + 4 * w);
        for (uint64_t n = 0; n < N; ++n) {
            std::memcpy(V.get() + size_t(n) * words, X.get(), words * sizeof(uint32_t));
            blockmix(X.get(), Y.get(), r);
        }
        for (uint64_t n = 0; n < N; ++n) {
            // Integerify: low 64 bits of the last 64-byte block, reduced mod N (N is a power of two)
            uint64_t j = (uint64_t(X[(2 * r - 1) * 16]) | (uint64_t(X[(2 * r - 1) * 16 + 1]) << 32)) & (N - 1);
            const uint32_t* Vj = V.get() + size_t(j) * words;
            for (size_t w = 0; w < words; ++w) X[w] ^= Vj[w];
            blockmix(X.get(), Y.get(), r);
        }
        for (size_t w = 0; w < words; ++w) store_le32(Bi + 4 * w, X[w]);
    }
    pbkdf2_hmac_sha256(pass, passlen, B.data(), B.size(), 1, out, outlen);
    secure_zero(B.data(), B.size());
    secure_zero(V.get(), size_t(N) * words * sizeof(uint32_t));
    secure_zero(X.get(), words * sizeof(uint32_t));
    secure_zero(Y.get(), words * sizeof(uint32_t));
    return true;
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc = uint8_t(acc | (a[i] ^ b[i]));
    return acc == 0;
}

// ---------------------------------------------------------------- known-answer tests

namespace {

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
    return s;
}

bool expect(const char* what, const uint8_t* got, size_t n, const char* want_hex, std::string* failure) {
    std::string g = to_hex(got, n);
    if (g == want_hex) return true;
    if (failure) *failure = std::string(what) + ": got " + g + ", expected " + want_hex;
    return false;
}

} // namespace

bool crypto_selftest(bool heavy, std::string* failure) {
    uint8_t out[64];

    // SHA-256: FIPS 180-4 examples and padding boundaries (55, 56, 64 bytes), multi-block.
    struct ShaCase { const char* msg; size_t repeat; const char* hex; };
    const ShaCase sha_cases[] = {
        {"", 1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", 1, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1,
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        {"a", 55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
        {"a", 56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
        {"a", 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
        {"a", 1000, "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"},
        {"a", 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
    };
    for (const ShaCase& c : sha_cases) {
        Sha256 s;
        size_t len = std::strlen(c.msg);
        // feed in uneven pieces to exercise the buffering path
        for (size_t i = 0; i < c.repeat; ++i) s.update(c.msg, len);
        s.final(out);
        if (!expect("sha256", out, 32, c.hex, failure)) return false;
    }

    // HMAC-SHA-256: RFC 4231 test cases 1, 2, 3, 6 and block-size boundary keys.
    {
        HmacKey k;
        uint8_t key[131], msg[200];
        std::memset(key, 0x0b, 20);
        k.set(key, 20);
        k.mac("Hi There", 8, out);
        if (!expect("hmac tc1", out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", failure)) return false;
        k.set(reinterpret_cast<const uint8_t*>("Jefe"), 4);
        k.mac2("what do ya want ", 16, "for nothing?", 12, out);
        if (!expect("hmac tc2", out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", failure)) return false;
        std::memset(key, 0xaa, 20);
        std::memset(msg, 0xdd, 50);
        k.set(key, 20);
        k.mac(msg, 50, out);
        if (!expect("hmac tc3", out, 32, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", failure)) return false;
        std::memset(key, 0xaa, 131);
        k.set(key, 131);
        const char* m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
        HmacKey::Stream st = k.stream();
        st.update(m6, 10);
        st.update(m6 + 10, std::strlen(m6) - 10);
        st.final(out);
        if (!expect("hmac tc6", out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", failure)) return false;
        std::memset(key, 0x01, 64);
        k.set(key, 64);
        k.mac(nullptr, 0, out);
        if (!expect("hmac key64", out, 32, "11581ebc1f05ecefdee13d63845c1a43b219a7bc8e0e90d3396baeb2a55677d7", failure)) return false;
        std::memset(key, 0x02, 65);
        std::memset(msg, 0x61, 200);
        k.set(key, 65);
        k.mac(msg, 200, out);
        if (!expect("hmac key65", out, 32, "0fa3354592b389d9063053eeaff258cf185285c040003efcc10bc3852afd49f2", failure)) return false;
    }

    // PBKDF2-HMAC-SHA-256.
    {
        const uint8_t* pw = reinterpret_cast<const uint8_t*>("password");
        const uint8_t* sa = reinterpret_cast<const uint8_t*>("salt");
        pbkdf2_hmac_sha256(pw, 8, sa, 4, 1, out, 32);
        if (!expect("pbkdf2 c=1", out, 32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", failure)) return false;
        pbkdf2_hmac_sha256(pw, 8, sa, 4, 2, out, 32);
        if (!expect("pbkdf2 c=2", out, 32, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43", failure)) return false;
        pbkdf2_hmac_sha256(pw, 8, sa, 4, 4096, out, 32);
        if (!expect("pbkdf2 c=4096", out, 32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a", failure)) return false;
        const char* lp = "passwordPASSWORDpassword";
        const char* ls = "saltSALTsaltSALTsaltSALTsaltSALTsalt";
        pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t*>(lp), std::strlen(lp),
                           reinterpret_cast<const uint8_t*>(ls), std::strlen(ls), 3, out, 40);
        if (!expect("pbkdf2 long", out, 40, "325651a5ca818d11f4331cb0c300d6f8b68790c75a09ebad494e74b3f649475856c392e03e00705f", failure)) return false;
    }

    // scrypt: RFC 7914 section 12 vectors, plus this program's own parameter set.
    {
        if (!scrypt(nullptr, 0, nullptr, 0, 4, 1, 1, out, 64)) { if (failure) *failure = "scrypt: allocation failed"; return false; }
        if (!expect("scrypt N=16", out, 64,
                    "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906", failure)) return false;
        if (!scrypt(reinterpret_cast<const uint8_t*>("password"), 8, reinterpret_cast<const uint8_t*>("NaCl"), 4, 10, 8, 16, out, 64)) { if (failure) *failure = "scrypt: allocation failed"; return false; }
        if (!expect("scrypt N=1024 p=16", out, 64,
                    "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640", failure)) return false;
        uint8_t salt[32];
        for (int i = 0; i < 32; ++i) salt[i] = uint8_t(i);
        const char* pp = "correct horse battery staple";
        if (!scrypt(reinterpret_cast<const uint8_t*>(pp), std::strlen(pp), salt, 32, 10, 8, 1, out, 32)) { if (failure) *failure = "scrypt: allocation failed"; return false; }
        if (!expect("scrypt ndb N=1024", out, 32, "b6b0e04f381ba81d73ffd3476078a3b8f335a54dc276bf28ada6c1209940842f", failure)) return false;
        if (heavy) {
            if (!scrypt(reinterpret_cast<const uint8_t*>("pleaseletmein"), 13, reinterpret_cast<const uint8_t*>("SodiumChloride"), 14, 14, 8, 1, out, 64)) { if (failure) *failure = "scrypt: allocation failed"; return false; }
            if (!expect("scrypt N=16384", out, 64,
                        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887", failure)) return false;
            if (!scrypt(reinterpret_cast<const uint8_t*>(pp), std::strlen(pp), salt, 32, 15, 8, 1, out, 32)) { if (failure) *failure = "scrypt: allocation failed"; return false; }
            if (!expect("scrypt ndb N=32768", out, 32, "450fa69545f7a2062c718965069c38be27c1789f5e8cf9b00acb95fdcc54c43d", failure)) return false;
        }
    }

    // constant-time comparison sanity
    {
        uint8_t a[4] = {1, 2, 3, 4}, b[4] = {1, 2, 3, 5};
        if (!ct_equal(a, a, 4) || ct_equal(a, b, 4)) { if (failure) *failure = "ct_equal"; return false; }
    }
    return true;
}

} // namespace ndb
