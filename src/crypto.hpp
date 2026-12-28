// SHA-256, HMAC-SHA-256, PBKDF2-HMAC-SHA-256 and scrypt (RFC 7914).
// Portable implementations of published algorithms (SHA-256 also with the processor's own
// instructions, simd.hpp), checked against known-answer vectors by crypto_selftest(). Not hardened against timing side channels.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace ndb {

struct Sha256 {
    uint32_t h[8];
    uint64_t total;      // bytes absorbed so far
    uint8_t buf[64];
    size_t buflen;

    Sha256() { reset(); }
    void reset();
    void update(const void* data, size_t n);
    void final(uint8_t out[32]);   // the object is wiped afterwards
};

void sha256(const void* data, size_t n, uint8_t out[32]);

// HMAC key with the two padded blocks already absorbed, so a short message costs two
// compression calls instead of four.
class HmacKey {
public:
    HmacKey() = default;
    ~HmacKey();
    HmacKey(const HmacKey&) = default;
    HmacKey& operator=(const HmacKey&) = default;

    void set(const uint8_t* key, size_t n);
    bool is_set() const { return set_; }

    // Using a key that was never set, or a stream after its final(), throws std::logic_error:
    // the result would be an unkeyed hash that anyone can compute.
    void mac(const void* a, size_t an, uint8_t out[32]) const;
    void mac2(const void* a, size_t an, const void* b, size_t bn, uint8_t out[32]) const;

    // A MAC over data that arrives in pieces. Holds a copy of the keyed states until
    // final(); the copy is wiped by final() and, if final() is never reached, on destruction.
    class Stream {
    public:
        Stream(const Stream&) = default;
        Stream& operator=(const Stream&) = default;
        ~Stream();
        void update(const void* data, size_t n);
        void final(uint8_t out[32]);
    private:
        friend class HmacKey;
        Stream() = default;
        Sha256 inner_;
        Sha256 outer_;
        bool live_ = false;
    };
    Stream stream() const;

private:
    Sha256 inner_;
    Sha256 outer_;
    bool set_ = false;
};

void pbkdf2_hmac_sha256(const uint8_t* pass, size_t passlen, const uint8_t* salt, size_t saltlen,
                        uint32_t iterations, uint8_t* out, size_t outlen);

// Returns false if the parameters are out of range or the work memory cannot be allocated.
bool scrypt(const uint8_t* pass, size_t passlen, const uint8_t* salt, size_t saltlen,
            unsigned logN, uint32_t r, uint32_t p, uint8_t* out, size_t outlen);

// Comparison whose running time does not depend on where the inputs differ.
bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n);

// Runs the known-answer tests. On failure returns false and describes the first mismatch.
// `heavy` additionally runs the 16 MiB and 32 MiB scrypt vectors.
bool crypto_selftest(bool heavy, std::string* failure);

} // namespace ndb
