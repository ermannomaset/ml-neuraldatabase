// The neural memory: one layer of 32 neurons, each of which stores a byte, over a keyed sparse
// input code; 16-bit weights, exact integer inference, training by error correction with the
// delta rule. See FORMAT.md section 2.
#pragma once
#include "crypto.hpp"
#include "secure.hpp"
#include "simd.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace ndb {

constexpr uint32_t WEIGHT_BITS = 16;
constexpr uint32_t MAX_EPOCHS = 500;
constexpr uint32_t RHO_MIN = 1;
constexpr uint32_t RHO_MAX = 15;

struct Shape {
    uint32_t k = 32;                   // active inputs per address (blocks)
    uint32_t rho = RHO_MIN;            // log2(rows per block)

    uint32_t R() const { return uint32_t(1) << rho; }
    uint64_t rows() const { return uint64_t(k) << rho; }
    uint64_t capacity() const { return rows() / 2; }          // most live cells accepted
    uint64_t weight_count() const { return rows() * N_OUT; }
    uint64_t weight_bytes() const { return weight_count() * sizeof(int16_t); }
    bool operator==(const Shape& o) const { return k == o.k && rho == o.rho; }
    bool operator!=(const Shape& o) const { return !(*this == o); }

    // The archive format fixes k = 32. Smaller k exist only for the capacity experiment.
    static bool valid_k(uint32_t k) { return k == 8 || k == 16 || k == 32; }
    static bool valid(uint32_t k, uint32_t rho) { return valid_k(k) && rho >= RHO_MIN && rho <= RHO_MAX; }
    uint64_t filler_floor() const { return rows() / 4; }      // cells below this are topped up with fillers
};

// Smallest rho whose capacity holds `cells`; returns false if even `rho_max` is too small.
bool fit_rho(uint32_t k, uint64_t cells, uint32_t rho_max, uint32_t* rho);

struct Keys {
    // constant for a passphrase and salt
    HmacKey file;
    uint8_t kcv[8];
    uint8_t id[4];
    // change with the epoch (every rebuild)
    HmacKey addr, feat, tag, pad, scrub, fill;
    uint64_t epoch = 0;

    void derive_file(const uint8_t master[32]);
    void derive_epoch(const uint8_t master[32], uint64_t e);
    void derive(const uint8_t master[32], uint64_t e = 1) { derive_file(master); derive_epoch(master, e); }
};

struct Digest {
    uint8_t b[32];
    bool operator<(const Digest& o) const { return std::memcmp(b, o.b, 32) < 0; }
    bool operator==(const Digest& o) const { return std::memcmp(b, o.b, 32) == 0; }
    bool operator!=(const Digest& o) const { return !(*this == o); }
};

// The k active inputs of one address: row index, with bit 31 set when the input is -1.
struct Features {
    uint32_t row[32];
};

class Weights {
public:
    Weights() = default;
    explicit Weights(const Shape& s);              // all zero
    Weights(const Weights& o);
    Weights& operator=(const Weights& o);
    Weights(Weights&& o) noexcept;
    Weights& operator=(Weights&& o) noexcept;
    ~Weights();

    const Shape& shape() const { return shape_; }
    bool empty() const { return w_ == nullptr; }
    int16_t* data() { return w_; }
    const int16_t* data() const { return w_; }
    size_t count() const { return size_t(shape_.weight_count()); }        // weights
    size_t bytes() const { return size_t(shape_.weight_bytes()); }        // the memory they take
    const int16_t* row(uint32_t r) const { return w_ + size_t(r) * N_OUT; }

private:
    void release();
    Shape shape_;
    int16_t* w_ = nullptr;
};

Digest address_digest(const Keys& keys, const uint8_t* addr, size_t n);
void derive_features(const Keys& keys, const Shape& shape, const Digest& d, Features& f);

// Integer sums of the 32 output neurons for one input.
void forward_sums(const Weights& W, const Features& f, int32_t sums[N_OUT]);
// The byte each neuron returns: the band in which its sum lies.
void forward(const Weights& W, const Features& f, uint8_t raw[N_OUT]);

struct Constraint {
    Digest digest;
    uint8_t target[32];
    // false: this cell is already stored in the initial weights with the same target
    // (it need not be examined until one of its rows changes).
    bool fresh = true;
};
// Sealed cells are reversible by whoever holds the keys: wiped on release.
using ConstraintList = std::vector<Constraint, WipingAllocator<Constraint>>;

struct TrainResult {
    enum Status { Converged, Saturated, NoConvergence };
    Status status = NoConvergence;
    uint32_t epochs = 0;          // passes, the last one without a correction
    uint64_t updates = 0;         // examinations that corrected at least one neuron
    uint64_t checks = 0;          // cells examined, over all passes
    uint64_t skipped = 0;         // examinations avoided: settled, and no input row had changed since
    double seconds = 0;
    unsigned threads = 1;         // how many the training was shared among: small networks use fewer than allowed
    bool ok() const { return status == Converged; }
};

// Trains W in place until every constraint is stored (FORMAT.md 2.4). `sorted` must be in
// ascending digest order without duplicates. `threads`: at most so many, 0 = automatic. The weights
// and every counter of a successful training are the same for any number of threads.
// On failure W is left in an unspecified state and must be discarded.
TrainResult train(Weights& W, const Keys& keys, const ConstraintList& sorted, unsigned threads);

} // namespace ndb
