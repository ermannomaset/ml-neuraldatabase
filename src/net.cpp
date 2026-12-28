#include "net.hpp"
#include "parallel.hpp"
#include "platform.hpp"
#include "secure.hpp"
#include "simd.hpp"

#include <algorithm>
#include <atomic>
#include <new>
#include <stdexcept>
#include <thread>

namespace ndb {

static_assert(N_OUT * sizeof(int16_t) == 64, "a weight row is one cache line: prefetching asks for its first byte only");

namespace {
constexpr uint32_t ROW_MASK = ROW_INDEX_MASK;

// One cache line; large models start on a large page, so that the system can use them.
size_t alignment_of(size_t bytes) { return bytes >= (size_t(4) << 20) ? size_t(2) << 20 : size_t(64); }

int16_t* alloc_weights(size_t bytes) {
    void* p = ::operator new(bytes ? bytes : 1, std::align_val_t(alignment_of(bytes)));
    if (alignment_of(bytes) > 4096) plat::prefer_large_pages(p, bytes);
    std::memset(p, 0, bytes);
    return static_cast<int16_t*>(p);
}
void free_weights(int16_t* p, size_t bytes) {
    if (!p) return;
    secure_zero(p, bytes);            // superseded or rejected weights still encode data
    ::operator delete(p, std::align_val_t(alignment_of(bytes)));
}
} // namespace

bool fit_rho(uint32_t k, uint64_t cells, uint32_t rho_max, uint32_t* rho) {
    for (uint32_t r = RHO_MIN; r <= rho_max && r <= RHO_MAX; ++r) {
        Shape s;
        s.k = k;
        s.rho = r;
        if (cells <= s.capacity()) { *rho = r; return true; }
    }
    return false;
}

// ---------------------------------------------------------------- keys

void Keys::derive_file(const uint8_t master[32]) {
    HmacKey m;
    m.set(master, 32);
    uint8_t k[32], c[32];
    const char* label = "neuraldb-v1:file";
    m.mac(label, std::strlen(label), k);
    file.set(k, 32);
    label = "neuraldb-v1:kcv";
    file.mac(label, std::strlen(label), c);
    std::memcpy(kcv, c, 8);
    label = "neuraldb-v1:id";
    file.mac(label, std::strlen(label), c);
    std::memcpy(id, c, 4);
    secure_zero(k, sizeof(k));
    secure_zero(c, sizeof(c));
}

void Keys::derive_epoch(const uint8_t master[32], uint64_t e) {
    HmacKey m;
    m.set(master, 32);
    uint8_t eb[8];
    for (int i = 0; i < 8; ++i) eb[i] = uint8_t(e >> (8 * i));
    auto sub = [&](const char* label, HmacKey& out) {
        uint8_t k[32];
        const std::string s = std::string("neuraldb-v1:") + label + ":";
        m.mac2(s.data(), s.size(), eb, 8, k);
        out.set(k, 32);
        secure_zero(k, sizeof(k));
    };
    sub("addr", addr);
    sub("feat", feat);
    sub("tag", tag);
    sub("pad", pad);
    sub("scrub", scrub);
    sub("fill", fill);
    epoch = e;
}

// ---------------------------------------------------------------- weights

Weights::Weights(const Shape& s) : shape_(s), w_(alloc_weights(size_t(s.weight_bytes()))) {}

Weights::Weights(const Weights& o) : shape_(o.shape_), w_(nullptr) {
    if (o.w_) {
        w_ = alloc_weights(o.bytes());
        std::memcpy(w_, o.w_, o.bytes());
    }
}

Weights& Weights::operator=(const Weights& o) {
    if (this != &o) {
        Weights tmp(o);
        *this = std::move(tmp);
    }
    return *this;
}

Weights::Weights(Weights&& o) noexcept : shape_(o.shape_), w_(o.w_) { o.w_ = nullptr; }

Weights& Weights::operator=(Weights&& o) noexcept {
    if (this != &o) {
        release();
        shape_ = o.shape_;
        w_ = o.w_;
        o.w_ = nullptr;
    }
    return *this;
}

Weights::~Weights() { release(); }

void Weights::release() {
    free_weights(w_, bytes());
    w_ = nullptr;
}

// ---------------------------------------------------------------- input code and inference

Digest address_digest(const Keys& keys, const uint8_t* addr, size_t n) {
    Digest d;
    keys.addr.mac(addr, n, d.b);
    return d;
}

void derive_features(const Keys& keys, const Shape& shape, const Digest& d, Features& f) {
    uint8_t e[64];
    const uint8_t c0 = 0, c1 = 1;
    keys.feat.mac2(d.b, 32, &c0, 1, e);
    keys.feat.mac2(d.b, 32, &c1, 1, e + 32);
    const uint32_t R = shape.R();
    for (uint32_t j = 0; j < 32; ++j) {
        uint32_t w = uint32_t(e[2 * j]) | (uint32_t(e[2 * j + 1]) << 8);
        uint32_t idx = w & (R - 1);
        uint32_t neg = w >> 15;
        f.row[j] = (j < shape.k) ? ((j * R + idx) | (neg << 31)) : 0;
    }
    secure_zero(e, sizeof(e));
}

// The rows lie anywhere in the model: ask for all of them before waiting for the first.
static void prefetch_rows(const Weights& W, const Features& f) {
    for (uint32_t j = 0; j < W.shape().k; ++j) prefetch(W.row(f.row[j] & ROW_MASK));
}

void forward_sums(const Weights& W, const Features& f, int32_t sums[N_OUT]) {
    prefetch_rows(W, f);
    kernels().sums(W.data(), f.row, W.shape().k, sums);
}

void forward(const Weights& W, const Features& f, uint8_t raw[N_OUT]) {
    prefetch_rows(W, f);
    const Kernels& kr = kernels();
    int32_t s[N_OUT];
    kr.sums(W.data(), f.row, W.shape().k, s);
    kr.bands(s, raw);
}

// ---------------------------------------------------------------- training
//
// FORMAT.md 2.4 defines the weights as the result of examining the cells one after the
// other, pass after pass. Two cells that share no weight row neither see nor disturb each
// other, so only the order of cells that do share one matters. Threads therefore take blocks
// of consecutive cells, in the prescribed order, and a cell is examined only when every
// earlier cell of the same pass that shares a row with it is finished. Every cell then finds
// exactly the weights it would have found on a single thread. Inside its block a thread takes
// the cells that are ready first; with 32 rows out of many thousands per cell, most are.
//
// A cell is settled when all its sums lie in the bands of their targets, after its correction
// if it needed one. A step from far away overshoots on purpose and often leaves the cell
// unsettled: it is then examined again in the next pass. A settled cell none of whose rows
// changed since is skipped. "Since" is the place of a visit in the sequence of all passes: it
// does not depend on the threads either.

namespace {

enum : int { RUNNING = 0, FAIL_SATURATED = 1, FAIL_EPOCHS = 2 };

constexpr size_t MAX_BLOCK = 32;            // consecutive cells handed to a thread at a time, at most
constexpr size_t AHEAD = 4;                 // cells whose rows are fetched together

using IndexList = std::vector<uint32_t, WipingAllocator<uint32_t>>;

// Each thread counts in a cache line of its own.
struct alignas(64) Tally { uint64_t updates = 0, checks = 0, skipped = 0; };

struct Problem {
    int16_t* W;
    const uint32_t* feats;                  // k words per cell: its rows and signs
    const ConstraintList& cons;
    size_t N;
    uint32_t k;
    unsigned log2k;
    const Kernels& kr;
    // Which rows and cells a commit touched is not for the freed heap: wiped on release.
    IndexList row_stamp;                    // time of the last change to each row
    IndexList cell_stamp;                   // time at which each cell was last seen settled; 0 = it is not

    const uint32_t* rows_of(size_t c) const { return feats + c * k; }
};

// Is cell c unsettled, or has one of its rows changed since it was last seen settled?
inline bool is_due(const Problem& p, size_t c) {
    const uint32_t seen = p.cell_stamp[c];
    if (seen == 0) return true;
    const uint32_t* fr = p.rows_of(c);
    uint32_t newest = 0;
    for (uint32_t j = 0; j < p.k; ++j) newest = std::max(newest, p.row_stamp[fr[j] & ROW_MASK]);
    return newest > seen;
}

inline void fetch_rows(const Problem& p, size_t c) {
    const uint32_t* fr = p.rows_of(c);
    for (uint32_t j = 0; j < p.k; ++j) prefetch(p.W + size_t(fr[j] & ROW_MASK) * N_OUT);
    prefetch(p.cons[c].target);
}

// Examines one cell and corrects the neurons that need it. False if a weight left its range.
inline bool examine(Problem& p, size_t c, uint32_t now, Tally& t) {
    const uint32_t* fr = p.rows_of(c);
    ++t.checks;
    int32_t s[N_OUT], d[N_OUT];
    p.kr.sums(p.W, fr, p.k, s);
    const int need = p.kr.corrections(s, p.cons[c].target, p.k, p.log2k, d);
    if (need) {
        ++t.updates;
        if (p.kr.apply(p.W, fr, p.k, d)) return false;
        for (uint32_t j = 0; j < p.k; ++j) p.row_stamp[fr[j] & ROW_MASK] = now;
    }
    p.cell_stamp[c] = need & 2 ? 0 : now;
    return true;
}

// The time of the first visit of a pass; 1 is reserved for "stored initially".
inline uint32_t pass_start(const Problem& p, uint32_t epoch) { return 2 + uint32_t(size_t(epoch - 1) * p.N); }

int train_alone(Problem& p, uint32_t* epochs, Tally& t) {
    for (uint32_t epoch = 1; epoch <= MAX_EPOCHS; ++epoch) {
        const uint64_t before = t.updates;
        const uint32_t start = pass_start(p, epoch);
        for (size_t at = 0; at < p.N; at += AHEAD) {
            const size_t end = std::min(at + AHEAD, p.N);
            bool due[AHEAD];
            for (size_t c = at; c < end; ++c) {
                due[c - at] = is_due(p, c);
                if (due[c - at]) fetch_rows(p, c);
            }
            for (size_t c = at; c < end; ++c) {
                // one of the few cells just before may have changed a row of this one
                if (!due[c - at] && !is_due(p, c)) { ++t.skipped; continue; }
                if (!examine(p, c, start + uint32_t(c), t)) return FAIL_SATURATED;
            }
        }
        *epochs = epoch;
        if (t.updates == before) return RUNNING;         // a clean pass: converged
    }
    return FAIL_EPOCHS;
}

// For every cell the earlier cells, less than `reach` places before it, that share a row with it.
struct Neighbours {
    IndexList first, list;
};
void find_neighbours(const Problem& p, uint64_t rows, size_t reach, Neighbours& out) {
    IndexList last(size_t(rows), 0);                     // 1 + the last cell so far that uses the row
    out.first.resize(p.N + 1);
    out.list.clear();
    out.list.reserve(size_t(double(p.N) * p.k * std::min(1.0, 1.1 * double(reach) * p.k / double(rows))) + 64);
    for (size_t c = 0; c < p.N; ++c) {
        out.first[c] = uint32_t(out.list.size());
        const uint32_t* fr = p.rows_of(c);
        for (uint32_t j = 0; j < p.k; ++j) {
            uint32_t& l = last[fr[j] & ROW_MASK];
            if (l != 0 && c - (l - 1) < reach) out.list.push_back(l - 1);
            l = uint32_t(c) + 1;
        }
    }
    out.first[p.N] = uint32_t(out.list.size());
}

// The passes of several threads. All positions carry the number of the pass, so that a thread
// that was held up can never act on a later one by mistake.
//
// What makes the weights safe to share: a finished cell is announced with a release store
// (its own mark, or that of its block and then `low`), and nobody touches a row that cell
// used before having seen the announcement with an acquire load. The end of a pass (`low`
// reaches the last block) and the opening of the next (`ticket`) are such a pair as well.
class Team {
public:
    Team(Problem& p, uint64_t rows, unsigned threads)
        : p_(p), block_(block_size(rows / p.k)), blocks_(uint32_t((p.N + block_ - 1) / block_)), window_(3 * threads), marks_(blocks_) {
        find_neighbours(p, rows, (size_t(window_) + 1) * block_, near_);
        low_.store(uint64_t(1) << 32, std::memory_order_relaxed);
        ticket_.store(uint64_t(1) << 32, std::memory_order_relaxed);
    }
    int status() const { return status_.load() == CONVERGED ? int(RUNNING) : status_.load(); }
    uint32_t epochs() const { return epochs_; }

    void work(Tally& t) {
        unsigned idle = 0;
        while (status_.load(std::memory_order_acquire) == RUNNING) {
            uint64_t ticket = ticket_.load(std::memory_order_acquire);
            const uint32_t epoch = uint32_t(ticket >> 32), block = uint32_t(ticket);
            const uint64_t low = low_.load(std::memory_order_acquire);
            // Never further than the window ahead of the oldest unfinished block: older cells
            // than the neighbours listed are then known to be finished.
            const bool open = block < blocks_ && uint32_t(low >> 32) == epoch && block < uint32_t(low) + window_;
            if (!open) {
                // Two threads that finish neighbouring blocks at the same moment may each miss
                // the other's mark: whoever waits looks again, so `low` cannot stay behind.
                raise_low(epoch);
                rest(idle);
                continue;
            }
            if (!ticket_.compare_exchange_weak(ticket, ticket + 1, std::memory_order_acquire, std::memory_order_relaxed)) continue;
            idle = 0;
            const uint64_t before = t.updates;
            if (!run_block(epoch, block, size_t(uint32_t(low)) * block_, t)) return;
            if (t.updates != before) updates_.fetch_add(t.updates - before, std::memory_order_relaxed);
            marks_[block].all.store(uint8_t(epoch), std::memory_order_release);
            // The thread that holds the oldest block moves `low` over the later ones as well.
            if (uint32_t(low_.load(std::memory_order_relaxed)) == block) raise_low(epoch);
        }
    }

private:
    enum : int { CONVERGED = 3 };

    // Blocks are large where cells seldom meet (many rows per input), small where they often do.
    static size_t block_size(uint64_t rows_per_input) {
        return rows_per_input >= 16384 ? MAX_BLOCK : (rows_per_input >= 4096 ? MAX_BLOCK / 2 : MAX_BLOCK / 4);
    }

    // Longer and longer waits, because a thread that looks again and again slows those that
    // work. An ordinary wait lasts as long as a few cells, some microseconds. One that lasts
    // much longer means that the system has taken the other thread off its processor: then
    // sleep, because a thread that never lets go may be what keeps it from coming back.
    static void rest(unsigned& idle) {
        const unsigned spins = idle < 6 ? 1u << idle : 64u;
        if (idle < 100) { for (unsigned i = 0; i < spins; ++i) spin_pause(); ++idle; return; }
        plat::nap();
    }

    void fail(int why) {
        int expected = RUNNING;
        status_.compare_exchange_strong(expected, why);
    }

    // Is there an earlier cell this one has to wait for? Cells before `low` are finished.
    bool must_wait(uint32_t epoch, size_t c, size_t low) const {
        for (uint32_t i = near_.first[c]; i < near_.first[c + 1]; ++i) {
            const uint32_t e = near_.list[i];
            if (e >= low && marks_[e / block_].cell[e % block_].load(std::memory_order_acquire) != uint8_t(epoch)) return true;
        }
        return false;
    }

    bool run_block(uint32_t epoch, uint32_t block, size_t low, Tally& t) {
        const uint32_t start = pass_start(p_, epoch);
        const size_t first = size_t(block) * block_, end = std::min(p_.N, first + block_);
        size_t todo[MAX_BLOCK], n = 0;
        for (size_t c = first; c < end; ++c) todo[n++] = c;
        unsigned idle = 0;
        while (n > 0) {
            // Cells that are ready at the same time share no row: if two did, the later one
            // would still have to wait for the earlier.
            size_t now[AHEAD], m = 0, kept = 0;
            for (size_t i = 0; i < n; ++i) {
                const size_t c = todo[i];
                if (m == AHEAD || must_wait(epoch, c, low)) { todo[kept++] = c; continue; }
                if (is_due(p_, c)) { fetch_rows(p_, c); now[m++] = c; continue; }
                ++t.skipped;
                finished(epoch, c);
            }
            for (size_t i = 0; i < m; ++i) {
                if (!examine(p_, now[i], start + uint32_t(now[i]), t)) { fail(FAIL_SATURATED); return false; }
                finished(epoch, now[i]);
            }
            if (kept < n) { n = kept; idle = 0; continue; }
            if (status_.load(std::memory_order_relaxed) != RUNNING) return false;
            rest(idle);
        }
        return true;
    }

    void finished(uint32_t epoch, size_t c) {
        marks_[c / block_].cell[c % block_].store(uint8_t(epoch), std::memory_order_release);
    }

    // Moves `low` over the blocks that are finished without a gap. Whoever moves it over the
    // last one has seen everything that was done in this pass, and ends it.
    void raise_low(uint32_t epoch) {
        uint64_t low = low_.load(std::memory_order_acquire);
        while (uint32_t(low >> 32) == epoch && uint32_t(low) < blocks_ &&
               marks_[uint32_t(low)].all.load(std::memory_order_acquire) == uint8_t(epoch)) {
            if (!low_.compare_exchange_weak(low, low + 1, std::memory_order_acq_rel, std::memory_order_acquire)) continue;
            ++low;
            if (uint32_t(low) == blocks_) { end_pass(epoch); return; }
        }
    }

    void end_pass(uint32_t epoch) {
        epochs_ = epoch;
        if (updates_.exchange(0, std::memory_order_relaxed) == 0) { fail(CONVERGED); return; }
        if (epoch == MAX_EPOCHS) { fail(FAIL_EPOCHS); return; }
        low_.store(uint64_t(epoch + 1) << 32, std::memory_order_release);
        ticket_.store(uint64_t(epoch + 1) << 32, std::memory_order_release);
    }

    Problem& p_;
    const size_t block_;                                 // cells per block
    const uint32_t blocks_, window_;                     // blocks per pass; blocks in progress at most
    Neighbours near_;
    // The last pass in which each cell of a block, and all of them, were finished; the low byte
    // of its number is enough, because every pass finishes every cell. One cache line per
    // block: neighbouring blocks are usually in different hands.
    struct alignas(64) Marks {
        std::atomic<uint8_t> cell[MAX_BLOCK] = {};
        std::atomic<uint8_t> all{0};
    };
    std::vector<Marks> marks_;
    uint32_t epochs_ = 0;
    alignas(64) std::atomic<uint64_t> ticket_{0};        // pass << 32 | next block to be taken
    alignas(64) std::atomic<uint64_t> low_{0};           // pass << 32 | first block not known to be finished
    alignas(64) std::atomic<uint64_t> updates_{0};       // corrections in this pass
    alignas(64) std::atomic<int> status_{RUNNING};
};

} // namespace

TrainResult train(Weights& W, const Keys& keys, const ConstraintList& sorted, unsigned threads) {
    TrainResult res;
    const double t0 = plat::now_seconds();
    const Shape sh = W.shape();
    const size_t N = sorted.size();
    for (size_t i = 1; i < N; ++i) {
        if (!(sorted[i - 1].digest < sorted[i].digest))
            throw std::logic_error("train: constraints are not sorted or contain duplicate digests");
    }
    if (N > (UINT32_MAX - 2) / MAX_EPOCHS) throw std::logic_error("train: too many constraints");     // stamps are 32-bit

    // The keyed input code of every cell (its rows and signs): wiped on release.
    IndexList feats(N * sh.k);
    parallel_ranges(N, 512, threads_for(threads, N, 1024), [&](unsigned, uint64_t lo, uint64_t hi) {
        Features f;
        for (uint64_t c = lo; c < hi; ++c) {
            derive_features(keys, sh, sorted[size_t(c)].digest, f);
            std::memcpy(&feats[size_t(c) * sh.k], f.row, sh.k * sizeof(uint32_t));
        }
        secure_zero(&f, sizeof(f));
    });

    unsigned log2k = 0;
    while ((uint32_t(1) << log2k) < sh.k) ++log2k;
    Problem p{W.data(), feats.data(), sorted, N, sh.k, log2k, kernels(),
              IndexList(size_t(sh.rows()), 0), IndexList(N, 0)};
    for (size_t c = 0; c < N; ++c) if (!sorted[c].fresh) p.cell_stamp[c] = 1;

    // The fewer rows there are, the more often cells collide: more threads would only wait.
    const uint32_t useful = parallel_tuning().force ? std::max(2u, sh.R() / 8) : std::max(1u, sh.R() / 64);
    const unsigned T = std::min(threads_for(threads, N, 1024), useful);
    res.threads = T <= 1 || N < 2 ? 1 : T;
    std::vector<Tally> tallies(T);
    int status = RUNNING;
    if (T <= 1 || N < 2) {
        status = train_alone(p, &res.epochs, tallies[0]);
    } else {
        Team team(p, sh.rows(), T);
        auto job = [&](unsigned me) { team.work(tallies[me]); };
        run_workers(T, job);
        status = team.status();
        res.epochs = team.epochs();
    }
    for (const Tally& t : tallies) {
        res.updates += t.updates;
        res.checks += t.checks;
        res.skipped += t.skipped;
    }
    res.status = status == RUNNING ? TrainResult::Converged
                                   : (status == FAIL_SATURATED ? TrainResult::Saturated : TrainResult::NoConvergence);
    res.seconds = plat::now_seconds() - t0;
    return res;
}

} // namespace ndb
