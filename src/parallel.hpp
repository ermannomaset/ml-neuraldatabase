// Spreading independent work over threads, with three promises to the caller:
//  * the result, an error included, is the one the same loop gives on a single thread;
//  * a system that refuses threads (or the memory for them) only makes the work slower;
//  * a worker overwrites the dead part of its stack before it ends, because it may have
//    handled keys and plaintext (DESIGN.md 7.4).
// Threads exist only while a call runs: nothing waits between statements.
#pragma once
#include "platform.hpp"
#include "secure.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <exception>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <vector>

#ifdef _MSC_VER
#  pragma warning(disable : 4324)      // "padded due to alignment specifier": that is the purpose
#endif

namespace ndb {

constexpr unsigned MAX_THREADS = 256;

// For tests and measurements. `limit`: the number of threads that "automatic" (0) stands
// for; 0 = decided by the hardware. `force`: use threads for however little work.
struct ParallelTuning {
    unsigned limit = 0;
    bool force = false;
};
inline ParallelTuning& parallel_tuning() {
    static ParallelTuning t;
    return t;
}

// How many threads a request stands for: 0 = automatic. Automatic leaves some processors
// alone: training shares its work out so finely that whenever the system takes one busy
// thread off its processor the others soon wait for it. Three fifths of the logical
// processors were fastest where this was measured (docs/RESULTS.md 2.4), all of them slowest.
inline unsigned resolve_threads(unsigned requested) {
    unsigned t = requested;
    if (t == 0) t = parallel_tuning().limit ? parallel_tuning().limit : std::max(1u, plat::hardware_threads() * 3 / 5);
    return std::min(std::max(t, 1u), MAX_THREADS);
}

// Threads for `work` units of work of which each thread should get at least `least`.
inline unsigned threads_for(unsigned requested, uint64_t work, uint64_t least) {
    const unsigned t = resolve_threads(requested);
    if (parallel_tuning().force) return t;
    return unsigned(std::min<uint64_t>(t, std::max<uint64_t>(1, work / least)));
}

// Runs job(0) .. job(threads-1), job(0) on the calling thread. Returns when all have ended.
// Threads that cannot be had are left out: `job` must share its work out dynamically, so
// that those that do run, the caller at least, finish all of it. `job` must not throw.
template <class Job>
void run_workers(unsigned threads, Job& job) {
    if (threads <= 1) { job(0u); return; }
    // Joins whatever was started, on every way out.
    struct Pool {
        std::vector<std::thread> threads;
        ~Pool() { for (std::thread& t : threads) if (t.joinable()) t.join(); }
    } pool;
    try {
        pool.threads.reserve(threads - 1);
        for (unsigned i = 1; i < threads; ++i)
            pool.threads.emplace_back([&job, i]() { job(i); scrub_stack(); });
    } catch (const std::system_error&) {
    } catch (const std::bad_alloc&) {
    }
    job(0u);
}

// Calls body(worker, lo, hi) for consecutive ranges that cover [0, n), each range once, on up
// to `threads` threads. worker < threads tells which one is calling: a worker's calls never
// overlap. If calls throw, the exception of the lowest range is rethrown here, i.e. the one
// a single thread would have met first: ranges are handed out in ascending order, so every
// range below a failed one has been handed out and is finished before this returns.
template <class Body>
void parallel_ranges(uint64_t n, uint64_t range, unsigned threads, Body&& body) {
    if (n == 0) return;
    if (range == 0) range = 1;
    if (threads <= 1 || n <= range) { body(0u, uint64_t(0), n); return; }
    std::atomic<uint64_t> next(0);
    std::atomic<bool> stop(false);
    std::mutex guard;
    uint64_t failed_at = UINT64_MAX;
    std::exception_ptr failure;
    auto job = [&](unsigned worker) {
        while (!stop.load(std::memory_order_relaxed)) {
            const uint64_t lo = next.fetch_add(range, std::memory_order_relaxed);
            if (lo >= n) return;
            try {
                body(worker, lo, std::min(n, lo + range));
            } catch (...) {
                const std::lock_guard<std::mutex> hold(guard);
                if (lo < failed_at) { failed_at = lo; failure = std::current_exception(); }
                stop.store(true, std::memory_order_relaxed);
                return;
            }
        }
    };
    run_workers(threads, job);
    if (failure) std::rethrow_exception(failure);
}

} // namespace ndb
