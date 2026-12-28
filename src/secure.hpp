// Memory that holds plaintext or key material: overwritten before release, locked in RAM
// when the operating system allows it. Best effort by nature (see DESIGN.md 7.4).
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <new>
#include <vector>

namespace ndb {

// Overwrites with zeros in a way the optimizer may not remove.
void secure_zero(void* p, size_t n) noexcept;

// Overwrites the dead part of the calling thread's stack (64 KiB below the caller), where
// the frames of functions that have already returned may still hold copies of what they
// handled. Needs that much free stack. Best effort: registers and deeper frames are not
// reached.
void scrub_stack() noexcept;

// Asks the OS to keep the pages holding [p, p+n) out of swap. Returns false if refused.
// Locks are never released explicitly: unlocking is page-granular and could expose a
// neighbouring secret; the OS drops all locks when the process exits.
bool lock_memory(void* p, size_t n) noexcept;

// Small blocks for secrets. Asking the system to lock a page costs far more than using the
// memory, and all threads queue for it: so small requests are served from slabs that are
// locked once, when they are made. A block is overwritten when it is given back; slabs stay
// with the process for reuse, like the locks (above). Throws std::bad_alloc.
constexpr size_t SECURE_POOL_MAX = 1024;          // larger requests get memory of their own
void* secure_pool_allocate(size_t bytes);
void secure_pool_release(void* p, size_t bytes) noexcept;       // the same size as asked for
// Under AddressSanitizer every block is its own, so that misuse is seen.
bool secure_pool_in_use() noexcept;
// For tests: every request also asks the ordinary allocator, which may then refuse it.
void secure_pool_strict(bool on) noexcept;

struct SecureStats {
    std::atomic<uint64_t> allocations{0};
    std::atomic<uint64_t> bytes_allocated{0};
    std::atomic<uint64_t> bytes_wiped{0};
    std::atomic<uint64_t> lock_failures{0};        // refused requests: large blocks and slabs
};
SecureStats& secure_stats() noexcept;

template <class T>
struct SecureAllocator {
    using value_type = T;
    SecureAllocator() noexcept = default;
    template <class U> SecureAllocator(const SecureAllocator<U>&) noexcept {}

    T* allocate(size_t n) {
        if (n > size_t(-1) / sizeof(T)) throw std::bad_alloc();
        static_assert(alignof(T) <= 16, "the pool aligns to 16 bytes");
        const size_t bytes = n * sizeof(T);
        SecureStats& st = secure_stats();
        void* p;
        if (bytes <= SECURE_POOL_MAX && secure_pool_in_use()) {
            p = secure_pool_allocate(bytes);
        } else {
            p = ::operator new(bytes);
            if (!lock_memory(p, bytes)) st.lock_failures.fetch_add(1, std::memory_order_relaxed);
        }
        st.allocations.fetch_add(1, std::memory_order_relaxed);
        st.bytes_allocated.fetch_add(bytes, std::memory_order_relaxed);
        return static_cast<T*>(p);
    }
    void deallocate(T* p, size_t n) noexcept {
        const size_t bytes = n * sizeof(T);
        secure_zero(p, bytes);
        secure_stats().bytes_wiped.fetch_add(bytes, std::memory_order_relaxed);
        if (bytes <= SECURE_POOL_MAX && secure_pool_in_use()) secure_pool_release(p, bytes);
        else ::operator delete(p);
    }
    template <class U> bool operator==(const SecureAllocator<U>&) const noexcept { return true; }
    template <class U> bool operator!=(const SecureAllocator<U>&) const noexcept { return false; }
};

// For bulk data that is not plaintext but is reversible with the keys held by the same
// process (sealed cells, digests): overwritten before release, not page-locked.
template <class T>
struct WipingAllocator {
    using value_type = T;
    WipingAllocator() noexcept = default;
    template <class U> WipingAllocator(const WipingAllocator<U>&) noexcept {}

    T* allocate(size_t n) {
        if (n > size_t(-1) / sizeof(T)) throw std::bad_alloc();
        return static_cast<T*>(::operator new(n * sizeof(T)));
    }
    void deallocate(T* p, size_t n) noexcept {
        secure_zero(p, n * sizeof(T));
        secure_stats().bytes_wiped.fetch_add(n * sizeof(T), std::memory_order_relaxed);
        ::operator delete(p);
    }
    template <class U> bool operator==(const WipingAllocator<U>&) const noexcept { return true; }
    template <class U> bool operator!=(const WipingAllocator<U>&) const noexcept { return false; }
};

// Byte buffer for sensitive data. A vector, not a string: no small-buffer optimization,
// so the bytes never live inside the object itself.
using SecBytes = std::vector<uint8_t, SecureAllocator<uint8_t>>;

// Wipes a fixed object (typically a stack array) when it goes out of scope.
class WipeOnExit {
public:
    WipeOnExit(void* p, size_t n) noexcept : p_(p), n_(n) {}
    ~WipeOnExit() { secure_zero(p_, n_); }
    WipeOnExit(const WipeOnExit&) = delete;
    WipeOnExit& operator=(const WipeOnExit&) = delete;
private:
    void* p_;
    size_t n_;
};

inline void append(SecBytes& b, const void* p, size_t n) {
    const uint8_t* q = static_cast<const uint8_t*>(p);
    b.insert(b.end(), q, q + n);
}
inline void append(SecBytes& b, const char* cstr) {
    while (*cstr) b.push_back(uint8_t(*cstr++));
}
inline void append(SecBytes& b, const SecBytes& other) {
    b.insert(b.end(), other.begin(), other.end());
}

} // namespace ndb
