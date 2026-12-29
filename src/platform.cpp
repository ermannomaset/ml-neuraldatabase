#include "platform.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <thread>
#include <vector>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  define PSAPI_VERSION 2
#  include <windows.h>
#  include <bcrypt.h>
#  include <psapi.h>
#  include <shellapi.h>
#  ifdef _MSC_VER
#    pragma comment(lib, "bcrypt.lib")
#    pragma comment(lib, "shell32.lib")
#  endif
#else
#  include <cerrno>
#  include <csignal>
#  include <cstdio>
#  include <fcntl.h>
#  include <poll.h>
#  include <sys/file.h>
#  include <sys/mman.h>
#  include <sys/resource.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <termios.h>
#  include <unistd.h>
#  ifdef __linux__
#    include <sys/prctl.h>
#    include <sys/random.h>
#  endif
#endif

namespace ndb {

// ---------------------------------------------------------------- secure memory primitives

void secure_zero(void* p, size_t n) noexcept {
    if (!p || !n) return;
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#elif defined(__GNUC__) || defined(__clang__)
    std::memset(p, 0, n);
    // The compiler must assume that the bytes are read here, so the store cannot be dropped.
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile unsigned char* q = static_cast<volatile unsigned char*>(p);
    while (n--) *q++ = 0;
#endif
}

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
void scrub_stack() noexcept {
    unsigned char dead[size_t(64) << 10];
    secure_zero(dead, sizeof(dead));
}

bool lock_memory(void* p, size_t n) noexcept {
    if (!p || !n) return true;
#ifdef _WIN32
    return VirtualLock(p, n) != 0;
#else
    return mlock(p, n) == 0;
#endif
}

SecureStats& secure_stats() noexcept {
    static SecureStats s;
    return s;
}

// ---------------------------------------------------------------- pool for small secrets

#ifdef _MSC_VER
#  pragma warning(disable : 4324)             // "padded due to alignment specifier": that is the purpose
#endif

namespace {

#if defined(__SANITIZE_ADDRESS__)
constexpr bool POOL = false;
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
constexpr bool POOL = false;
#  else
constexpr bool POOL = true;
#  endif
#else
constexpr bool POOL = true;
#endif

constexpr size_t SLAB = size_t(64) << 10;
constexpr size_t SHARDS = 16;                       // threads that work at the same time rarely meet
constexpr size_t CLASSES = 7;                       // 16, 32, ... 1024 bytes

inline size_t class_of(size_t bytes) {
    size_t c = 0;
    while ((size_t(16) << c) < bytes) ++c;
    return c;
}

// A free block holds nothing but the address of the next one: it was overwritten before.
struct FreeBlock { FreeBlock* next; };
struct alignas(64) Shard {
    std::mutex guard;
    FreeBlock* free[CLASSES] = {};
};
// Slabs start at multiples of their size, so a block's slab, and in it the shard that owns
// the block, is found from the block's address.
struct SlabHeader { size_t shard; };

Shard* shards() noexcept {
    static Shard all[SHARDS];
    return all;
}
std::atomic<bool> g_pool_strict{false};

size_t my_shard() noexcept {
    static std::atomic<size_t> next{0};
    thread_local const size_t mine = next.fetch_add(1, std::memory_order_relaxed) % SHARDS;
    return mine;
}

} // namespace

bool secure_pool_in_use() noexcept { return POOL; }
void secure_pool_strict(bool on) noexcept { g_pool_strict.store(on, std::memory_order_relaxed); }

void* secure_pool_allocate(size_t bytes) {
    if (g_pool_strict.load(std::memory_order_relaxed)) ::operator delete(::operator new(bytes ? bytes : 1));
    const size_t c = class_of(bytes), size = size_t(16) << c, mine = my_shard();
    Shard& s = shards()[mine];
    const std::lock_guard<std::mutex> hold(s.guard);
    if (!s.free[c]) {
        char* slab = static_cast<char*>(::operator new(SLAB, std::align_val_t(SLAB)));
        if (!lock_memory(slab, SLAB)) secure_stats().lock_failures.fetch_add(1, std::memory_order_relaxed);
        new (slab) SlabHeader{mine};
        // the first block of a slab makes room for the header
        for (size_t at = SLAB - size; at >= std::max(size, sizeof(SlabHeader)); at -= size)
            s.free[c] = new (slab + at) FreeBlock{s.free[c]};
    }
    FreeBlock* b = s.free[c];
    s.free[c] = b->next;
    b->next = nullptr;
    return b;
}

void secure_pool_release(void* p, size_t bytes) noexcept {
    if (!p) return;
    const size_t c = class_of(bytes);
    const SlabHeader* h = reinterpret_cast<const SlabHeader*>(reinterpret_cast<uintptr_t>(p) & ~uintptr_t(SLAB - 1));
    Shard& s = shards()[h->shard];
    const std::lock_guard<std::mutex> hold(s.guard);
    s.free[c] = new (p) FreeBlock{s.free[c]};
}

namespace plat {

// ---------------------------------------------------------------- helpers

#ifdef _WIN32
namespace {

bool widen(const std::string& utf8, std::wstring* out) {
    out->clear();
    if (utf8.empty()) return true;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), int(utf8.size()), nullptr, 0);
    if (n <= 0) return false;
    out->resize(size_t(n));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), int(utf8.size()), &(*out)[0], n) == n;
}

// A path as UTF-16. Ordinary lengths are converted without allocating: the look at the disk
// after a failed replace, and the clean-up after memory has run out, must not need memory.
class WidePath {
public:
    explicit WidePath(const std::string& utf8) {
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.c_str(), -1, direct_, 1024) > 0) p_ = direct_;
        else if (widen(utf8, &long_)) p_ = long_.c_str();
    }
    WidePath(const WidePath&) = delete;
    WidePath& operator=(const WidePath&) = delete;
    const wchar_t* get() const { return p_; }            // null: not valid UTF-8
private:
    wchar_t direct_[1024];
    std::wstring long_;
    const wchar_t* p_ = nullptr;
};

std::string error_text(const char* what, DWORD e) {
    return std::string(what) + " (Windows error " + std::to_string(static_cast<unsigned long>(e)) + ")";
}

inline HANDLE H(intptr_t h) { return reinterpret_cast<HANDLE>(h); }

} // namespace
#else
namespace {

std::string errno_text(const char* what) {
    return std::string(what) + ": " + std::strerror(errno);
}

std::string parent_dir(const std::string& path) {
    const size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    return slash == 0 ? "/" : path.substr(0, slash);
}

bool flush_fd(int fd) {
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    if (::fcntl(fd, F_FULLFSYNC) == 0) return true;      // also empties the drive's own cache
#endif
    return ::fsync(fd) == 0;
}

// Makes a rename durable: flushes the directory that holds the name.
bool flush_dir(const std::string& dir) {
    const int dfd = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC);
    if (dfd < 0) return false;
    const bool ok = flush_fd(dfd);
    ::close(dfd);
    return ok;
}

// Gives the new file `fd` the permission bits, the group and (if this process may set it)
// the owner of the regular file `like`. Never widens: group bits are dropped when the
// group cannot be kept. Failures leave the file private to its owner.
void copy_access(int fd, const std::string& like) {
    struct stat o, n;
    if (::lstat(like.c_str(), &o) != 0 || !S_ISREG(o.st_mode)) return;
    if (::fstat(fd, &n) != 0) return;
    mode_t mode = o.st_mode & mode_t(0777);
    bool group_kept = n.st_gid == o.st_gid;
    if (n.st_uid != o.st_uid || !group_kept) {
        if (::fchown(fd, o.st_uid, o.st_gid) == 0) group_kept = true;
        else if (!group_kept) group_kept = ::fchown(fd, uid_t(-1), o.st_gid) == 0;
    }
    if (!group_kept) mode = mode_t(mode & mode_t(0707));
    (void)::fchmod(fd, mode);
}

} // namespace
#endif

// ---------------------------------------------------------------- files

PathKind path_kind(const std::string& path, uint64_t* size) {
#ifdef _WIN32
    const WidePath w(path);
    if (!w.get()) return PathKind::Unknown;
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(w.get(), GetFileExInfoStandard, &d)) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_INVALID_NAME) return PathKind::Absent;
        return PathKind::Unknown;
    }
    if (d.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return PathKind::Other;
    if (size) *size = (uint64_t(d.nFileSizeHigh) << 32) | uint64_t(d.nFileSizeLow);
    return PathKind::Regular;
#else
    struct stat st;
    if (::lstat(path.c_str(), &st) != 0) return (errno == ENOENT || errno == ENOTDIR) ? PathKind::Absent : PathKind::Unknown;
    if (!S_ISREG(st.st_mode)) return PathKind::Other;
    if (size) *size = uint64_t(st.st_size);
    return PathKind::Regular;
#endif
}

bool InFile::open(const std::string& path, std::string* err) {
    close();
#ifdef _WIN32
    const WidePath w(path);
    if (!w.get()) { if (err) *err = "path is not valid UTF-8"; return false; }
    // Others may keep the file open in any way: what is read is authenticated anyway. A
    // scanner or indexer holding it exclusively for a moment is waited for.
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD e = 0;
    for (int attempt = 0; attempt < 20; ++attempt) {
        h = CreateFileW(w.get(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        e = GetLastError();
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_LOCK_VIOLATION) break;
        Sleep(100);
    }
    if (h == INVALID_HANDLE_VALUE) { if (err) *err = error_text("cannot open file", e); return false; }
    h_ = reinterpret_cast<intptr_t>(h);
#else
    // O_NONBLOCK: opening a pipe or a device must not hang; it is refused just below.
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (err) *err = (errno == ELOOP || errno == EMLINK) ? std::string("the path is a symbolic link; give the path of the file itself")
                                                             : errno_text("cannot open file");
        return false;
    }
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        if (err) *err = "not a regular file";
        return false;
    }
    h_ = fd;
#endif
    return true;
}

bool InFile::size(uint64_t* out) {
    if (h_ == -1) return false;
#ifdef _WIN32
    LARGE_INTEGER li;
    if (!GetFileSizeEx(H(h_), &li)) return false;
    *out = uint64_t(li.QuadPart);
#else
    struct stat st;
    if (fstat(int(h_), &st) != 0) return false;
    *out = uint64_t(st.st_size);
#endif
    return true;
}

// How much of n bytes to ask for in one read or write call: at most 1 GiB, which every system
// accepts (Windows takes a 32-bit count). The callers go on until all of it is done.
static size_t transfer_size(size_t n) {
    constexpr size_t MAX_TRANSFER = size_t(1) << 30;
    return n < MAX_TRANSFER ? n : MAX_TRANSFER;
}

bool InFile::read_exact(void* buf, size_t n) {
    if (h_ == -1) return false;
    uint8_t* p = static_cast<uint8_t*>(buf);
    while (n > 0) {
#ifdef _WIN32
        DWORD got = 0;
        if (!ReadFile(H(h_), p, DWORD(transfer_size(n)), &got, nullptr) || got == 0) return false;
        p += got; n -= got;
#else
        ssize_t got = ::read(int(h_), p, transfer_size(n));
        if (got < 0) { if (errno == EINTR) continue; return false; }
        if (got == 0) return false;
        p += got; n -= size_t(got);
#endif
    }
    return true;
}

bool InFile::seek(uint64_t offset) {
    if (h_ == -1) return false;
#ifdef _WIN32
    LARGE_INTEGER li;
    li.QuadPart = LONGLONG(offset);
    return SetFilePointerEx(H(h_), li, nullptr, FILE_BEGIN) != 0;
#else
    return ::lseek(int(h_), off_t(offset), SEEK_SET) == off_t(offset);
#endif
}

void InFile::close() {
    if (h_ == -1) return;
#ifdef _WIN32
    CloseHandle(H(h_));
#else
    ::close(int(h_));
#endif
    h_ = -1;
}

bool OutFile::create(const std::string& path, std::string* err, const std::string* same_access_as) {
    close();
#ifdef _WIN32
    (void)same_access_as;
    std::wstring w;
    if (!widen(path, &w)) { if (err) *err = "path is not valid UTF-8"; return false; }
    // With the reparse flag a link of that name, dangling or not, is an existing file: refused.
    HANDLE h = CreateFileW(w.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) { if (err) *err = error_text("cannot create file", GetLastError()); return false; }
    h_ = reinterpret_cast<intptr_t>(h);
#else
    // O_EXCL: fails on anything that already has the name, a dangling link included.
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { if (err) *err = errno_text("cannot create file"); return false; }
    if (same_access_as) copy_access(fd, *same_access_as);
    h_ = fd;
#endif
    return true;
}

bool OutFile::write_all(const void* buf, size_t n) {
    if (h_ == -1) return false;
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    while (n > 0) {
#ifdef _WIN32
        DWORD put = 0;
        if (!WriteFile(H(h_), p, DWORD(transfer_size(n)), &put, nullptr) || put == 0) return false;
        p += put; n -= put;
#else
        ssize_t put = ::write(int(h_), p, transfer_size(n));
        if (put < 0) { if (errno == EINTR) continue; return false; }
        if (put == 0) return false;
        p += put; n -= size_t(put);
#endif
    }
    return true;
}

bool OutFile::flush_to_disk() {
    if (h_ == -1) return false;
#ifdef _WIN32
    return FlushFileBuffers(H(h_)) != 0;
#else
    return flush_fd(int(h_));
#endif
}

bool OutFile::close() {
    if (h_ == -1) return true;
#ifdef _WIN32
    bool ok = CloseHandle(H(h_)) != 0;
#else
    bool ok = ::close(int(h_)) == 0;
#endif
    h_ = -1;
    return ok;
}

bool atomic_replace(const std::string& from, const std::string& to, std::string* err, bool* durable) {
    if (durable) *durable = false;
#ifdef _WIN32
    std::wstring wf, wt;
    if (!widen(from, &wf) || !widen(to, &wt)) { if (err) *err = "path is not valid UTF-8"; return false; }
    // Scanners and indexers may hold the destination open for a moment: retry briefly.
    DWORD e = 0;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(wf.c_str(), wt.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            if (durable) *durable = true;                 // MOVEFILE_WRITE_THROUGH: returns after the move is on disk
            return true;
        }
        e = GetLastError();
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED && e != ERROR_LOCK_VIOLATION) break;
        Sleep(100);
    }
    if (err) *err = error_text("cannot replace archive file", e);
    return false;
#else
    // Everything that could fail for lack of memory happens before the rename: once the
    // rename has succeeded this function only reports.
    const std::string dir = parent_dir(to);
    if (::rename(from.c_str(), to.c_str()) != 0) { if (err) *err = errno_text("cannot replace archive file"); return false; }
    const bool flushed = flush_dir(dir);
    if (durable) *durable = flushed;
    return true;
#endif
}

bool atomic_create(const std::string& from, const std::string& to, std::string* err, bool* durable) {
    if (durable) *durable = false;
#ifdef _WIN32
    std::wstring wf, wt;
    if (!widen(from, &wf) || !widen(to, &wt)) { if (err) *err = "path is not valid UTF-8"; return false; }
    DWORD e = 0;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(wf.c_str(), wt.c_str(), MOVEFILE_WRITE_THROUGH)) {       // no replace: fails if `to` exists
            if (durable) *durable = true;
            return true;
        }
        e = GetLastError();
        if (e == ERROR_ALREADY_EXISTS || e == ERROR_FILE_EXISTS) { if (err) *err = "the path already exists; refusing to overwrite it"; return false; }
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED && e != ERROR_LOCK_VIOLATION) break;
        Sleep(100);
    }
    if (err) *err = error_text("cannot create the archive file", e);
    return false;
#else
    const std::string dir = parent_dir(to);
    bool renamed = false;
#  if defined(__linux__) && defined(RENAME_NOREPLACE)
    if (::renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE) == 0) renamed = true;
    else if (errno == EEXIST) { if (err) *err = "the path already exists; refusing to overwrite it"; return false; }
    else if (errno != EINVAL && errno != ENOSYS && errno != ENOTSUP && errno != EOPNOTSUPP) {
        if (err) *err = errno_text("cannot create the archive file");
        return false;
    }
#  elif defined(__APPLE__) && defined(RENAME_EXCL)
    if (::renamex_np(from.c_str(), to.c_str(), RENAME_EXCL) == 0) renamed = true;
    else if (errno == EEXIST) { if (err) *err = "the path already exists; refusing to overwrite it"; return false; }
    else if (errno != EINVAL && errno != ENOTSUP) {
        if (err) *err = errno_text("cannot create the archive file");
        return false;
    }
#  endif
    if (!renamed) {
        // This file system cannot refuse by itself: look, then rename at once.
        const PathKind k = path_kind(to, nullptr);
        if (k != PathKind::Absent) {
            if (err) *err = k == PathKind::Unknown ? "the path cannot be examined" : "the path already exists; refusing to overwrite it";
            return false;
        }
        if (::rename(from.c_str(), to.c_str()) != 0) { if (err) *err = errno_text("cannot create the archive file"); return false; }
    }
    const bool flushed = flush_dir(dir);
    if (durable) *durable = flushed;
    return true;
#endif
}

bool remove_file(const std::string& path) {
#ifdef _WIN32
    const WidePath w(path);
    return w.get() && DeleteFileW(w.get()) != 0;
#else
    return ::unlink(path.c_str()) == 0;
#endif
}

bool writable(const std::string& path) {
#ifdef _WIN32
    std::wstring w;
    if (!widen(path, &w)) return false;
    const DWORD a = GetFileAttributesW(w.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_READONLY);
#else
    return ::access(path.c_str(), W_OK) == 0;
#endif
}

LockResult FileLock::acquire(const std::string& path, std::string* err, const std::string* same_access_as) {
    release();
    static const char* const foreign = "the name of the lock file is taken by something that is not an empty regular file";
#ifdef _WIN32
    (void)same_access_as;
    std::wstring w;
    if (!widen(path, &w)) { if (err) *err = "path is not valid UTF-8"; return LockResult::Error; }
    // No sharing: a second process fails to open the lock file while we hold it. A link is
    // opened as the link itself and refused below.
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD e = 0;
    for (int attempt = 0; attempt < 5; ++attempt) {      // a scanner may hold a freshly created lock file for a moment
        h = CreateFileW(w.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        e = GetLastError();
        if (e != ERROR_SHARING_VIOLATION) break;
        Sleep(100);
    }
    if (h == INVALID_HANDLE_VALUE) {
        if (e == ERROR_SHARING_VIOLATION) {
            if (err) *err = "the archive is in use by another process";
            return LockResult::Busy;
        }
        const DWORD at = GetFileAttributesW(w.c_str());
        if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY)) {
            if (err) *err = foreign;
            return LockResult::Foreign;
        }
        if (err) *err = error_text("cannot open the lock file", e);
        return LockResult::Error;
    }
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER li;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !GetFileSizeEx(h, &li) || li.QuadPart != 0) {
        CloseHandle(h);
        if (err) *err = foreign;
        return LockResult::Foreign;
    }
    h_ = reinterpret_cast<intptr_t>(h);
#else
    const int flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    int fd = -1;
    bool created = false;
    for (int attempt = 0; attempt < 2 && fd < 0; ++attempt) {
        fd = ::open(path.c_str(), flags | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) { created = true; break; }
        if (errno != EEXIST) break;
        fd = ::open(path.c_str(), flags);                 // already there: never created through a link
        if (fd < 0 && (errno == EACCES || errno == EROFS))   // holding the lock needs no write access
            fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0 && errno != ENOENT) break;
    }
    if (fd < 0) {
        if (errno == ELOOP || errno == EMLINK || errno == EISDIR) { if (err) *err = foreign; return LockResult::Foreign; }
        if (err) *err = errno_text("cannot open the lock file");
        return LockResult::Error;
    }
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != 0) {
        ::close(fd);
        if (err) *err = foreign;
        return LockResult::Foreign;
    }
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int e = errno;
        ::close(fd);
        if (e == EWOULDBLOCK) {
            if (err) *err = "the archive is in use by another process";
            return LockResult::Busy;
        }
        errno = e;
        if (err) *err = errno_text("cannot lock the lock file");
        return LockResult::Error;
    }
    if (created && same_access_as) {
        copy_access(fd, *same_access_as);
        // The lock of a read-only archive must stay usable by its owner.
        struct stat ls;
        if (::fstat(fd, &ls) == 0) (void)::fchmod(fd, mode_t((ls.st_mode & mode_t(0777)) | mode_t(0600)));
    }
    h_ = fd;
#endif
    return LockResult::Acquired;
}

void FileLock::release() {
    if (h_ == -1) return;
    // The (empty) lock file stays: removing it would let a waiting process lock a name that
    // no longer refers to the same file.
#ifdef _WIN32
    CloseHandle(H(h_));
#else
    ::close(int(h_));
#endif
    h_ = -1;
}

// ---------------------------------------------------------------- console

#ifdef _WIN32
namespace {
bool is_console(DWORD which) {
    HANDLE h = GetStdHandle(which);
    DWORD mode;
    return h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode) != 0;
}
} // namespace
bool stdin_is_terminal() { return is_console(STD_INPUT_HANDLE); }
bool stdout_is_terminal() { return is_console(STD_OUTPUT_HANDLE); }
#else
bool stdin_is_terminal() { return isatty(0) == 1; }
bool stdout_is_terminal() { return isatty(1) == 1; }
#endif

namespace {

// Raw byte source for stdin with a small look-ahead buffer that is wiped as it is consumed.
struct ByteReader {
    uint8_t buf[65536];
    size_t pos = 0, len = 0;
    bool eof = false, first_line = true;

    bool fill() {
        secure_zero(buf, sizeof(buf));
        pos = len = 0;
#ifdef _WIN32
        DWORD got = 0;
        if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), buf, DWORD(sizeof(buf)), &got, nullptr)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) { eof = true; return true; }
            return false;
        }
        if (got == 0) eof = true;
        len = got;
#else
        for (;;) {
            ssize_t got = ::read(0, buf, sizeof(buf));
            if (got < 0) { if (errno == EINTR) continue; return false; }
            if (got == 0) eof = true;
            len = size_t(got);
            break;
        }
#endif
        return true;
    }
};

ByteReader& reader() {
    static ByteReader r;
    return r;
}

// `strip_bom`: remove a UTF-8 byte-order mark if this is the first line read (meant for
// redirected input only; a line typed at a terminal is taken as typed).
LineResult read_line_bytes(SecBytes& line, size_t max_bytes, bool strip_bom) {
    ByteReader& r = reader();
    line.clear();
    bool too_long = false, any = false, ended = false;
    for (;;) {
        if (r.pos == r.len) {
            if (r.eof) break;
            if (!r.fill()) return LineResult::Error;
            if (r.pos == r.len) continue;      // loop: either eof is now set or more data arrived
        }
        uint8_t c = r.buf[r.pos];
        r.buf[r.pos++] = 0;                     // wipe as we go
        any = true;
        if (c == '\n') { ended = true; break; }
        // a few bytes of room for a byte-order mark and a carriage return: they are not part
        // of the line and must not count against its limit
        if (line.size() < max_bytes + 4) line.push_back(c);
        else too_long = true;
    }
    if (!any) return LineResult::Eof;           // end of input with nothing read
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (r.first_line) {
        r.first_line = false;
        if (strip_bom && line.size() >= 3 && line[0] == 0xEF && line[1] == 0xBB && line[2] == 0xBF)
            line.erase(line.begin(), line.begin() + 3);
    }
    if (too_long || line.size() > max_bytes) { line.clear(); return LineResult::TooLong; }
    if (!ended) {
        if (line.empty()) return LineResult::Eof;          // only a byte-order mark or a carriage return: no line at all
        line.clear();
        return LineResult::Unterminated;
    }
    return LineResult::Ok;
}

#ifdef _WIN32
HANDLE g_console = nullptr;
DWORD g_console_mode = 0;

// Ctrl+C, Ctrl+Break or a closed window while the passphrase is being typed: put the
// console back before the process ends.
BOOL WINAPI restore_console_mode(DWORD) {
    if (g_console) SetConsoleMode(g_console, g_console_mode);
    return FALSE;
}

struct ConsoleModeGuard {
    HANDLE h;
    DWORD old_mode;
    bool handler;
    ~ConsoleModeGuard() {
        SetConsoleMode(h, old_mode);
        if (handler) SetConsoleCtrlHandler(restore_console_mode, FALSE);
    }
};

// Reads one line from the Windows console as UTF-16 and converts it strictly to UTF-8.
LineResult read_line_console(SecBytes& line, size_t max_bytes, bool echo) {
    line.clear();
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD old_mode = 0;
    if (!GetConsoleMode(h, &old_mode)) return LineResult::Error;
    DWORD mode = old_mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
    if (echo) mode |= ENABLE_ECHO_INPUT; else mode &= ~DWORD(ENABLE_ECHO_INPUT);

    std::vector<wchar_t, SecureAllocator<wchar_t>> wide, chunk(8192);
    ConsoleModeGuard guard{h, old_mode, false};
    if (!echo) {
        g_console = h;
        g_console_mode = old_mode;
        guard.handler = SetConsoleCtrlHandler(restore_console_mode, TRUE) != 0;
    }
    if (!SetConsoleMode(h, mode) && !echo) return LineResult::Error;      // never read a passphrase with echo on

    bool got_newline = false, failed = false, eof = false, cut = false, first = true;
    while (!got_newline) {
        DWORD got = 0;
        if (!ReadConsoleW(h, chunk.data(), DWORD(chunk.size()), &got, nullptr)) { failed = true; break; }
        if (got == 0) { eof = true; break; }
        // A complete line that fills the buffer exactly: the console accepted no more than
        // that, so the end of what was typed or pasted may be missing.
        if (first && got == chunk.size() && chunk[got - 1] == L'\n') cut = true;
        first = false;
        for (DWORD i = 0; i < got; ++i) {
            if (chunk[i] == L'\n') { got_newline = true; break; }
            if (chunk[i] == 0x1A && wide.empty()) { eof = true; break; }   // Ctrl+Z at line start
            wide.push_back(chunk[i]);
        }
        if (eof) break;
    }
    if (failed) return LineResult::Error;
    if (eof && wide.empty()) return LineResult::Eof;
    if (cut) return LineResult::Cut;
    if (eof) return LineResult::Unterminated;
    if (!wide.empty() && wide.back() == L'\r') wide.pop_back();
    if (wide.empty()) return LineResult::Ok;
    if (wide.size() > max_bytes) return LineResult::TooLong;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), int(wide.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return LineResult::BadEncoding;
    if (size_t(n) > max_bytes) return LineResult::TooLong;
    line.resize(size_t(n));
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), int(wide.size()),
                            reinterpret_cast<char*>(line.data()), n, nullptr, nullptr) != n) {
        line.clear();
        return LineResult::BadEncoding;
    }
    return LineResult::Ok;
}

bool write_handle(DWORD which, const uint8_t* p, size_t n) {
    HANDLE h = GetStdHandle(which);
    if (h == INVALID_HANDLE_VALUE || h == nullptr) return false;
    DWORD mode;
    if (GetConsoleMode(h, &mode)) {
        // Console: convert to UTF-16 so the text is shown correctly whatever the code page.
        while (n > 0) {
            size_t take = n > 16384 ? 16384 : n;
            // do not split a UTF-8 sequence
            while (take < n && take > 0 && (p[take] & 0xC0) == 0x80) --take;
            if (take == 0) take = n > 16384 ? 16384 : n;
            int wn = MultiByteToWideChar(CP_UTF8, 0, reinterpret_cast<const char*>(p), int(take), nullptr, 0);
            if (wn <= 0) return false;
            std::vector<wchar_t, SecureAllocator<wchar_t>> wide(static_cast<size_t>(wn));
            MultiByteToWideChar(CP_UTF8, 0, reinterpret_cast<const char*>(p), int(take), wide.data(), wn);
            DWORD put = 0;
            if (!WriteConsoleW(h, wide.data(), DWORD(wn), &put, nullptr)) return false;
            p += take; n -= take;
        }
        return true;
    }
    while (n > 0) {
        DWORD put = 0;
        if (!WriteFile(h, p, n > (1u << 20) ? (1u << 20) : DWORD(n), &put, nullptr) || put == 0) return false;
        p += put; n -= put;
    }
    return true;
}
#else
// Longest line a terminal in line mode hands over; longer input is cut by the system.
#  ifdef __linux__
constexpr size_t TTY_LINE_LIMIT = 4095;
#  else
constexpr size_t TTY_LINE_LIMIT = 1023;
#  endif

bool write_fd(int fd, const uint8_t* p, size_t n) {
    while (n > 0) {
        ssize_t put = ::write(fd, p, n);
        if (put < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {    // someone made the descriptor non-blocking: wait
                struct pollfd pf;
                pf.fd = fd;
                pf.events = POLLOUT;
                pf.revents = 0;
                (void)::poll(&pf, 1, -1);
                continue;
            }
            return false;
        }
        if (put == 0) return false;
        p += put; n -= size_t(put);
    }
    return true;
}

struct termios g_tty_saved;
volatile sig_atomic_t g_tty_armed = 0;
const int ENDING_SIGNALS[4] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};

// A signal that ends the process while echo is off: put the terminal back, then let the
// signal take its normal course. Only async-signal-safe calls.
void tty_restore_and_reraise(int sig) {
    if (g_tty_armed) (void)tcsetattr(0, TCSANOW, &g_tty_saved);
    (void)signal(sig, SIG_DFL);
    (void)raise(sig);
}

// Puts the terminal and the signal dispositions back on every way out of read_passphrase,
// an exception (lack of memory while the line grows) included.
struct PromptGuard {
    struct termios old_t;
    struct sigaction prev[4];
    bool echo_off = false;
    PromptGuard() { std::memset(&old_t, 0, sizeof(old_t)); std::memset(prev, 0, sizeof(prev)); }
    PromptGuard(const PromptGuard&) = delete;
    PromptGuard& operator=(const PromptGuard&) = delete;
    ~PromptGuard() {
        // What was read of a passphrase but not taken must never be read as a statement.
        wipe_pending_input();
        if (echo_off) (void)tcsetattr(0, TCSAFLUSH, &old_t);
        g_tty_armed = 0;
        for (int i = 0; i < 4; ++i) (void)sigaction(ENDING_SIGNALS[i], &prev[i], nullptr);
    }
};
#endif

} // namespace

LineResult read_line(SecBytes& line, size_t max_bytes) {
    const bool tty = stdin_is_terminal();
#ifdef _WIN32
    if (tty) return read_line_console(line, max_bytes, true);
    return read_line_bytes(line, max_bytes, true);
#else
    const LineResult r = read_line_bytes(line, max_bytes, !tty);
    if (r == LineResult::Ok && tty && line.size() >= TTY_LINE_LIMIT) {
        line.clear();
        return LineResult::Cut;
    }
    return r;
#endif
}

void wipe_pending_input() {
    ByteReader& r = reader();
    secure_zero(r.buf, sizeof(r.buf));
    r.pos = r.len = 0;
}

bool write_stdout(const uint8_t* p, size_t n) {
#ifdef _WIN32
    return write_handle(STD_OUTPUT_HANDLE, p, n);
#else
    return write_fd(1, p, n);
#endif
}

bool write_stderr(const uint8_t* p, size_t n) {
#ifdef _WIN32
    return write_handle(STD_ERROR_HANDLE, p, n);
#else
    return write_fd(2, p, n);
#endif
}

bool read_passphrase(const char* prompt, SecBytes& out) {
    out.clear();
    if (!stdin_is_terminal()) return false;
#ifdef _WIN32
    write_stderr(reinterpret_cast<const uint8_t*>(prompt), std::strlen(prompt));
    LineResult r = read_line_console(out, 4096, false);
    write_stderr(reinterpret_cast<const uint8_t*>("\n"), 1);
    return r == LineResult::Ok;
#else
    struct termios before, quiet;
    if (tcgetattr(0, &before) != 0) return false;
    quiet = before;
    quiet.c_lflag &= ~tcflag_t(ECHO);
    quiet.c_lflag |= ICANON;
    g_tty_saved = before;
    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_handler = tty_restore_and_reraise;
    sigemptyset(&sa.sa_mask);
    bool set = false;
    LineResult r = LineResult::Error;
    {
        PromptGuard guard;
        guard.old_t = before;
        for (int i = 0; i < 4; ++i) (void)sigaction(ENDING_SIGNALS[i], nullptr, &guard.prev[i]);
        for (int i = 0; i < 4; ++i)
            if (guard.prev[i].sa_handler != SIG_IGN) (void)sigaction(ENDING_SIGNALS[i], &sa, nullptr);    // ignored signals stay ignored
        g_tty_armed = 1;
        set = guard.echo_off = tcsetattr(0, TCSAFLUSH, &quiet) == 0;
        // The prompt appears only once echo is off and earlier input has been discarded:
        // whatever is typed on seeing it is neither shown nor lost.
        if (set) {
            write_stderr(reinterpret_cast<const uint8_t*>(prompt), std::strlen(prompt));
            r = read_line_bytes(out, 4096, false);
        }
    }
    write_stderr(reinterpret_cast<const uint8_t*>("\n"), 1);
    // A line at the terminal's own limit may have lost its end: refused, never used cut.
    if (!set || r != LineResult::Ok || out.size() >= TTY_LINE_LIMIT) { SecBytes().swap(out); return false; }
    return true;
#endif
}

// ---------------------------------------------------------------- miscellaneous

bool os_random(uint8_t* out, size_t n) {
#ifdef _WIN32
    return BCRYPT_SUCCESS(BCryptGenRandom(nullptr, out, ULONG(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
    size_t done = 0;
#  ifdef __linux__
    while (done < n) {
        ssize_t got = getrandom(out + done, n - done, 0);
        if (got < 0) { if (errno == EINTR) continue; break; }
        done += size_t(got);
    }
    if (done == n) return true;
#  endif
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (done < n) {
        ssize_t got = ::read(fd, out + done, n - done);
        if (got < 0) { if (errno == EINTR) continue; ::close(fd); return false; }
        if (got == 0) { ::close(fd); return false; }
        done += size_t(got);
    }
    ::close(fd);
    return true;
#endif
}

double now_seconds() {
    using clock = std::chrono::steady_clock;
    return std::chrono::duration<double>(clock::now().time_since_epoch()).count();
}

void sleep_ms(unsigned ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

uint64_t peak_rss_bytes() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS pmc;
    std::memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) return 0;
    return uint64_t(pmc.PeakWorkingSetSize);
#else
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) return 0;
#  ifdef __APPLE__
    return uint64_t(ru.ru_maxrss);
#  else
    return uint64_t(ru.ru_maxrss) * 1024;
#  endif
#endif
}

void prefer_large_pages(void* p, size_t n) noexcept {
#if defined(__linux__) && defined(MADV_HUGEPAGE)
    (void)::madvise(p, n, MADV_HUGEPAGE);
#else
    (void)p; (void)n;
#endif
}

void nap() noexcept {
#ifdef _WIN32
    if (!SwitchToThread()) Sleep(0);          // the shortest real sleep is far too long here
#else
    struct timespec t;
    t.tv_sec = 0;
    t.tv_nsec = 50000;
    (void)::nanosleep(&t, nullptr);
#endif
}

unsigned hardware_threads() {
    unsigned n = std::thread::hardware_concurrency();
    return n ? n : 1;
}

bool get_env(const char* name, SecBytes& value) {
    value.clear();
#ifdef _WIN32
    std::wstring wname;
    if (!widen(name, &wname)) return false;
    DWORD need = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
    if (need == 0) return false;
    std::vector<wchar_t, SecureAllocator<wchar_t>> wide(need);
    DWORD got = GetEnvironmentVariableW(wname.c_str(), wide.data(), need);
    if (got == 0 || got >= need) return false;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), int(got), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return false;
    value.resize(size_t(n));
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), int(got),
                               reinterpret_cast<char*>(value.data()), n, nullptr, nullptr) == n;
#else
    const char* v = std::getenv(name);
    if (!v) return false;
    append(value, v, std::strlen(v));
    return true;
#endif
}

void forget_env(const char* name) {
#ifdef _WIN32
    std::wstring wname;
    if (widen(name, &wname)) {
        const DWORD n = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);          // length including the terminator
        if (n > 1) {                                                                  // same length: best-effort overwrite in place
            const std::wstring filler(size_t(n) - 1, L'x');
            (void)SetEnvironmentVariableW(wname.c_str(), filler.c_str());
        }
        (void)SetEnvironmentVariableW(wname.c_str(), nullptr);
    }
#  ifdef _MSC_VER
#    pragma warning(push)
#    pragma warning(disable : 4996)
#  endif
    if (char* v = std::getenv(name)) secure_zero(v, std::strlen(v));                // the C runtime's own copy
#  ifdef _MSC_VER
#    pragma warning(pop)
#  endif
    (void)_putenv_s(name, "");                                                       // and its entry in the runtime's table
#else
    if (char* v = std::getenv(name)) secure_zero(v, std::strlen(v));      // the bytes themselves, then the entry
    (void)::unsetenv(name);
#endif
}

std::vector<std::string> command_line(int argc, char** argv) {
    std::vector<std::string> out;
#ifdef _WIN32
    (void)argc;
    (void)argv;
    int n = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &n);
    if (!wargv) return out;
    for (int i = 0; i < n; ++i) {
        const int len = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
        std::string s;
        if (len > 1) {
            s.resize(size_t(len) - 1);
            WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, &s[0], len, nullptr, nullptr);
        }
        out.push_back(s);
    }
    LocalFree(wargv);
#else
    for (int i = 0; i < argc; ++i) out.push_back(argv[i]);
#endif
    return out;
}

void harden_process() {
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    // VirtualLock can lock no more pages than the minimum working set holds (50 by default).
    SIZE_T mn = 0, mx = 0;
    if (GetProcessWorkingSetSize(GetCurrentProcess(), &mn, &mx)) {
        const SIZE_T want = SIZE_T(16) << 20;
        if (mn < want) {
            if (mx < 2 * want) mx = 2 * want;
            (void)SetProcessWorkingSetSize(GetCurrentProcess(), want, mx);
        }
    }
#else
    // A standard descriptor that was closed by the caller would be handed out again by the
    // next open(): results or messages would then be written into the lock file or the
    // archive. Give each missing one a null device first.
    for (int fd = 0; fd <= 2; ++fd) {
        if (::fcntl(fd, F_GETFD) == -1 && errno == EBADF) {
            const int got = ::open("/dev/null", fd == 0 ? O_RDONLY : O_WRONLY);
            if (got >= 0 && got != fd) ::close(got);      // cannot happen in this order; never keep a stray descriptor
        }
    }
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
#  ifdef __linux__
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#  endif
    // A reader of our output that goes away must show up as a failed write (handled, with
    // its own exit status), not end the process in the middle of a session.
    (void)signal(SIGPIPE, SIG_IGN);
#endif
}

void hard_exit(int code) {
#ifdef _WIN32
    TerminateProcess(GetCurrentProcess(), UINT(code));
    for (;;) {}
#else
    _exit(code);
#endif
}

} // namespace plat
} // namespace ndb
