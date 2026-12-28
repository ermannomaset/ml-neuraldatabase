// Operating-system layer: files, atomic replace, locking, console I/O without buffered
// stdio, randomness, timing. Everything that differs between Windows and POSIX is here.
#pragma once
#include "secure.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ndb {
namespace plat {

// ---- files (paths are UTF-8) ------------------------------------------------------------

// What a path names. A symbolic link is never followed: it is `Other`, like a directory,
// a device or a pipe. `Unknown`: the path could not be examined (for example no permission).
enum class PathKind { Absent, Regular, Other, Unknown };
// For a regular file its size is stored in *size (when size is not null).
PathKind path_kind(const std::string& path, uint64_t* size);

class InFile {
public:
    InFile() = default;
    ~InFile() { close(); }
    InFile(const InFile&) = delete;
    InFile& operator=(const InFile&) = delete;
    // Opens a regular file for reading. POSIX: a symbolic link in the last component is
    // refused here. Windows: a link would be followed; callers that must not follow one
    // look at the path with path_kind() first.
    bool open(const std::string& path, std::string* err);
    bool size(uint64_t* out);
    bool read_exact(void* buf, size_t n);     // false on error or short read
    bool seek(uint64_t offset);               // absolute position
    void close();
private:
    intptr_t h_ = -1;
};

class OutFile {
public:
    OutFile() = default;
    ~OutFile() { close(); }
    OutFile(const OutFile&) = delete;
    OutFile& operator=(const OutFile&) = delete;
    // Creates a new file. Fails if anything already has that name: nothing that is already
    // there is ever truncated, and nothing is written through a link.
    // POSIX: the file is private to its owner (mode 0600) unless `same_access_as` names an
    // existing regular file; then the new file takes that file's permission bits, its group
    // and, when the process is allowed to set it, its owner. Group bits are dropped if the
    // group cannot be kept. Windows: the access list of the directory applies either way.
    bool create(const std::string& path, std::string* err, const std::string* same_access_as = nullptr);
    bool write_all(const void* buf, size_t n);
    bool flush_to_disk();
    bool close();                              // false if the OS reports an error on close
private:
    intptr_t h_ = -1;
};

// Renames `from` over `to` atomically (the destination is either the old or the new file).
// *durable (optional) says whether the operating system confirmed that the rename itself
// reached stable storage (POSIX: the containing directory was flushed).
bool atomic_replace(const std::string& from, const std::string& to, std::string* err, bool* durable = nullptr);
// Renames `from` to `to` only if nothing has that name. Where the system offers it the
// refusal is the kernel's own (no check-then-act window); elsewhere it is a check
// immediately followed by a rename.
bool atomic_create(const std::string& from, const std::string& to, std::string* err, bool* durable = nullptr);
bool remove_file(const std::string& path);
// May this process modify the file at `path`? (POSIX: write permission; Windows: not read-only.)
bool writable(const std::string& path);

// Exclusive operating-system lock on an empty regular file, held for the lifetime of the
// object. The file is created if missing (with the access of `same_access_as`, see
// OutFile::create) and is never truncated or deleted. Anything else of that name - a
// non-empty file, a link, a directory - is not ours: Foreign.
enum class LockResult { Acquired, Busy, Foreign, Error };
class FileLock {
public:
    FileLock() = default;
    ~FileLock() { release(); }
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
    LockResult acquire(const std::string& path, std::string* err, const std::string* same_access_as = nullptr);
    void release();
private:
    intptr_t h_ = -1;
};

// ---- console ----------------------------------------------------------------------------

bool stdin_is_terminal();
bool stdout_is_terminal();

// Cut: a terminal delivered a line exactly at its own length limit, so the end of what
// was typed or pasted may be missing. Unterminated: the input ended in the middle of a
// line, so its end may be missing just as well (a writer that died, a truncated file).
enum class LineResult { Ok, Eof, Error, TooLong, BadEncoding, Cut, Unterminated };

// Reads one line into `line` (terminator removed; a leading UTF-8 byte-order mark on the
// very first line of redirected input is removed). The bytes are returned as received:
// validation is the caller's job. Internal buffers are wiped as they are consumed.
LineResult read_line(SecBytes& line, size_t max_bytes);
// Overwrites whatever input was read ahead and not yet consumed.
void wipe_pending_input();

bool write_stdout(const uint8_t* p, size_t n);
bool write_stderr(const uint8_t* p, size_t n);

// Prompts on the terminal and reads a line without echo; nothing is stripped from it but
// the line terminator. Fails if stdin is not a terminal or echo cannot be switched off.
// The terminal is put back as it was, also when the process is interrupted meanwhile.
bool read_passphrase(const char* prompt, SecBytes& out);

// ---- miscellaneous ----------------------------------------------------------------------

bool os_random(uint8_t* out, size_t n);
double now_seconds();
void sleep_ms(unsigned ms);
uint64_t peak_rss_bytes();
unsigned hardware_threads();
// Gives the processor away for a moment (some 50 microseconds where the system can do that).
void nap() noexcept;
// Asks the system to back [p, p+n) with large pages: the weights are read at random places,
// and with small pages most reads would first miss the address translation. A hint only.
void prefer_large_pages(void* p, size_t n) noexcept;
bool get_env(const char* name, SecBytes& value);
// Removes a variable from this process's own environment, overwriting its value first
// where the system lets the program reach it.
void forget_env(const char* name);

// Program arguments as UTF-8 (on Windows taken from the wide command line, so that
// non-ASCII paths survive whatever the ANSI code page is).
std::vector<std::string> command_line(int argc, char** argv);

// Best effort: no core dumps / error-report dumps of this process; a closed output pipe
// is reported as a write error instead of killing the process; a standard descriptor that
// the caller closed is replaced by a null device, so that no file opened later can take
// its number; on Windows, room to lock pages in memory.
void harden_process();

// Terminates immediately, without running destructors or flushing anything. Used only by
// the fault-injection points to simulate a crash.
[[noreturn]] void hard_exit(int code);

} // namespace plat
} // namespace ndb
