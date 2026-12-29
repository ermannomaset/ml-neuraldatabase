#include "archive.hpp"
#include "little_endian.hpp"
#include "parallel.hpp"
#include "text.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cmath>
#include <cstdio>
#include <new>
#include <stdexcept>

namespace ndb {

// ---------------------------------------------------------------- test hooks

namespace testhook {
namespace {
std::string& armed() {
    static std::string s;
    return s;
}
} // namespace
void arm(const std::string& point) { armed() = point; }
bool hit(const char* point) { return !armed().empty() && armed() == point; }
} // namespace testhook

// ---------------------------------------------------------------- limits

bool valid_name(Bytes s, std::string* why) {
    if (s.n == 0) { if (why) *why = "names must not be empty"; return false; }
    if (s.n > MAX_NAME) { if (why) *why = "names are limited to 255 bytes of UTF-8"; return false; }
    if (!utf8_valid(s.p, s.n, true)) {
        if (why) *why = "names must be well-formed UTF-8 without control characters";
        return false;
    }
    return true;
}

bool valid_value(const Value& v, std::string* why) {
    if (v.type == T_INT || v.type == T_NULL) return true;
    if (v.type != T_STR) { if (why) *why = "unknown value type"; return false; }
    if (v.s.size() > MAX_STRING) { if (why) *why = "string values are limited to 65535 bytes of UTF-8"; return false; }
    if (!utf8_valid(v.s.data(), v.s.size(), false)) { if (why) *why = "string values must be well-formed UTF-8"; return false; }
    return true;
}

bool valid_passphrase(const SecBytes& p, std::string* why) {
    if (p.empty()) { if (why) *why = "the passphrase must not be empty"; return false; }
    if (!utf8_valid(p.data(), p.size(), false)) { if (why) *why = "the passphrase is not well-formed UTF-8"; return false; }
    return true;
}

// ---------------------------------------------------------------- file format

namespace {

const char MAGIC[8] = {'N', 'D', 'B', 'W', 'G', 'T', '0', '2'};
const char MAGIC_V1[8] = {'N', 'D', 'B', 'W', 'G', 'T', '0', '1'};       // another network: not readable here
// The weights are written, read and authenticated as they lie in memory.
static_assert(std::endian::native == std::endian::little, "FORMAT.md 8 stores 16-bit weights least significant byte first");
constexpr size_t HEADER_LEN = FILE_HEADER_LEN;
constexpr size_t MAC_LEN = FILE_MAC_LEN;
constexpr size_t IO_CHUNK = size_t(1) << 20;

struct FileMeta {
    uint32_t rho = RHO_MIN;
    uint32_t kdf_logN = KDF_LOGN_DEFAULT;
    uint64_t generation = 0;
    uint64_t epoch = 0;
    uint8_t salt[32];
    uint8_t kcv[8];
};

Shape shape_of(uint32_t rho) {
    Shape s;
    s.k = ARCHIVE_K;
    s.rho = rho;
    return s;
}

FileMeta make_meta(const Keys& keys, const Shape& shape, uint64_t generation, const uint8_t salt[32], uint32_t kdf_logN) {
    FileMeta m;
    m.rho = shape.rho;
    m.kdf_logN = kdf_logN;
    m.generation = generation;
    m.epoch = keys.epoch;
    std::memcpy(m.salt, salt, 32);
    std::memcpy(m.kcv, keys.kcv, 8);
    return m;
}

void encode_header(const FileMeta& m, uint8_t h[HEADER_LEN]) {
    const Shape s = shape_of(m.rho);
    std::memset(h, 0, HEADER_LEN);
    std::memcpy(h, MAGIC, 8);
    set_u32(h + 8, uint32_t(HEADER_LEN));
    set_u32(h + 12, s.k);
    set_u32(h + 16, s.rho);
    set_u32(h + 20, N_OUT);
    set_u32(h + 24, WEIGHT_BITS);
    set_u32(h + 28, uint32_t(BAND));
    set_u32(h + 32, m.kdf_logN);
    set_u32(h + 36, 8);
    set_u32(h + 40, 1);
    set_u32(h + 44, 0);
    set_u64(h + 48, m.generation);
    std::memcpy(h + 56, m.salt, 32);
    std::memcpy(h + 88, m.kcv, 8);
    set_u64(h + 96, m.epoch);
}

// Every field is checked before any key derivation or allocation depends on it.
bool decode_header(const uint8_t h[HEADER_LEN], FileMeta& m, std::string* err) {
    if (std::memcmp(h, MAGIC_V1, 8) == 0) {
        *err = "this is an archive of format v1; this program reads and writes format v2 only";
        return false;
    }
    if (std::memcmp(h, MAGIC, 8) != 0) { *err = "not an ML Database archive (bad magic)"; return false; }
    if (get_u32(h + 8) != HEADER_LEN) { *err = "unsupported header length"; return false; }
    m.rho = get_u32(h + 16);
    if (get_u32(h + 12) != ARCHIVE_K || m.rho < RHO_MIN || m.rho > RHO_MAX) { *err = "unsupported network shape in header"; return false; }
    if (get_u32(h + 20) != N_OUT || get_u32(h + 24) != WEIGHT_BITS || get_u32(h + 28) != uint32_t(BAND)) {
        *err = "unsupported network parameters in header";
        return false;
    }
    m.kdf_logN = get_u32(h + 32);
    if (m.kdf_logN < KDF_LOGN_MIN || m.kdf_logN > KDF_LOGN_MAX || get_u32(h + 36) != 8 || get_u32(h + 40) != 1) {
        *err = "unsupported key-derivation parameters in header";
        return false;
    }
    if (get_u32(h + 44) != 0) { *err = "unsupported flags in header"; return false; }
    m.generation = get_u64(h + 48);
    std::memcpy(m.salt, h + 56, 32);
    std::memcpy(m.kcv, h + 88, 8);
    m.epoch = get_u64(h + 96);
    if (m.epoch < 1 || m.epoch > m.generation) { *err = "inconsistent generation and epoch in header"; return false; }
    for (size_t i = 104; i < HEADER_LEN; ++i) {
        if (h[i] != 0) { *err = "reserved header bytes are not zero"; return false; }
    }
    return true;
}

bool derive_master(const SecBytes& passphrase, const uint8_t salt[32], uint32_t logN, SecBytes& master) {
    master.assign(32, 0);
    return scrypt(passphrase.data(), passphrase.size(), salt, 32, logN, 8, 1, master.data(), 32);
}

bool reserved_suffix(const std::string& path) {
    auto ends_with = [&](const char* suf) {
        const size_t n = std::strlen(suf);
        if (path.size() < n) return false;
        for (size_t i = 0; i < n; ++i) {
            char c = path[path.size() - n + i];
            if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
            if (c != suf[i]) return false;
        }
        return true;
    };
    return ends_with(".tmp") || ends_with(".lock");
}

// A name the operating system would silently take for another one cannot be an archive
// name: the lock and the temporary file are derived from the name as given.
bool ambiguous_name(const std::string& path) {
#ifdef _WIN32
    return !path.empty() && (path.back() == '.' || path.back() == ' ');     // Windows drops trailing dots and spaces
#else
    (void)path;
    return false;
#endif
}
const char* const AMBIGUOUS_TEXT = "archive names must not end in a dot or a space (the system drops them, so the name would be a second name of another file)";

// A path inside a message: quoted like any other text that did not come from the program.
std::string shown(const std::string& path) {
    SecBytes q;
    append_quoted(q, reinterpret_cast<const uint8_t*>(path.data()), path.size(), false);
    return std::string(q.begin(), q.end());
}

// Writes header, weights and MAC to the new file `path`, forces them to stable storage,
// then reads the file back and checks the MAC, so that a silently corrupted write is
// caught before it replaces the archive. The ends of the file go to `image`. Whatever
// goes wrong, exceptions included, the file is not left behind. `like` (optional) names
// the file whose access rights the new file takes.
bool write_model_file(const std::string& path, const std::string* like, const FileMeta& meta, const Keys& keys,
                      const Weights& W, ImageEnds& image, std::string* err) {
    if (testhook::hit("save_create")) { *err = "injected fault: cannot create temporary file"; return false; }
    // Allocated before the file exists: a lack of memory must not leave a file behind.
    std::vector<uint8_t, WipingAllocator<uint8_t>> buf(IO_CHUNK);
    encode_header(meta, image.header);
    plat::OutFile f;
    if (!f.create(path, err, like)) return false;
    try {
        HmacKey::Stream wst = keys.file.stream();
        wst.update(image.header, HEADER_LEN);
        bool ok = f.write_all(image.header, HEADER_LEN);
        const uint8_t* p = reinterpret_cast<const uint8_t*>(W.data());
        const size_t total = W.bytes();
        size_t off = 0;
        while (ok && off < total) {
            const size_t n = total - off < IO_CHUNK ? total - off : IO_CHUNK;
            wst.update(p + off, n);
            ok = f.write_all(p + off, n);
            off += n;
            if (off >= total / 2) {
                if (testhook::hit("crash_mid_write")) plat::hard_exit(77);
                if (testhook::hit("save_write")) ok = false;
            }
        }
        wst.final(image.mac);
        ok = ok && f.write_all(image.mac, MAC_LEN);
        // the injected fault stands in for the system call: what is tested is the use of its result
        auto flushed = [&f]() { return !testhook::hit("flush_fail") && f.flush_to_disk(); };
        ok = ok && flushed();
        ok = f.close() && ok;
        if (!ok) {
            plat::remove_file(path);
            *err = "writing the temporary file failed (disk full or I/O error)";
            return false;
        }
        plat::InFile in;
        uint64_t size = 0;
        std::string open_err;
        bool back = in.open(path, &open_err) && in.size(&size) && size == uint64_t(HEADER_LEN) + W.bytes() + MAC_LEN;
        if (back) {
            HmacKey::Stream rst = keys.file.stream();
            uint8_t computed[MAC_LEN], stored[MAC_LEN];
            uint64_t left = size - MAC_LEN;
            while (back && left > 0) {
                const size_t n = left < IO_CHUNK ? size_t(left) : IO_CHUNK;
                back = in.read_exact(buf.data(), n);
                if (back && testhook::hit("readback_fail")) buf[n / 2] ^= 0x01;   // the medium returns something else
                if (back) rst.update(buf.data(), n);
                left -= n;
            }
            rst.final(computed);
            back = back && in.read_exact(stored, MAC_LEN);
            if (back && testhook::hit("readback_mac_fail")) stored[0] ^= 0x01;    // the medium returns another MAC
            back = back && ct_equal(image.mac, computed, MAC_LEN) && ct_equal(image.mac, stored, MAC_LEN);
        }
        in.close();                                   // before the removal: an open file cannot be deleted everywhere
        if (!back) {
            plat::remove_file(path);
            *err = "the temporary file does not read back as written";
            return false;
        }
        return true;
    } catch (...) {
        f.close();
        plat::remove_file(path);
        throw;
    }
}

// Reads the header and the trailing MAC of the file at `path` (nothing in between).
// NotAnImage: no regular file of at least header + MAC bytes is there. Unreadable: there
// may be one, but it could not be examined or read.
enum class ImageRead { Ok, NotAnImage, Unreadable };

ImageRead read_image_ends_once(const std::string& path, ImageEnds& image) {
    uint64_t size = 0;
    const plat::PathKind kind = plat::path_kind(path, &size);
    if (kind == plat::PathKind::Unknown) return ImageRead::Unreadable;
    if (kind != plat::PathKind::Regular || size < HEADER_LEN + MAC_LEN) return ImageRead::NotAnImage;
    plat::InFile in;
    if (!in.open(path, nullptr)) return ImageRead::Unreadable;      // no text: also used when memory is short
    if (!in.read_exact(image.header, HEADER_LEN) || !in.seek(size - MAC_LEN) || !in.read_exact(image.mac, MAC_LEN))
        return ImageRead::Unreadable;
    return ImageRead::Ok;
}

// A file that cannot be read for a moment (held by a scanner, a backup, a sync agent) is
// not a changed file: try again briefly before saying so.
ImageRead read_image_ends(const std::string& path, ImageEnds& image) {
    ImageRead r = ImageRead::Unreadable;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (attempt) plat::sleep_ms(100);
        r = read_image_ends_once(path, image);
        if (r != ImageRead::Unreadable) break;
    }
    return r;
}

// What is at path.tmp? Only the remains of an interrupted commit may be removed
// (FORMAT.md 8): an empty regular file, a regular file that begins like an archive and is
// shorter than its own header says, or a complete image of the next generation.
enum class TmpKind { Absent, Leftover, Foreign };

TmpKind classify_tmp(const std::string& tmp, uint64_t committed_generation) {
    uint64_t size = 0;
    const plat::PathKind kind = plat::path_kind(tmp, &size);
    if (kind == plat::PathKind::Absent) return TmpKind::Absent;
    if (kind != plat::PathKind::Regular) return TmpKind::Foreign;                      // a directory, a link, a device: never ours
    if (size == 0) return TmpKind::Leftover;                                           // died right after creating it
    plat::InFile in;
    std::string err;
    uint8_t h[HEADER_LEN];
    std::memset(h, 0, sizeof(h));
    if (!in.open(tmp, &err)) return TmpKind::Foreign;
    const size_t head = size < HEADER_LEN ? size_t(size) : HEADER_LEN;
    if (!in.read_exact(h, head)) return TmpKind::Foreign;
    if (std::memcmp(h, MAGIC, head < 8 ? head : 8) != 0) return TmpKind::Foreign;      // not one of ours
    if (size < HEADER_LEN) return TmpKind::Leftover;                                   // died while writing the header
    FileMeta m;
    if (!decode_header(h, m, &err)) return TmpKind::Foreign;
    const uint64_t full = uint64_t(HEADER_LEN) + shape_of(m.rho).weight_bytes() + MAC_LEN;
    if (size > full) return TmpKind::Foreign;                                          // longer than its header says: no commit writes that
    if (size < full) return TmpKind::Leftover;                                         // died while writing the weights
    return m.generation == committed_generation + 1 ? TmpKind::Leftover : TmpKind::Foreign;
}

// Removes the remains of an interrupted commit. False if something is still there.
bool discard_leftover(const std::string& tmp) {
    return plat::remove_file(tmp) || plat::path_kind(tmp, nullptr) == plat::PathKind::Absent;
}

class OverlayWriter : public CellWriter {
public:
    OverlayWriter(const Keys& keys, Overlay& ov) : keys_(keys), ov_(ov) {}
    void put(const SecBytes& addr, const uint8_t payload[PAYLOAD]) override {
        const Digest d = address_digest(keys_, addr.data(), addr.size());
        OverlayEntry e;
        e.erased = false;
        seal(keys_, d, payload, e.target);
        ov_[d] = e;
    }
    void erase(const SecBytes& addr) override {
        const Digest d = address_digest(keys_, addr.data(), addr.size());
        OverlayEntry e;
        e.erased = true;
        std::memset(e.target, 0, TARGET);
        ov_[d] = e;
    }
private:
    const Keys& keys_;
    Overlay& ov_;
};

Digest root_digest(const Keys& keys) {
    SecBytes a;
    addr_root(a);
    return address_digest(keys, a.data(), a.size());
}

void raw_read(const Weights& W, const Keys& keys, const Digest& d, uint8_t raw[TARGET]) {
    Features f;
    derive_features(keys, W.shape(), d, f);
    forward(W, f, raw);
}

bool digest_less(const Constraint& x, const Constraint& y) { return x.digest < y.digest; }

// Two training constraints at one address digest: a collision of the keyed hash.
bool has_duplicate_digest(const ConstraintList& sorted) {
    for (size_t i = 1; i < sorted.size(); ++i)
        if (sorted[i - 1].digest == sorted[i].digest) return true;
    return false;
}
const char* const COLLISION_TEXT = "two cells would share one address digest (a collision of the keyed hash)";

// Neither image is in place after a failed replace. Making one may need memory (the base class
// of some C++ libraries, libc++ among them, allocates even for an empty text), so commit() makes
// it before the replace; throwing a copy of it and reading its text need none.
class UnknownFileState : public ArchiveError {
public:
    UnknownFileState() : ArchiveError(std::string()) {}
    const char* what() const noexcept override { return "the archive file is in an unknown state after a failed replace"; }
};

bool cells_collide(ConstraintList& sorted) {
    if (testhook::hit("duplicate_digest") && !sorted.empty()) sorted.push_back(sorted.back());
    return has_duplicate_digest(sorted);
}

// Test only: gives one filler the content of a well-sealed cell, which chance would do once
// in 2^64 and which the verification must refuse.
void damage_filler(const Keys& keys, ConstraintList& fill) {
    if (!testhook::hit("filler_opens") || fill.empty()) return;
    const uint8_t payload[PAYLOAD] = {};
    seal(keys, fill.back().digest, payload, fill.back().target);
    fill.back().fresh = true;
}

// Adds a view's read count to a counter when the view goes out of scope.
struct ReadTally {
    uint64_t& total;
    const CellView& view;
    ~ReadTally() { total += view.reads(); }
};

void write_root(CellWriter& w, const Root& r) {
    SecBytes a;
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    encode_root(r, p);
    addr_root(a);
    w.put(a, p);
}

void write_entity_header(CellWriter& w, Bytes id, const EntityRef& e) {
    SecBytes a;
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    encode_entity_header(e, p);
    addr_entity_header(a, id);
    w.put(a, p);
}

void write_fact_header(CellWriter& w, Bytes id, Bytes attr, const FactRef& f) {
    SecBytes a;
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    encode_fact_header(f, p);
    addr_fact(a, id, attr);
    w.put(a, p);
}

bool valid_stage_limit(size_t n) { return n >= 1 && n <= MAX_STAGED_CELLS; }

// Opens the file at `path` and checks what needs no key: its header, and its size against the
// header (FORMAT.md 8). Both come from the one file that was opened: a commit of the session
// that holds the lock may give the name to another file between two looks at it. On success
// `in` stands at the first weight.
OpenStatus open_model_file(const std::string& path, plat::InFile& in, uint8_t header[HEADER_LEN], FileMeta& meta, std::string* err) {
    uint64_t size = 0;
    if (!in.open(path, err)) return OpenStatus::IoError;
    if (!in.size(&size)) { *err = "cannot read the size of the file"; return OpenStatus::IoError; }
    if (size < HEADER_LEN + MAC_LEN) { *err = "the file is too short to be an archive"; return OpenStatus::BadFormat; }
    if (!in.read_exact(header, HEADER_LEN)) { *err = "cannot read the header"; return OpenStatus::IoError; }
    if (!decode_header(header, meta, err)) return OpenStatus::BadFormat;
    if (size != uint64_t(HEADER_LEN) + shape_of(meta.rho).weight_bytes() + MAC_LEN) {
        *err = "the file size does not match its header (not an archive, or truncated or damaged)";
        return OpenStatus::BadFormat;
    }
    return OpenStatus::Ok;
}

} // namespace

// ---------------------------------------------------------------- create / open

Archive::~Archive() {
    secure_zero(salt_, sizeof(salt_));
    secure_zero(&image_, sizeof(image_));
}

std::string Archive::archive_id() const {
    static const char* hex = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 4; ++i) { s.push_back(hex[keys_.id[i] >> 4]); s.push_back(hex[keys_.id[i] & 15]); }
    return s;
}

// The first 8 of the 32 bytes of the file MAC: it commits to header, generation and every
// weight, and is public to anyone who holds the file. Pinning it detects rollback, forks
// and swaps.
std::string Archive::state_id() const {
    char s[17];
    state_id_hex(s);
    return s;
}

void Archive::state_id_hex(char out[17]) const noexcept {
    static const char* hex = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        out[2 * i] = hex[image_.mac[i] >> 4];
        out[2 * i + 1] = hex[image_.mac[i] & 15];
    }
    out[16] = 0;
}

std::unique_ptr<Archive> Archive::create(const std::string& path, const SecBytes& passphrase,
                                         const CreateParams& params, const Options& opts, std::string* err) {
    std::string dummy;
    if (!err) err = &dummy;
    if (params.kdf_logN < KDF_LOGN_MIN || params.kdf_logN > KDF_LOGN_MAX) { *err = "kdf_logN must be between 10 and 18"; return nullptr; }
    if (opts.rho_max < RHO_MIN || opts.rho_max > RHO_MAX) { *err = "rho_max must be between 1 and 15"; return nullptr; }
    if (!valid_stage_limit(opts.stage_limit)) { *err = "stage_limit must be between 1 and 2097152"; return nullptr; }
    if (reserved_suffix(path)) { *err = "archive names ending in .tmp or .lock are reserved"; return nullptr; }
    if (ambiguous_name(path)) { *err = AMBIGUOUS_TEXT; return nullptr; }
    if (!valid_passphrase(passphrase, err)) return nullptr;
    // Is the name free? False (with the reason) if anything is there or the path cannot be examined.
    auto name_is_free = [&]() {
        const plat::PathKind k = plat::path_kind(path, nullptr);
        if (k == plat::PathKind::Absent) return true;
        *err = k == plat::PathKind::Unknown ? "the path cannot be examined" : "the path already exists; refusing to overwrite it";
        return false;
    };

    try {
        // Looked at before anything is created next to it ...
        if (!name_is_free()) return nullptr;
        std::unique_ptr<Archive> a(new Archive());
        a->path_ = path;
        a->opts_ = opts;
        if (a->lock_.acquire(path + ".lock", err) != plat::LockResult::Acquired) return nullptr;
        // ... again now that no other session can be creating it, and a last time by the
        // operating system itself when the finished file takes its name.
        if (!name_is_free()) return nullptr;
        if (params.fixed_salt) std::memcpy(a->salt_, params.fixed_salt, 32);
        else if (!plat::os_random(a->salt_, sizeof(a->salt_))) { *err = "the operating system random generator failed"; return nullptr; }
        a->kdf_logN_ = params.kdf_logN;
        if (!derive_master(passphrase, a->salt_, a->kdf_logN_, a->master_)) { *err = "key derivation failed (not enough memory)"; return nullptr; }
        a->keys_.derive(a->master_.data(), 1);

        const Shape s = shape_of(RHO_MIN);
        EntityList empty;
        ConstraintList cons, fill;
        build_canonical(a->keys_, empty, cons);
        append_fillers(a->keys_, s, cons.size(), 0, fill);
        cons.insert(cons.end(), fill.begin(), fill.end());
        std::sort(cons.begin(), cons.end(), digest_less);
        if (cells_collide(cons)) { *err = COLLISION_TEXT; return nullptr; }
        Weights weights(s);
        if (!train(weights, a->keys_, cons, opts.threads).ok()) { *err = "training the empty archive failed"; return nullptr; }
        CellView v(weights, a->keys_, nullptr);
        traverse(v, nullptr, nullptr, true, opts.threads);

        const FileMeta meta = make_meta(a->keys_, s, 1, a->salt_, a->kdf_logN_);
        const std::string tmp = path + ".tmp";
        const TmpKind tk = classify_tmp(tmp, 0);
        if (tk == TmpKind::Foreign) {
            *err = "a file named " + shown(tmp) + " is in the way; it is not the remains of an interrupted commit";
            return nullptr;
        }
        if (tk == TmpKind::Leftover && !discard_leftover(tmp)) {
            *err = "the remains of an interrupted commit at " + shown(tmp) + " cannot be removed";
            return nullptr;
        }
        a->open_note_.reserve(96);                    // nothing may fail for lack of memory once the file has its name
        if (!write_model_file(tmp, nullptr, meta, a->keys_, weights, a->image_, err)) return nullptr;
        bool durable = true, created = false;
        try {
            created = plat::atomic_create(tmp, path, err, &durable);
        } catch (...) {                               // it can only throw before the rename: the temporary file is still ours
            plat::remove_file(tmp);
            throw;
        }
        if (!created) { plat::remove_file(tmp); return nullptr; }
        a->W_ = std::move(weights);
        a->generation_ = 1;
        a->unconfirmed_ = !durable;
        if (!durable) a->open_note_ = "durability not confirmed: the directory entry could not be flushed";
        return a;
    } catch (const ArchiveError& e) {
        *err = std::string("verification of the new archive failed: ") + e.what();
        return nullptr;
    } catch (const std::bad_alloc&) {
        *err = "not enough memory";
        return nullptr;
    }
}

std::unique_ptr<Archive> Archive::open(const std::string& path, const SecBytes& passphrase,
                                       const Options& opts, OpenStatus* status, std::string* err) {
    std::string dummy;
    OpenStatus st_dummy;
    if (!err) err = &dummy;
    if (!status) status = &st_dummy;
    *status = OpenStatus::BadFormat;
    if (opts.rho_max < RHO_MIN || opts.rho_max > RHO_MAX) { *err = "rho_max must be between 1 and 15"; return nullptr; }
    if (!valid_stage_limit(opts.stage_limit)) { *err = "stage_limit must be between 1 and 2097152"; return nullptr; }
    if (reserved_suffix(path)) { *err = "archive names ending in .tmp or .lock are reserved"; return nullptr; }
    if (ambiguous_name(path)) { *err = AMBIGUOUS_TEXT; return nullptr; }

    try {
        // What is at the path? A link is not followed: the lock and the temporary file are
        // named after the path, and a commit would replace the link, not the file behind it.
        switch (plat::path_kind(path, nullptr)) {
            case plat::PathKind::Regular:
                break;
            case plat::PathKind::Absent:
                *status = OpenStatus::NotFound;
                *err = "no such archive file";
                return nullptr;
            case plat::PathKind::Other:
                *status = OpenStatus::BadFormat;
                *err = "not a regular file (a symbolic link is not followed: give the path of the archive file itself)";
                return nullptr;
            case plat::PathKind::Unknown:
                *status = OpenStatus::IoError;
                *err = "the path cannot be examined";
                return nullptr;
        }
        // Is it an archive at all? Decided before anything is created next to it.
        {
            plat::InFile first_look;
            uint8_t header[HEADER_LEN];
            FileMeta meta;
            const OpenStatus seen = open_model_file(path, first_look, header, meta, err);
            if (seen != OpenStatus::Ok) { *status = seen; return nullptr; }
        }

        std::unique_ptr<Archive> a(new Archive());
        a->path_ = path;
        a->opts_ = opts;
        switch (a->lock_.acquire(path + ".lock", err, &path)) {
            case plat::LockResult::Acquired: break;
            case plat::LockResult::Busy:     *status = OpenStatus::Busy; return nullptr;
            case plat::LockResult::Foreign:  *status = OpenStatus::Blocked; return nullptr;
            case plat::LockResult::Error:    *status = OpenStatus::IoError; return nullptr;
        }

        // The reading that counts happens under the lock: the file may have been replaced
        // since the first look.
        plat::InFile in;
        ImageEnds image;
        FileMeta meta;
        const OpenStatus seen = open_model_file(path, in, image.header, meta, err);
        if (seen != OpenStatus::Ok) { *status = seen; return nullptr; }
        // Only now is any work spent on the passphrase.
        if (!derive_master(passphrase, meta.salt, meta.kdf_logN, a->master_)) {
            *status = OpenStatus::IoError;
            *err = "key derivation failed (not enough memory)";
            return nullptr;
        }
        a->keys_.derive(a->master_.data(), meta.epoch);
        if (!ct_equal(meta.kcv, a->keys_.kcv, 8)) {
            *status = OpenStatus::WrongPassphrase;
            *err = "wrong passphrase (or the salt / key-derivation fields of the header were altered)";
            return nullptr;
        }
        {
            Weights W(shape_of(meta.rho));
            HmacKey::Stream st = a->keys_.file.stream();
            st.update(image.header, HEADER_LEN);
            uint8_t* p = reinterpret_cast<uint8_t*>(W.data());
            const size_t total = W.bytes();
            size_t off = 0;
            while (off < total) {
                const size_t n = total - off < IO_CHUNK ? total - off : IO_CHUNK;
                if (!in.read_exact(p + off, n)) { *status = OpenStatus::IoError; *err = "cannot read the weights"; return nullptr; }
                st.update(p + off, n);
                off += n;
            }
            uint8_t computed[MAC_LEN];
            st.final(computed);
            if (!in.read_exact(image.mac, MAC_LEN)) { *status = OpenStatus::IoError; *err = "cannot read the authentication code"; return nullptr; }
            if (!ct_equal(computed, image.mac, MAC_LEN)) {
                *status = OpenStatus::Corrupt;
                *err = "the archive is corrupted or has been tampered with (authentication failed)";
                return nullptr;
            }
            for (size_t i = 0; i < W.count(); ++i) {
                if (W.data()[i] < -W_LIMIT) { *status = OpenStatus::Corrupt; *err = "a weight is out of range"; return nullptr; }
            }
            a->W_ = std::move(W);
            a->image_ = image;
        }
        in.close();
        std::memcpy(a->salt_, meta.salt, 32);
        a->kdf_logN_ = meta.kdf_logN;
        a->generation_ = meta.generation;
        try {
            CellView v(a->W_, a->keys_, nullptr);
            read_root(v);
        } catch (const ArchiveError& e) {
            *status = OpenStatus::Corrupt;
            *err = std::string("the archive is authentic but unusable: ") + e.what();
            return nullptr;
        }
        // The archive is authentic. A temporary file next to it can only be the remains of a
        // commit that never reached its rename: the archive is the previous state.
        const std::string tmp = path + ".tmp";
        const TmpKind tk = classify_tmp(tmp, a->generation_);
        if (tk == TmpKind::Foreign) {
            *status = OpenStatus::Blocked;
            *err = "a file named " + shown(tmp) + " exists and is not the remains of an interrupted commit; move it away first";
            return nullptr;
        }
        if (tk == TmpKind::Leftover) {
            if (!discard_leftover(tmp)) {
                *status = OpenStatus::Blocked;
                *err = "the remains of an interrupted commit at " + shown(tmp) + " cannot be removed; remove that file and open again";
                return nullptr;
            }
            a->open_note_ = "an interrupted commit was found and discarded; the archive is at its last committed state";
        }
        *status = OpenStatus::Ok;
        return a;
    } catch (const std::bad_alloc&) {
        *status = OpenStatus::IoError;
        *err = "not enough memory";
        return nullptr;
    }
}

// ---------------------------------------------------------------- reads

namespace {
// "No such attribute" must not be the echo of a damaged fact header: the entity's own
// attribute directory has the last word. Costs one directory record per attribute of the entity.
void confirm_no_fact(CellView& v, Bytes id, const EntityRef& e, Bytes attr) {
    SecBytes name;
    for (uint32_t j = 0; j < e.n_attrs; ++j) {
        read_record(v, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, name, true);
        if (Bytes(name).equals(attr)) throw ArchiveError("an attribute is listed for its entity but its fact header cannot be read");
    }
}
} // namespace

void Archive::require_usable() {
    if (failed_) throw ArchiveError("the archive is in a failed state; close and reopen it");
}

// Runs a read against the committed model. After any inconsistency (ArchiveError) the
// archive enters the failed state and gives no further answers.
template <class F>
auto Archive::read_guard(F&& f) -> decltype(f(std::declval<CellView&>())) {
    require_usable();
    CellView v(W_, keys_, nullptr);
    ReadTally tally{reads_, v};
    try {
        return f(v);
    } catch (const ArchiveError&) {
        failed_ = true;
        throw;
    }
}

Root Archive::root() {
    return read_guard([](CellView& v) { return read_root(v); });
}

bool Archive::entity_exists(Bytes id, EntityRef* ref) {
    return read_guard([&](CellView& v) {
        const Root r = read_root(v);
        EntityRef e;
        const bool ok = find_entity(v, r, id, &e);
        if (ok && ref) *ref = e;
        return ok;
    });
}

GetResult Archive::get(Bytes id, Bytes attr, Value* out) {
    return read_guard([&](CellView& v) {
        const Root r = read_root(v);
        EntityRef e;
        FactRef f;
        if (!find_entity(v, r, id, &e)) return GetResult::NoEntity;
        if (!find_fact(v, id, e, attr, &f)) {
            confirm_no_fact(v, id, e, attr);
            return GetResult::NoAttribute;
        }
        read_value(v, id, attr, f, out);
        return GetResult::Found;
    });
}

bool Archive::get_all(Bytes id, FactList* out) {
    out->clear();
    return read_guard([&](CellView& v) {
        const Root r = read_root(v);
        EntityRef e;
        if (!find_entity(v, r, id, &e)) return false;
        SecBytes name;
        for (uint32_t j = 0; j < e.n_attrs; ++j) {
            read_record(v, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, name, true);
            FactRef f;
            if (!find_fact(v, id, e, name, &f) || f.slot != j)
                throw ArchiveError("an attribute directory slot has no matching fact");
            out->emplace_back();
            out->back().attr = name;
            read_value(v, id, name, f, &out->back().value);
        }
        return true;
    });
}

void Archive::for_each_entity(const std::function<void(const SecBytes&, const EntityRef&)>& fn) {
    read_guard([&](CellView& v) {
        const Root r = read_root(v);
        SecBytes id;
        for (uint32_t i = 0; i < r.n_entities; ++i) {
            read_record(v, [i](SecBytes& x, uint16_t c) { addr_entity_slot(x, i, c); }, id, true);
            EntityRef e;
            if (!find_entity(v, r, id, &e) || e.slot != i)
                throw ArchiveError("an entity directory slot has no matching header");
            fn(id, e);
        }
    });
}

void Archive::list_entities(NameList* out) {
    out->clear();
    for_each_entity([out](const SecBytes& id, const EntityRef&) { out->push_back(id); });
}

bool Archive::lookup(Bytes id, const EntityRef& ref, Bytes attr, Value* out) {
    return read_guard([&](CellView& v) {
        FactRef f;
        if (!find_fact(v, id, ref, attr, &f)) {
            confirm_no_fact(v, id, ref, attr);
            return false;
        }
        read_value(v, id, attr, f, out);
        return true;
    });
}

void Archive::reauthenticate() {
    read_guard([&](CellView&) {
        HmacKey::Stream st = keys_.file.stream();
        st.update(image_.header, HEADER_LEN);
        st.update(W_.data(), W_.bytes());
        uint8_t mac[MAC_LEN];
        st.final(mac);
        if (!ct_equal(mac, image_.mac, MAC_LEN))
            throw ArchiveError("the model in memory no longer matches the authenticated file image");
    });
}

Root Archive::verify(uint64_t* reads) {
    reauthenticate();
    return read_guard([&](CellView& v) {
        const Root r = traverse(v, nullptr, nullptr, true, opts_.threads);
        if (reads) *reads = v.reads();
        return r;
    });
}

// ---------------------------------------------------------------- staging

void Archive::rollback() {
    overlay_.clear();              // the allocator overwrites the staged cells
    staged_ops_ = 0;
}

// The staged state may hold at most stage_limit cell changes. Every mutation asks for the
// room it needs before it writes its first cell, so the bound is never exceeded.
bool Archive::room_for(uint64_t cells, StageResult& res) const {
    if (uint64_t(overlay_.size()) + cells <= uint64_t(opts_.stage_limit)) return true;
    res.code = StageCode::Limit;
    res.detail = "the transaction would hold more than " + std::to_string(opts_.stage_limit) +
                 " cell changes; commit what is staged and continue";
    return false;
}

// Staging reads go through the overlay, so statements inside one transaction see each
// other's effects. Every lambda below reads all it needs before it writes anything, so a
// result other than Ok leaves the staged state untouched. An ArchiveError here means the
// committed structure itself is inconsistent.
template <class F>
StageResult Archive::stage_guard(F&& f) {
    require_usable();
    StageResult res;
    CellView v(W_, keys_, &overlay_);
    ReadTally tally{reads_, v};
    OverlayWriter w(keys_, overlay_);
    try {
        f(v, w, res);
    } catch (const ArchiveError&) {
        failed_ = true;
        throw;
    } catch (...) {
        // A mutation writes several cells. If it stops between two of them (for lack of
        // memory) the staged state would hold half of it: discard the whole transaction.
        rollback();
        throw;
    }
    if (res.code == StageCode::Ok) ++staged_ops_;
    return res;
}

StageResult Archive::stage_create(Bytes id) {
    return stage_guard([&](CellView& v, CellWriter& w, StageResult& res) {
        if (!valid_name(id, &res.detail)) { res.code = StageCode::Invalid; return; }
        Root r = read_root(v);
        EntityRef e;
        if (find_entity(v, r, id, &e)) { res.code = StageCode::Exists; return; }
        if (r.n_entities == UINT32_MAX) { res.code = StageCode::Limit; res.detail = "too many entities"; return; }
        if (!room_for(uint64_t(record_chunks(id.n)) + 2, res)) return;      // directory record, header, root
        const uint32_t slot = r.n_entities;
        put_record(w, [slot](SecBytes& x, uint16_t c) { addr_entity_slot(x, slot, c); }, id);
        e.slot = slot;
        e.n_attrs = 0;
        write_entity_header(w, id, e);
        r.n_entities += 1;
        write_root(w, r);
        res.entity_created = true;
    });
}

StageResult Archive::stage_set(Bytes id, Bytes attr, const Value& value, WriteMode mode) {
    return stage_guard([&](CellView& v, CellWriter& w, StageResult& res) {
        if (!valid_name(id, &res.detail) || !valid_name(attr, &res.detail) || !valid_value(value, &res.detail)) {
            res.code = StageCode::Invalid;
            return;
        }
        Root r = read_root(v);
        EntityRef e;
        const bool have_entity = find_entity(v, r, id, &e);
        FactRef f;
        const bool have_fact = have_entity && find_fact(v, id, e, attr, &f);

        if (!have_entity && mode == WriteMode::UpdateOnly) { res.code = StageCode::NoEntity; return; }
        // Absence is the directory's word, not one cell's: also before SET or INSERT add the name
        // (one directory record per attribute the entity already has).
        if (have_entity && !have_fact) confirm_no_fact(v, id, e, attr);
        if (!have_fact && mode == WriteMode::UpdateOnly) { res.code = StageCode::NoAttribute; return; }
        if (have_fact && mode == WriteMode::InsertOnly) { res.code = StageCode::Exists; return; }

        if (have_fact) {
            Value old;
            read_value(v, id, attr, f, &old);
            if (old.same(value)) { res.code = StageCode::Unchanged; return; }
            const uint32_t old_chunks = old.type == T_STR ? value_chunks(old.s.size()) : 0;
            const uint32_t new_chunks = value.type == T_STR ? value_chunks(value.s.size()) : 0;
            if (!room_for(1 + uint64_t(std::max(old_chunks, new_chunks)), res)) return;      // fact header, value chunks
            put_fact(w, id, attr, f.slot, value);
            SecBytes a;
            for (uint32_t c = new_chunks; c < old_chunks; ++c) {
                addr_value(a, id, attr, uint16_t(c));
                w.erase(a);
            }
            res.replaced = true;
            return;
        }

        if (!have_entity && r.n_entities == UINT32_MAX) { res.code = StageCode::Limit; res.detail = "too many entities"; return; }
        if (have_entity && e.n_attrs == UINT32_MAX) {
            res.code = StageCode::Limit;
            res.detail = "too many attributes for one entity";
            return;
        }
        {
            uint64_t need = fact_cells(attr.n, value) + 1;                           // slot record, fact header, value chunks; entity header
            if (!have_entity) need += uint64_t(record_chunks(id.n)) + 1;             // directory record; root
            if (!room_for(need, res)) return;
        }
        if (!have_entity) {
            const uint32_t slot = r.n_entities;
            put_record(w, [slot](SecBytes& x, uint16_t c) { addr_entity_slot(x, slot, c); }, id);
            e.slot = slot;
            e.n_attrs = 0;
            r.n_entities += 1;
            write_root(w, r);
            res.entity_created = true;
        }
        const uint32_t j = e.n_attrs;
        put_record(w, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, attr);
        put_fact(w, id, attr, j, value);
        e.n_attrs += 1;
        write_entity_header(w, id, e);
    });
}

StageResult Archive::stage_delete(Bytes id, Bytes attr) {
    return stage_guard([&](CellView& v, CellWriter& w, StageResult& res) {
        if (!valid_name(id, &res.detail) || !valid_name(attr, &res.detail)) { res.code = StageCode::Invalid; return; }
        const Root r = read_root(v);
        EntityRef e;
        if (!find_entity(v, r, id, &e)) { res.code = StageCode::NoEntity; return; }
        FactRef f;
        if (!find_fact(v, id, e, attr, &f)) {
            confirm_no_fact(v, id, e, attr);              // absence is the directory's word, not one cell's
            res.code = StageCode::NoAttribute;
            return;
        }

        const uint32_t j = f.slot, last = e.n_attrs - 1;
        SecBytes last_name;
        FactRef last_fact;
        if (j != last) {
            read_record(v, [&id, last](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, last, c); }, last_name, true);
            if (!find_fact(v, id, e, last_name, &last_fact) || last_fact.slot != last)
                throw ArchiveError("an attribute directory slot has no matching fact");
        }

        {
            uint64_t need = 2 + uint64_t(f.type == T_STR ? value_chunks(f.len) : 0) + record_chunks(attr.n);   // fact and entity header, value, slot record
            if (j != last) need += 2 * uint64_t(record_chunks(last_name.size())) + 1;                          // the moved record twice, its fact header
            if (!room_for(need, res)) return;
        }
        erase_fact(w, id, attr, f);
        erase_record(w, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, attr.n);
        if (j != last) {
            // the last attribute moves into the freed slot
            erase_record(w, [&id, last](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, last, c); }, last_name.size());
            put_record(w, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, last_name);
            last_fact.slot = j;                          // all else, the inline part included, stays
            write_fact_header(w, id, last_name, last_fact);
        }
        e.n_attrs -= 1;
        write_entity_header(w, id, e);
    });
}

StageResult Archive::stage_drop(Bytes id) {
    return stage_guard([&](CellView& v, CellWriter& w, StageResult& res) {
        if (!valid_name(id, &res.detail)) { res.code = StageCode::Invalid; return; }
        Root r = read_root(v);
        EntityRef e;
        if (!find_entity(v, r, id, &e)) { res.code = StageCode::NoEntity; return; }

        NameList names;
        std::vector<FactRef, SecureAllocator<FactRef>> facts;
        SecBytes name;
        for (uint32_t j = 0; j < e.n_attrs; ++j) {
            read_record(v, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, name, true);
            FactRef f;
            if (!find_fact(v, id, e, name, &f) || f.slot != j)
                throw ArchiveError("an attribute directory slot has no matching fact");
            names.push_back(name);
            facts.push_back(f);
        }
        const uint32_t i = e.slot, last = r.n_entities - 1;
        SecBytes last_id;
        EntityRef le;
        if (i != last) {
            read_record(v, [last](SecBytes& x, uint16_t c) { addr_entity_slot(x, last, c); }, last_id, true);
            if (!find_entity(v, r, last_id, &le) || le.slot != last)
                throw ArchiveError("an entity directory slot has no matching header");
        }

        {
            uint64_t need = 2 + uint64_t(record_chunks(id.n));                       // entity header, root; directory record
            for (uint32_t j = 0; j < e.n_attrs; ++j)
                need += 1 + uint64_t(facts[j].type == T_STR ? value_chunks(facts[j].len) : 0) + record_chunks(names[j].size());
            if (i != last) need += 2 * uint64_t(record_chunks(last_id.size())) + 1;  // the moved record twice, its header
            if (!room_for(need, res)) return;
        }
        for (uint32_t j = 0; j < e.n_attrs; ++j) {
            const Bytes nb(names[j]);
            erase_fact(w, id, nb, facts[j]);
            erase_record(w, [&id, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, j, c); }, nb.n);
        }
        SecBytes a;
        addr_entity_header(a, id);
        w.erase(a);
        erase_record(w, [i](SecBytes& x, uint16_t c) { addr_entity_slot(x, i, c); }, id.n);
        if (i != last) {
            // the last entity moves into the freed directory slot
            erase_record(w, [last](SecBytes& x, uint16_t c) { addr_entity_slot(x, last, c); }, last_id.size());
            put_record(w, [i](SecBytes& x, uint16_t c) { addr_entity_slot(x, i, c); }, last_id);
            le.slot = i;
            write_entity_header(w, last_id, le);
        }
        r.n_entities -= 1;
        write_root(w, r);
    });
}

// ---------------------------------------------------------------- the steps of a commit (FORMAT.md 7)
//
// Archive::commit_impl() is the whole sequence and decides the outcome; these are its longer
// steps. None of them changes the archive object, and only replace_file() touches the file at
// its path. Where a function takes `why`, false means that the commit is refused for that reason.

namespace {

using DigestList = std::vector<Digest, WipingAllocator<Digest>>;

// What a commit starts from. It belongs to the archive and stays as it is until the commit point.
struct CommitBase {
    const Weights& weights;            // the committed model
    const Keys& keys;                  // of the committed epoch
    const Overlay& staged;             // the changes to be acquired
    const Options& opts;
};

// What the archive is to hold after the commit, and what tells it from the committed content.
struct IntendedContent {
    ConstraintList live;               // every cell it is to hold, sorted by digest
    Root root;                         // its root; n_cells is live.size()
    DigestList removed;                // committed cells that are no longer live
    Root committed_root;               // the root as it is before the commit
};

// A model that may become the committed one, with the patterns it is trained on.
struct Candidate {
    const Keys* keys;                  // it is trained and verified under these; owned by the caller
    Weights weights;
    ConstraintList overwriting;        // what takes the place of removed cells
    ConstraintList fillers;
    ConstraintList patterns;           // both, and the live cells, sorted by digest
};

// Is the file at the archive's path still the image that this session knows? A file that
// merely cannot be read at the moment proves nothing either way.
enum class FileState { Ours, Changed, Unreadable };

FileState file_state(const std::string& path, const ImageEnds& ours) {
    ImageEnds found;
    const ImageRead r = read_image_ends(path, found);
    if (r == ImageRead::Unreadable) return FileState::Unreadable;
    return r == ImageRead::Ok && found.same(ours) ? FileState::Ours : FileState::Changed;
}

// What REKEY puts in the place of the archive's own.
struct NewSecret {
    SecBytes master;
    uint8_t salt[32];
    uint32_t kdf_logN = 0;
};

bool make_secret(const SecBytes& passphrase, uint32_t kdf_logN, NewSecret& secret, std::string* why) {
    if (!valid_passphrase(passphrase, why)) return false;
    if (kdf_logN < KDF_LOGN_MIN || kdf_logN > KDF_LOGN_MAX) { *why = "kdf_logN must be between 10 and 18"; return false; }
    if (!plat::os_random(secret.salt, sizeof(secret.salt))) { *why = "the operating system random generator failed"; return false; }
    secret.kdf_logN = kdf_logN;
    if (!derive_master(passphrase, secret.salt, kdf_logN, secret.master)) { *why = "key derivation failed (not enough memory)"; return false; }
    return true;
}

// Step 1: the live cells, read through the staged changes, and the committed cells that are no
// longer among them (there are none unless something was erased).
void collect_content(const CommitBase& base, IntendedContent& content, uint64_t& reads) {
    CellView staged_view(base.weights, base.keys, &base.staged);
    content.root.n_entities = traverse(staged_view, &content.live, nullptr, false, base.opts.threads).n_entities;
    content.root.n_cells = content.live.size();
    reads += staged_view.reads();

    bool erased = false;
    for (const auto& kv : base.staged) erased = erased || kv.second.erased;
    ConstraintList committed;
    CellView committed_view(base.weights, base.keys, nullptr);
    content.committed_root = erased ? traverse(committed_view, &committed, nullptr, true, base.opts.threads) : read_root(committed_view);
    reads += committed_view.reads();

    const ConstraintList& live = content.live;
    size_t next = 0;                   // both lists are sorted
    for (const Constraint& c : committed) {
        while (next < live.size() && live[next].digest < c.digest) ++next;
        if (next == live.size() || live[next].digest != c.digest) content.removed.push_back(c.digest);
    }
}

// Seals the root with its present counts into its place among the live cells.
void seal_root(const Keys& keys, IntendedContent& content) {
    const Digest digest = root_digest(keys);
    const ConstraintList::iterator cell = std::lower_bound(
        content.live.begin(), content.live.end(), digest, [](const Constraint& c, const Digest& d) { return c.digest < d; });
    if (cell == content.live.end() || cell->digest != digest) throw std::logic_error("root cell missing from the live set");
    uint8_t payload[PAYLOAD];
    WipeOnExit wipe(payload, sizeof(payload));
    encode_root(content.root, payload);
    seal(keys, digest, payload, cell->target);
    cell->fresh = true;
}

// Step 2: would the commit change anything? The root must have been sealed.
bool differs_from_committed(const CommitBase& base, const IntendedContent& content) {
    if (!content.removed.empty()) return true;
    for (const Constraint& c : content.live) {
        if (!c.fresh) continue;
        uint8_t stored[TARGET];
        raw_read(base.weights, base.keys, c.digest, stored);
        if (std::memcmp(stored, c.target, TARGET) != 0) return true;
    }
    return false;
}

// Step 3, as far as it depends on the numbers. n_scrubbed: overwritten cells since the last
// rebuild, those of this commit included.
bool must_rebuild(const Shape& shape, const IntendedContent& content, uint64_t n_scrubbed) {
    const uint64_t live = content.live.size();
    if (live > shape.capacity()) return true;
    if (n_scrubbed > live / 2 + 64 || n_scrubbed > UINT32_MAX) return true;
    // Every pattern is an equation for the weights: close to one per row they cannot all be
    // met, and well before that training becomes slow.
    return live + content.removed.size() + filler_count(shape, live) > shape.rows() / 8 * 5;
}

// The pattern that takes the place of a removed cell: key-derived, and never a valid cell.
Constraint overwriting_pattern(const CommitBase& base, const Digest& digest) {
    Constraint c;
    c.digest = digest;
    uint8_t payload[PAYLOAD];
    WipeOnExit wipe(payload, sizeof(payload));
    base.keys.scrub.mac(digest.b, 32, c.target);
    if (open_cell(base.keys, digest, c.target, payload)) c.target[31] ^= 1;
    if (testhook::hit("keep_removed_cell")) raw_read(base.weights, base.keys, digest, c.target);   // test only: the removed cell is trained back in
    c.fresh = true;
    return c;
}

// Puts together everything the candidate has to store.
bool gather_patterns(const ConstraintList& live, Candidate& candidate, std::string* why) {
    damage_filler(*candidate.keys, candidate.fillers);
    ConstraintList& all = candidate.patterns;
    all = live;
    all.insert(all.end(), candidate.overwriting.begin(), candidate.overwriting.end());
    all.insert(all.end(), candidate.fillers.begin(), candidate.fillers.end());
    std::sort(all.begin(), all.end(), digest_less);
    if (cells_collide(all)) { *why = COLLISION_TEXT; return false; }
    return true;
}

// Trains the candidate's weights on its patterns. False if that did not converge.
bool train_candidate(Candidate& candidate, unsigned threads, bool injected_failure, CommitReport& report) {
    const TrainResult result = injected_failure ? TrainResult() : train(candidate.weights, *candidate.keys, candidate.patterns, threads);
    report.epochs = result.epochs;
    report.updates = result.updates;
    return result.ok();
}

enum class Training { NotTried, Done, NotConverged, Refused };

// Step 4, incremental: from the committed weights, under the same keys. The root must have been sealed.
Training train_incremental(const CommitBase& base, const IntendedContent& content, Candidate& candidate, CommitReport& report,
                           std::string* why) {
    const Shape& shape = base.weights.shape();
    for (const Digest& d : content.removed) candidate.overwriting.push_back(overwriting_pattern(base, d));
    // fillers that the committed weights already hold need no re-examination
    append_fillers(base.keys, shape, content.root.n_cells, filler_count(shape, content.committed_root.n_cells), candidate.fillers);
    if (!gather_patterns(content.live, candidate, why)) return Training::Refused;
    candidate.weights = base.weights;
    const bool injected_failure = testhook::hit("train_fail_incremental") || testhook::hit("train_fail");
    return train_candidate(candidate, base.opts.threads, injected_failure, report) ? Training::Done : Training::NotConverged;
}

// Step 4, rebuild: the same logical content in the canonical layout, under other keys. No cell
// of the committed model is left to be overwritten.
void lay_out_canonically(const CommitBase& base, const Keys& keys, IntendedContent& content, uint64_t& reads) {
    EntityList logical;
    CellView staged_view(base.weights, base.keys, &base.staged);
    traverse(staged_view, nullptr, &logical, false, base.opts.threads);
    reads += staged_view.reads();
    build_canonical(keys, logical, content.live, base.opts.threads);
    content.removed.clear();
    content.root.n_scrubbed = 0;
    content.root.n_cells = content.live.size();
}

// Step 4, rebuild: from zero weights, at the smallest size that holds the cells and is not
// below smallest_rho; one size up as long as training does not converge.
bool train_from_zero(const ConstraintList& live, const Options& opts, uint32_t smallest_rho, Candidate& candidate, CommitReport& report,
                     std::string* why) {
    uint32_t rho = 0;
    if (!fit_rho(ARCHIVE_K, live.size(), opts.rho_max, &rho)) {
        *why = "capacity exhausted: " + std::to_string(live.size()) + " cells needed, at most " +
               std::to_string(shape_of(opts.rho_max).capacity()) + " allowed";
        return false;
    }
    if (rho < smallest_rho) rho = smallest_rho;
    for (bool first = true;; first = false) {
        const Shape shape = shape_of(rho);
        candidate.fillers.clear();
        append_fillers(*candidate.keys, shape, live.size(), 0, candidate.fillers);
        if (!gather_patterns(live, candidate, why)) return false;
        candidate.weights = Weights(shape);
        if (train_candidate(candidate, opts.threads, first && testhook::hit("train_fail_first_size"), report)) return true;
        if (rho >= opts.rho_max) { *why = "training did not converge at the largest allowed network size"; return false; }
        ++rho;
    }
}

// Test only: damage that step 5 must catch by itself.
void damage_candidate(Candidate& candidate, ConstraintList& live) {
    if (testhook::hit("corrupt_candidate")) {           // one stored byte of one live cell is wrong
        Features f;
        derive_features(*candidate.keys, candidate.weights.shape(), live.front().digest, f);
        int16_t& w = candidate.weights.data()[size_t(f.row[0] & 0x7fffffffu) * N_OUT];
        // moves the sum by 32 bands, away from the end at which reading clamps
        const bool raise = (live.front().target[0] < 128) != ((f.row[0] >> 31) != 0);
        w = int16_t(w + (raise ? 4096 : -4096));
    }
    if (testhook::hit("corrupt_intent")) live.back().target[0] ^= 1;   // the candidate holds something other than what was meant
}

// Reads back patterns that are not cells: they must be stored as intended and must not open.
struct PatternCheck { bool stored, opens; };

PatternCheck check_patterns(const Candidate& candidate, const ConstraintList& patterns, unsigned threads) {
    std::atomic<bool> stored(true), opens(false);
    parallel_ranges(patterns.size(), 64, threads_for(threads, patterns.size(), 512), [&](unsigned, uint64_t lo, uint64_t hi) {
        uint8_t raw[TARGET], payload[PAYLOAD];
        WipeOnExit wipe(payload, sizeof(payload));
        for (size_t i = size_t(lo); i < size_t(hi); ++i) {
            const Constraint& c = patterns[i];
            raw_read(candidate.weights, *candidate.keys, c.digest, raw);
            if (std::memcmp(raw, c.target, TARGET) != 0) stored.store(false, std::memory_order_relaxed);
            if (open_cell(*candidate.keys, c.digest, raw, payload)) opens.store(true, std::memory_order_relaxed);
        }
    });
    return {stored.load(), opens.load()};
}

const char* const NOT_READ_BACK_TEXT = "verification failed: a cell does not read back";

// Live cells: the traversal reads every one of them from the candidate, and what it read is
// compared bit for bit with what was meant to be stored. Reading them all once more on their
// own would repeat exactly this comparison.
bool check_live_cells(const Candidate& candidate, const ConstraintList& live, unsigned threads, uint64_t& reads, std::string* why) {
    try {
        ConstraintList seen;
        CellView view(candidate.weights, *candidate.keys, nullptr);
        traverse(view, &seen, nullptr, true, threads);
        reads += view.reads();
        const bool same = std::equal(seen.begin(), seen.end(), live.begin(), live.end(), [](const Constraint& x, const Constraint& y) {
            return x.digest == y.digest && std::memcmp(x.target, y.target, TARGET) == 0;
        });
        if (same) return true;
        *why = "verification failed: the stored structure differs from the intended one";
    } catch (const ArchiveError& e) {
        // the candidate is unusable; the committed archive is not in question
        *why = std::string("verification failed: ") + e.what();
    }
    // Name the plainest cause there is: a cell that is not stored as it was trained.
    for (const Constraint& c : candidate.patterns) {
        uint8_t raw[TARGET];
        raw_read(candidate.weights, *candidate.keys, c.digest, raw);
        if (std::memcmp(raw, c.target, TARGET) != 0) { *why = NOT_READ_BACK_TEXT; break; }
    }
    return false;
}

// Step 5: with the ordinary read path.
bool verify_candidate(const Candidate& candidate, const ConstraintList& live, unsigned threads, uint64_t& reads, std::string* why) {
    if (testhook::hit("verify_fail")) { *why = "injected fault: verification failed"; return false; }
    const PatternCheck overwriting = check_patterns(candidate, candidate.overwriting, threads);
    const PatternCheck fillers = check_patterns(candidate, candidate.fillers, threads);
    reads += candidate.overwriting.size() + candidate.fillers.size();
    if (!overwriting.stored || !fillers.stored) { *why = NOT_READ_BACK_TEXT; return false; }
    if (!check_live_cells(candidate, live, threads, reads, why)) return false;
    if (overwriting.opens) { *why = "verification failed: a removed cell still opens"; return false; }
    if (fillers.opens) { *why = "verification failed: a filler opens as a cell"; return false; }
    return true;
}

// Step 6: the candidate as a complete, flushed and re-read file at `tmp`; its ends go to `image`.
bool save_candidate(const std::string& tmp, const std::string& path, const FileMeta& meta, const Candidate& candidate, ImageEnds& image,
                    std::string* why) {
    const TmpKind kind = classify_tmp(tmp, meta.generation - 1);
    if (kind == TmpKind::Foreign) { *why = "saving failed: a foreign file named " + shown(tmp) + " is in the way"; return false; }
    if (kind == TmpKind::Leftover && !discard_leftover(tmp)) {
        *why = "saving failed: the stale temporary file " + shown(tmp) + " cannot be removed";
        return false;
    }
    std::string err;
    if (write_model_file(tmp, &path, meta, *candidate.keys, candidate.weights, image, &err)) return true;
    *why = "saving failed: " + err;
    return false;
}

// Step 8: the replace call, or the fault injected in its place. What it returns is what the
// call reported; a failure is not yet the outcome.
bool replace_file(const std::string& tmp, const std::string& path, std::string* err, bool* durable) {
    if (testhook::hit("rename_fail")) { *err = "injected fault: cannot replace the archive file"; return false; }
    if (testhook::hit("replace_loses_file")) {           // the call fails and leaves neither image at the path
        *err = "injected fault: the replace call failed half way";
        const std::string moved = path + ".moved";
        std::rename(path.c_str(), moved.c_str());
        return false;
    }
    if (!plat::atomic_replace(tmp, path, err, durable)) return false;
    if (testhook::hit("replace_reports_failure")) { *err = "injected fault: the replace call reported an error"; return false; }
    if (testhook::hit("dirsync_fail")) *durable = false;
    return true;
}

// Step 8: which image is at the path? Used after the commit point: it builds no text and no
// table, so that it does not depend on memory being left (the exception is a path too long for
// the buffer of the conversion that Windows needs: platform.cpp).
enum class InPlace { Old, New, Neither };

InPlace image_in_place(const std::string& path, const ImageEnds& old_image, const ImageEnds& new_image) {
    ImageEnds found;
    if (read_image_ends(path, found) != ImageRead::Ok) return InPlace::Neither;
    if (found.same(new_image)) return InPlace::New;
    return found.same(old_image) ? InPlace::Old : InPlace::Neither;
}

} // namespace

// ---------------------------------------------------------------- commit

CommitReport Archive::commit() { return commit_impl(false, nullptr, 0); }

CommitReport Archive::vacuum() { return commit_impl(true, nullptr, 0); }

CommitReport Archive::rekey(const SecBytes& new_passphrase, uint32_t kdf_logN) {
    return commit_impl(true, &new_passphrase, kdf_logN);
}

// The numbered steps are those of FORMAT.md 7.
CommitReport Archive::commit_impl(bool force_rebuild, const SecBytes* new_passphrase, uint32_t new_logN) {
    CommitReport report;
    const double started = plat::now_seconds();
    report.generation = generation_;
    report.rho = W_.shape().rho;

    auto reject = [&](const std::string& why) {
        report.kind = CommitReport::Rejected;
        report.reason = why;
        rollback();
        report.t_total = plat::now_seconds() - started;
        last_ = report;
        return report;
    };
    // The file at the path is not known to be the image of this session. If it is another one,
    // the session describes a superseded archive: refuse, and give no further answers.
    auto reject_file = [&](FileState state) {
        if (state == FileState::Unreadable) return reject("the archive file could not be read to check it; nothing was written");
        failed_ = true;
        report.session_ended = true;
        return reject("the archive file changed on disk since this session read it; reopen it");
    };

    require_usable();

    // ---- 0. the file must still be the image this session authenticated or last wrote ----
    if (const FileState state = file_state(path_, image_); state != FileState::Ours) return reject_file(state);
    if (overlay_.empty() && !force_rebuild) {
        report.kind = CommitReport::NoChange;
        rollback();
        return report;
    }

    const bool rekeying = new_passphrase != nullptr;
    NewSecret secret;
    if (rekeying) {
        std::string why;
        if (!make_secret(*new_passphrase, new_logN, secret, &why)) return reject(why);
    }

    const CommitBase base{W_, keys_, overlay_, opts_};
    // Keys of the new epoch, used only by a rebuild; page-locked like the archive's own.
    std::vector<Keys, SecureAllocator<Keys>> rebuild_keys;
    IntendedContent content;
    Candidate candidate{&keys_, {}, {}, {}, {}};
    uint64_t reads = 0;
    // True from the moment the replace is attempted until the old image has been seen in place:
    // meanwhile "the archive is unchanged" may not be answered.
    bool outcome_open = false;
    std::string tmp;                 // the temporary file, once it has been written
    bool tmp_written = false;

    try {
        std::string why;

        // ---- 1. the intended live set ----
        collect_content(base, content, reads);

        // ---- 2. is there anything to do? ----
        if (!force_rebuild) {
            content.root.n_scrubbed = content.committed_root.n_scrubbed;
            seal_root(keys_, content);
            if (!differs_from_committed(base, content)) {
                report.kind = CommitReport::NoChange;
                report.cells = content.root.n_cells;
                rollback();
                report.t_total = plat::now_seconds() - started;
                return report;
            }
        }
        // A commit replaces the file by renaming, which the directory permits even when the
        // file itself is marked read-only: respect the mark.
        if (!plat::writable(path_)) return reject("the archive file is read-only for this process; nothing was written");

        // ---- 3. mode ----
        const uint64_t n_scrubbed = uint64_t(content.committed_root.n_scrubbed) + content.removed.size();
        const bool rebuild = force_rebuild || opts_.canonical || must_rebuild(W_.shape(), content, n_scrubbed);
        report.t_collect = plat::now_seconds() - started;

        // ---- 4. train a candidate ----
        const double training_started = plat::now_seconds();
        Training training = Training::NotTried;
        if (!rebuild) {
            content.root.n_scrubbed = uint32_t(n_scrubbed);
            seal_root(keys_, content);
            training = train_incremental(base, content, candidate, report, &why);
            if (training == Training::Refused) return reject(why);
        }
        if (training != Training::Done) {
            if (testhook::hit("train_fail")) return reject("injected fault: training failed");
            // A rebuild starts a new epoch: its cells are unrelated to those of the files before it
            // (not to a diverged copy rebuilt at the same generation: DESIGN.md 3, key epochs).
            rebuild_keys.resize(1);
            rebuild_keys[0].derive(rekeying ? secret.master.data() : master_.data(), generation_ + 1);
            candidate.keys = &rebuild_keys[0];
            candidate.overwriting.clear();
            lay_out_canonically(base, *candidate.keys, content, reads);
            // after an incremental attempt that failed, never smaller than the committed network
            const uint32_t smallest_rho = rebuild ? RHO_MIN : W_.shape().rho;
            if (!train_from_zero(content.live, opts_, smallest_rho, candidate, report, &why)) return reject(why);
            report.rebuilt = true;
        }
        report.t_train = plat::now_seconds() - training_started;
        damage_candidate(candidate, content.live);

        // ---- 5. verify the candidate ----
        const double verification_started = plat::now_seconds();
        if (!verify_candidate(candidate, content.live, opts_.threads, reads, &why)) return reject(why);
        report.t_verify = plat::now_seconds() - verification_started;

        // ---- 6. write the temporary file ----
        const double saving_started = plat::now_seconds();
        const FileMeta meta = make_meta(*candidate.keys, candidate.weights.shape(), generation_ + 1, rekeying ? secret.salt : salt_,
                                        rekeying ? secret.kdf_logN : kdf_logN_);
        ImageEnds new_image;
        tmp = path_ + ".tmp";
        if (!save_candidate(tmp, path_, meta, candidate, new_image, &why)) return reject(why);
        tmp_written = true;
        if (testhook::hit("move_archive_before_replace")) std::rename(path_.c_str(), (path_ + ".moved").c_str());

        // ---- 7. the file on disk must still be the image this session knows ----
        if (const FileState state = file_state(path_, image_); state != FileState::Ours) {
            plat::remove_file(tmp);
            return reject_file(state);
        }

        // ---- 8. the commit point: atomic replace ----
        // From here on nothing that is needed to tell the outcome may fail for lack of memory.
        report.note.reserve(160);
        const UnknownFileState neither_in_place;
        if (testhook::hit("crash_before_rename")) plat::hard_exit(77);
        bool durable = true;
        outcome_open = true;
        const bool replaced = replace_file(tmp, path_, &why, &durable);
        // If the call failed: decide by what is actually on disk, never by the error code alone.
        switch (replaced ? InPlace::New : image_in_place(path_, image_, new_image)) {
            case InPlace::New:
                break;
            case InPlace::Old:
                plat::remove_file(tmp);
                outcome_open = false;                    // nothing happened
                return reject("saving failed: " + why);
            case InPlace::Neither:
                throw neither_in_place;
        }
        if (!replaced) report.note = "the replace call reported an error but the new file is in place; durability not confirmed";
        else if (!durable) report.note = "durability not confirmed: the directory entry could not be flushed";
        if (testhook::hit("crash_after_rename")) plat::hard_exit(77);
        report.t_save = plat::now_seconds() - saving_started;

        // ---- 9. committed: nothing below can fail ----
        W_ = std::move(candidate.weights);            // the superseded weights are wiped on release
        generation_ += 1;
        unconfirmed_ = !replaced || !durable;
        if (report.rebuilt) keys_ = *candidate.keys;
        if (rekeying) {
            master_.swap(secret.master);              // the old master key is wiped when `secret` goes
            std::memcpy(salt_, secret.salt, 32);
            kdf_logN_ = secret.kdf_logN;
        }
        image_ = new_image;
        rollback();
        report.kind = CommitReport::Committed;
        report.generation = generation_;
        report.cells = content.root.n_cells;
        report.fillers = candidate.fillers.size();
        report.scrubbed = content.removed.size();
        report.rho = W_.shape().rho;
        report.reads = reads;
        report.t_total = plat::now_seconds() - started;
        reads_ += reads;
        try { last_ = report; } catch (...) {}        // statistics only
        return report;
    } catch (const std::bad_alloc&) {
        if (!outcome_open) {
            // The replace was not attempted, or the old image was seen in place: a temporary
            // file that was already written must not stay behind.
            if (tmp_written) plat::remove_file(tmp);
            return reject("not enough memory");
        }
        failed_ = true;                               // never answer "unchanged" once the replace was attempted
        commit_in_doubt_ = true;
        rollback();
        throw;
    } catch (...) {
        // An inconsistency of the committed structure (ArchiveError), an unknown file state,
        // or a broken internal invariant: the session gives no further answers.
        failed_ = true;
        rollback();
        throw;
    }
}

// ---------------------------------------------------------------- statistics

Stats Archive::stats() {
    Stats s;
    s.shape = W_.shape();
    s.generation = generation_;
    s.epoch = keys_.epoch;
    s.root = root();
    s.fillers = filler_count(s.shape, s.root.n_cells);
    s.file_bytes = uint64_t(HEADER_LEN) + W_.bytes() + MAC_LEN;
    s.load = double(s.root.n_cells) / double(s.shape.rows());
    s.trained_load = double(s.root.n_cells + s.fillers) / double(s.shape.rows());
    s.kdf_logN = kdf_logN_;
    s.staged_ops = staged_ops_;
    s.last_commit = last_;
    double sum2 = 0;
    int mx = 0;
    const int16_t* w = W_.data();
    const size_t n = W_.count();
    for (size_t i = 0; i < n; ++i) {
        int x = w[i];
        sum2 += double(x) * double(x);
        if (x < 0) x = -x;
        if (x > mx) mx = x;
    }
    s.max_abs_weight = mx;
    s.weight_rms = n ? std::sqrt(sum2 / double(n)) : 0.0;
    return s;
}

} // namespace ndb
