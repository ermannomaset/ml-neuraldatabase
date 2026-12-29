// The archive: one model file, staged mutations, verified atomic commits.
// See FORMAT.md sections 6, 7, 8 and DESIGN.md sections 4, 5.
#pragma once
#include "cells.hpp"
#include "platform.hpp"

#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace ndb {

constexpr uint32_t KDF_LOGN_MIN = 10;
constexpr uint32_t KDF_LOGN_MAX = 18;
constexpr uint32_t KDF_LOGN_DEFAULT = 15;
constexpr uint32_t ARCHIVE_K = 32;                 // the only k of the format
constexpr size_t MAX_STAGED_CELLS = size_t(1) << 21;   // cell changes one transaction may hold
constexpr size_t FILE_HEADER_LEN = 128;
constexpr size_t FILE_MAC_LEN = 32;

// The two ends of a model file. The MAC covers everything before it, so together they
// identify the whole image.
struct ImageEnds {
    uint8_t header[FILE_HEADER_LEN];
    uint8_t mac[FILE_MAC_LEN];
    bool same(const ImageEnds& o) const {
        return std::memcmp(header, o.header, sizeof(header)) == 0 && std::memcmp(mac, o.mac, sizeof(mac)) == 0;
    }
};

struct Options {
    bool canonical = false;            // retrain from zero on every commit
    uint32_t rho_max = RHO_MAX;        // largest network allowed (declared capacity limit)
    unsigned threads = 0;              // at most so many; 0 = automatic (parallel.hpp). Never affects a file or an answer
    // Most cell changes one transaction may hold (FORMAT.md 6). Lower values exist for tests.
    size_t stage_limit = MAX_STAGED_CELLS;
};

struct CreateParams {
    uint32_t kdf_logN = KDF_LOGN_DEFAULT;
    const uint8_t* fixed_salt = nullptr;   // tests and reference vectors only; normally random
};

enum class OpenStatus { Ok, NotFound, BadFormat, WrongPassphrase, Corrupt, Busy, Blocked, IoError };

struct CommitReport {
    enum Kind { Committed, NoChange, Rejected };
    Kind kind = NoChange;
    std::string reason;                // why it was rejected
    std::string note;                  // set when the commit stands but something is left to say:
                                       // "durability not confirmed ..." (FORMAT.md 7, step 9)
    // Rejected because the file on disk is no longer the image this session knows: the
    // session describes a superseded archive and gives no further answers.
    bool session_ended = false;
    bool rebuilt = false;              // weights retrained from zero
    uint64_t generation = 0;
    uint64_t cells = 0;                // live cells after the commit
    uint64_t fillers = 0;              // filler cells trained alongside
    uint64_t scrubbed = 0;             // cells overwritten because they left the live set
    uint32_t rho = 0;
    uint32_t epochs = 0;               // training epochs
    uint64_t updates = 0;
    uint64_t reads = 0;                // network reads spent collecting and verifying
    double t_collect = 0, t_train = 0, t_verify = 0, t_save = 0, t_total = 0;
};

enum class StageCode { Ok, Unchanged, Exists, NoEntity, NoAttribute, Limit, Invalid };

struct StageResult {
    StageCode code = StageCode::Ok;
    bool entity_created = false;
    bool replaced = false;             // an existing value was overwritten
    std::string detail;
};

enum class WriteMode { Upsert, InsertOnly, UpdateOnly };
enum class GetResult { Found, NoEntity, NoAttribute };

struct Stats {
    Shape shape;
    uint64_t generation = 0;
    uint64_t epoch = 0;
    Root root;
    uint64_t fillers = 0;
    uint64_t file_bytes = 0;
    double load = 0;                   // live cells per input row
    double trained_load = 0;           // live cells plus fillers per input row
    int max_abs_weight = 0;
    double weight_rms = 0;
    uint32_t kdf_logN = 0;
    size_t staged_ops = 0;
    CommitReport last_commit;
};

using NameList = std::vector<SecBytes, SecureAllocator<SecBytes>>;

// Test-only fault injection. The name of one fault point may be armed; see archive.cpp.
namespace testhook {
void arm(const std::string& point);
bool hit(const char* point);
}

class Archive {
public:
    // Creates a new archive holding only the root cell. Never replaces anything that already
    // has the name (where the system offers it, the refusal is the kernel's own).
    static std::unique_ptr<Archive> create(const std::string& path, const SecBytes& passphrase,
                                           const CreateParams& params, const Options& opts, std::string* err);
    static std::unique_ptr<Archive> open(const std::string& path, const SecBytes& passphrase,
                                         const Options& opts, OpenStatus* status, std::string* err);
    ~Archive();
    Archive(const Archive&) = delete;
    Archive& operator=(const Archive&) = delete;
    // The object holds the working keys inline: its memory is page-locked when the system
    // allows (a refusal is counted like any other) and overwritten when it is released.
    static void* operator new(size_t n) { return SecureAllocator<uint8_t>().allocate(n); }
    static void operator delete(void* p, size_t n) noexcept {
        if (p) SecureAllocator<uint8_t>().deallocate(static_cast<uint8_t*>(p), n);
    }

    // ---- reads: always the committed model, never staged changes ------------------------
    Root root();
    bool entity_exists(Bytes id, EntityRef* ref = nullptr);
    GetResult get(Bytes id, Bytes attr, Value* out);
    bool get_all(Bytes id, FactList* out);                       // false: no such entity
    void list_entities(NameList* out);                           // directory order (unspecified)
    // Visits every entity (directory order), checking each header against its slot.
    void for_each_entity(const std::function<void(const SecBytes& id, const EntityRef& ref)>& fn);
    // Attribute of an entity already known to exist (ref from entity_exists / for_each_entity).
    bool lookup(Bytes id, const EntityRef& ref, Bytes attr, Value* out);
    // Checks that the weights in memory are still exactly the authenticated file image
    // (one MAC over the weights). Throws ArchiveError otherwise.
    void reauthenticate();
    // reauthenticate(), then a walk of the whole structure. Throws ArchiveError on any violation.
    Root verify(uint64_t* reads = nullptr);

    // ---- staged writes -------------------------------------------------------------------
    StageResult stage_create(Bytes id);
    StageResult stage_set(Bytes id, Bytes attr, const Value& value, WriteMode mode);
    StageResult stage_delete(Bytes id, Bytes attr);
    StageResult stage_drop(Bytes id);
    size_t staged_ops() const { return staged_ops_; }
    size_t staged_cells() const { return overlay_.size(); }     // cell changes held by the open transaction
    void rollback();

    // Trains, verifies, saves. A rejected commit discards the staged changes. Throws
    // ArchiveError (and enters the failed state) if the archive can no longer be trusted.
    CommitReport commit();
    CommitReport vacuum();                                       // rebuild from zero, canonical layout
    CommitReport rekey(const SecBytes& new_passphrase, uint32_t kdf_logN);

    // ---- introspection -------------------------------------------------------------------
    Stats stats();
    bool failed() const { return failed_; }
    // Failed because memory ran out between the attempt to replace the file and the look at
    // its outcome: the replace leaves either the previous or the new state, unknown which.
    bool commit_in_doubt() const { return commit_in_doubt_; }
    // The last commit that stands (or the creation) could not be confirmed to be durable; its
    // report (open_note() for a creation) says so.
    bool last_commit_unconfirmed() const { return unconfirmed_; }
    const std::string& path() const { return path_; }
    const std::string& open_note() const { return open_note_; }
    const Shape& shape() const { return W_.shape(); }
    uint64_t generation() const { return generation_; }
    uint64_t epoch() const { return keys_.epoch; }
    uint32_t kdf_logN() const { return kdf_logN_; }              // scrypt work factor: N = 2^kdf_logN
    std::string archive_id() const;                              // 8 hex digits; fixed for a passphrase and salt
    std::string state_id() const;                                // 16 hex digits; changes with every commit
    void state_id_hex(char out[17]) const noexcept;              // the same, zero terminated, without allocating
    const Weights& weights() const { return W_; }
    const Keys& keys() const { return keys_; }
    uint64_t reads() const { return reads_; }

private:
    Archive() = default;
    CommitReport commit_impl(bool force_rebuild, const SecBytes* new_passphrase, uint32_t new_logN);
    void require_usable();
    bool room_for(uint64_t cells, StageResult& res) const;
    template <class F> auto read_guard(F&& f) -> decltype(f(std::declval<CellView&>()));
    template <class F> StageResult stage_guard(F&& f);

    std::string path_;
    std::string open_note_;
    Options opts_;
    plat::FileLock lock_;
    SecBytes master_;                  // scrypt output; needed to derive the keys of a new epoch
    Keys keys_;
    Weights W_;
    uint8_t salt_[32];
    uint32_t kdf_logN_ = KDF_LOGN_DEFAULT;
    uint64_t generation_ = 0;
    ImageEnds image_;                  // of the committed file
    Overlay overlay_;
    size_t staged_ops_ = 0;
    bool failed_ = false;
    bool commit_in_doubt_ = false;
    bool unconfirmed_ = false;
    uint64_t reads_ = 0;
    CommitReport last_;
};

// Checks the limits of FORMAT.md sections 1 and 4. On failure `why` explains.
bool valid_name(Bytes s, std::string* why);
bool valid_value(const Value& v, std::string* why);
bool valid_passphrase(const SecBytes& p, std::string* why);

} // namespace ndb
