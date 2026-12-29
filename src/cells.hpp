// Cells (24-byte payloads at addresses), their sealed form, the address scheme and the
// structure stored in the weights. See FORMAT.md sections 2.3, 3, 4, 5, 6.
#pragma once
#include "net.hpp"
#include "secure.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace ndb {

constexpr size_t PAYLOAD = 24;
constexpr size_t TARGET = 32;
constexpr size_t MAX_NAME = 255;
constexpr size_t MAX_STRING = 65535;

enum : uint8_t { T_INT = 1, T_STR = 2, T_NULL = 3 };

// A live cell failed to open, or a structural invariant is broken. The archive must not
// be trusted after this.
class ArchiveError : public std::runtime_error {
public:
    explicit ArchiveError(const std::string& what) : std::runtime_error(what) {}
};

// Non-owning view of bytes.
struct Bytes {
    const uint8_t* p = nullptr;
    size_t n = 0;
    Bytes() = default;
    Bytes(const uint8_t* p_, size_t n_) : p(p_), n(n_) {}
    Bytes(const SecBytes& b) : p(b.data()), n(b.size()) {}
    bool equals(const Bytes& o) const { return n == o.n && (n == 0 || std::memcmp(p, o.p, n) == 0); }
};
inline bool bytes_less(const SecBytes& a, const SecBytes& b) {
    size_t m = a.size() < b.size() ? a.size() : b.size();
    int c = m ? std::memcmp(a.data(), b.data(), m) : 0;
    return c < 0 || (c == 0 && a.size() < b.size());
}

struct Value {
    uint8_t type = 0;
    int64_t i = 0;
    SecBytes s;
    Value() = default;
    Value(const Value&) = default;
    Value(Value&&) noexcept = default;
    Value& operator=(const Value&) = default;
    Value& operator=(Value&&) noexcept = default;
    ~Value() { secure_zero(&i, sizeof(i)); }       // an integer is a stored value too
    bool same(const Value& o) const {
        return type == o.type && (type != T_INT || i == o.i) && (type != T_STR || s == o.s);
    }
};

// ---- codec ----------------------------------------------------------------------------

void seal(const Keys& keys, const Digest& d, const uint8_t payload[PAYLOAD], uint8_t target[TARGET]);
bool open_cell(const Keys& keys, const Digest& d, const uint8_t raw[TARGET], uint8_t payload[PAYLOAD]);

// ---- addresses ------------------------------------------------------------------------

void addr_root(SecBytes& a);
void addr_entity_slot(SecBytes& a, uint32_t slot, uint16_t chunk);
void addr_entity_header(SecBytes& a, Bytes id);
void addr_attr_slot(SecBytes& a, Bytes id, uint32_t slot, uint16_t chunk);
void addr_fact(SecBytes& a, Bytes id, Bytes attr);
void addr_value(SecBytes& a, Bytes id, Bytes attr, uint16_t chunk);

inline uint32_t record_chunks(size_t len) { return len <= 22 ? 1u : 1u + uint32_t((len - 22 + 23) / 24); }
inline uint32_t value_chunks(size_t len) { return len <= 16 ? 0u : uint32_t((len - 16 + 23) / 24); }

// ---- views ----------------------------------------------------------------------------

// Staged changes, keyed by address digest. No plaintext: targets are sealed.
struct OverlayEntry {
    bool erased = false;
    uint8_t target[TARGET];
};
using Overlay = std::map<Digest, OverlayEntry, std::less<Digest>, WipingAllocator<std::pair<const Digest, OverlayEntry>>>;

// Reads cells from a set of weights, optionally through staged changes.
class CellView {
public:
    CellView(const Weights& W, const Keys& keys, const Overlay* overlay)
        : W_(W), keys_(keys), overlay_(overlay) {}

    // True iff the cell at `addr` opens as valid; then `payload` holds its plaintext.
    // `d` and `raw` (optional) receive the address digest and the 32 stored bytes.
    bool read(const SecBytes& addr, uint8_t payload[PAYLOAD], Digest* d = nullptr,
              uint8_t* raw = nullptr, bool* from_overlay = nullptr);

    const Keys& keys() const { return keys_; }
    const Weights& weights() const { return W_; }
    const Overlay* overlay() const { return overlay_; }
    uint64_t reads() const { return reads_; }
    void add_reads(uint64_t n) { reads_ += n; }       // made on behalf of this view by its helpers
    // A buffer for building addresses, kept so that a walk does not allocate (and page-lock)
    // one per record. Used by read_record and read_value only.
    SecBytes& scratch() { return scratch_; }

private:
    const Weights& W_;
    const Keys& keys_;
    const Overlay* overlay_;
    uint64_t reads_ = 0;
    SecBytes scratch_;
};

// Receives cell writes: the overlay during staging, a plain list for a canonical rebuild.
class CellWriter {
public:
    virtual ~CellWriter() = default;
    virtual void put(const SecBytes& addr, const uint8_t payload[PAYLOAD]) = 0;
    virtual void erase(const SecBytes& addr) = 0;
    SecBytes& scratch() { return scratch_; }          // for building addresses, as in CellView
private:
    SecBytes scratch_;
};

// ---- structure -------------------------------------------------------------------------

struct Root {
    uint32_t n_entities = 0;
    uint64_t n_cells = 0;
    uint32_t n_scrubbed = 0;
};
void encode_root(const Root& r, uint8_t payload[PAYLOAD]);
Root read_root(CellView& v, ConstraintList* sink = nullptr);     // throws ArchiveError

struct EntityRef {
    uint32_t slot = 0;
    uint32_t n_attrs = 0;
};
void encode_entity_header(const EntityRef& e, uint8_t payload[PAYLOAD]);

struct FactRef {
    uint32_t slot = 0;
    uint8_t type = 0;
    uint16_t len = 0;
    uint8_t inl[16] = {};       // the integer, or the first 16 bytes of the string: plaintext
    FactRef() = default;
    FactRef(const FactRef&) = default;
    FactRef& operator=(const FactRef&) = default;
    ~FactRef() { secure_zero(inl, sizeof(inl)); }
};
void encode_fact_header(const FactRef& f, uint8_t payload[PAYLOAD]);
void encode_fact_header(uint32_t slot, const Value& v, uint8_t payload[PAYLOAD]);     // of a new value

using ChunkAddr = std::function<void(SecBytes&, uint16_t)>;

// Reads the string record whose chunk c is at addr_of(c). The record is expected to be
// live: any invalid cell or malformed content throws ArchiveError. `name_rules` selects
// the stricter validation for ids and attribute names.
void read_record(CellView& v, const ChunkAddr& addr_of, SecBytes& out, bool name_rules,
                 ConstraintList* sink = nullptr);

// Writes / erases all chunks of a string record.
void put_record(CellWriter& w, const ChunkAddr& addr_of, Bytes s);
void erase_record(CellWriter& w, const ChunkAddr& addr_of, size_t len);

// FORMAT.md 5.1. Never trusts a cell on its own: a header counts only if the directory
// slot it names holds the same name.
bool find_entity(CellView& v, const Root& root, Bytes id, EntityRef* out);
bool find_fact(CellView& v, Bytes id, const EntityRef& e, Bytes attr, FactRef* out);

// Decodes the value of a fact known to be live (throws ArchiveError otherwise).
void read_value(CellView& v, Bytes id, Bytes attr, const FactRef& f, Value* out,
                ConstraintList* sink = nullptr);
void put_fact(CellWriter& w, Bytes id, Bytes attr, uint32_t slot, const Value& value);
void erase_fact(CellWriter& w, Bytes id, Bytes attr, const FactRef& f);

struct LogicalFact {
    SecBytes attr;
    Value value;
};
using FactList = std::vector<LogicalFact, SecureAllocator<LogicalFact>>;
struct LogicalEntity {
    SecBytes id;
    FactList facts;
};
using EntityList = std::vector<LogicalEntity, SecureAllocator<LogicalEntity>>;

// Full structural walk from the root (FORMAT.md 5). Checks every invariant and throws
// ArchiveError on the first violation. `cells` (optional) receives every live cell as
// (digest, stored bytes), sorted by digest; `logical` (optional) receives the decoded
// content. `check_count` compares ROOT.n_cells with the number of cells visited.
// Entities are independent of one another and are walked by up to `threads` threads (0 = automatic);
// the result, the error of a damaged archive included, is that of a walk by one.
Root traverse(CellView& v, ConstraintList* cells, EntityList* logical, bool check_count, unsigned threads = 1);

// Canonical layout of a logical content (FORMAT.md 6.1): entities ordered by the digest of
// their header address, attributes by the digest of their fact address. Reorders `ents`
// in place and returns all cells including ROOT, sorted by digest. Same result for any `threads`.
void build_canonical(const Keys& keys, EntityList& ents, ConstraintList& out, unsigned threads = 1);

// Filler cells (FORMAT.md 4): top the memory up to a quarter of its rows so that every
// weight row is shared by several cells whatever the size of the archive.
uint64_t filler_count(const Shape& shape, uint64_t n_cells);
// Appends fillers 0 .. filler_count-1. Fillers with index < known are marked as already
// stored in the initial weights.
void append_fillers(const Keys& keys, const Shape& shape, uint64_t n_cells, uint64_t known, ConstraintList& out);

// Number of cells a value / name occupies, for limit checks before staging.
inline uint64_t fact_cells(size_t attr_len, const Value& v) {
    return 1 + record_chunks(attr_len) + (v.type == T_STR ? value_chunks(v.s.size()) : 0);
}

} // namespace ndb
