#include "cells.hpp"
#include "parallel.hpp"
#include "text.hpp"

#include <algorithm>
#include <iterator>

namespace ndb {

namespace {

inline uint16_t get_u16(const uint8_t* p) { return uint16_t(p[0] | (uint16_t(p[1]) << 8)); }
inline uint32_t get_u32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
inline uint64_t get_u64(const uint8_t* p) { return uint64_t(get_u32(p)) | (uint64_t(get_u32(p + 4)) << 32); }
inline void set_u16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); }
inline void set_u32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}
inline void set_u64(uint8_t* p, uint64_t v) { set_u32(p, uint32_t(v)); set_u32(p + 4, uint32_t(v >> 32)); }

inline bool all_zero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc = uint8_t(acc | p[i]);
    return acc == 0;
}

void sink_cell(ConstraintList* sink, const Digest& d, const uint8_t raw[TARGET], bool from_overlay) {
    if (!sink) return;
    Constraint c;
    c.digest = d;
    std::memcpy(c.target, raw, TARGET);
    c.fresh = from_overlay;
    sink->push_back(c);
}

// Strict decoding of a fact header known to be live.
FactRef decode_fact_header(const uint8_t p[PAYLOAD]) {
    FactRef f;
    f.slot = get_u32(p);
    f.type = p[4];
    f.len = get_u16(p + 6);
    std::memcpy(f.inl, p + 8, 16);
    bool ok = (p[5] == 0);
    switch (f.type) {
        case T_INT:  ok = ok && f.len == 8 && all_zero(f.inl + 8, 8); break;
        case T_STR:  ok = ok && (f.len >= 16 || all_zero(f.inl + f.len, size_t(16) - f.len)); break;
        case T_NULL: ok = ok && f.len == 0 && all_zero(f.inl, 16); break;
        default:     ok = false;
    }
    if (!ok) throw ArchiveError("a fact header is malformed");
    return f;
}

} // namespace

// ---------------------------------------------------------------- codec

void seal(const Keys& keys, const Digest& d, const uint8_t payload[PAYLOAD], uint8_t target[TARGET]) {
    uint8_t t[32], pad[32];
    keys.tag.mac2(d.b, 32, payload, PAYLOAD, t);
    keys.pad.mac2(d.b, 32, t, 8, pad);
    for (size_t i = 0; i < PAYLOAD; ++i) target[i] = uint8_t(payload[i] ^ pad[i]);
    std::memcpy(target + PAYLOAD, t, 8);
    secure_zero(t, sizeof(t));
    secure_zero(pad, sizeof(pad));
}

bool open_cell(const Keys& keys, const Digest& d, const uint8_t raw[TARGET], uint8_t payload[PAYLOAD]) {
    uint8_t t[32], pad[32];
    keys.pad.mac2(d.b, 32, raw + PAYLOAD, 8, pad);
    for (size_t i = 0; i < PAYLOAD; ++i) payload[i] = uint8_t(raw[i] ^ pad[i]);
    keys.tag.mac2(d.b, 32, payload, PAYLOAD, t);
    const bool ok = ct_equal(t, raw + PAYLOAD, 8);
    if (!ok) secure_zero(payload, PAYLOAD);
    secure_zero(t, sizeof(t));
    secure_zero(pad, sizeof(pad));
    return ok;
}

// ---------------------------------------------------------------- addresses

namespace {
// Each address is written into a buffer resized to its exact length. Emptied first: growing
// it then has no old bytes to move.
inline uint8_t* begin_addr(SecBytes& a, size_t n, uint8_t kind) {
    a.clear();
    a.resize(n);
    a[0] = kind;
    return a.data() + 1;
}
inline uint8_t* add_bytes(uint8_t* p, Bytes s) {
    if (s.n) std::memcpy(p, s.p, s.n);
    return p + s.n;
}
inline uint8_t* add_u16(uint8_t* p, uint16_t v) { set_u16(p, v); return p + 2; }
inline uint8_t* add_u32(uint8_t* p, uint32_t v) { set_u32(p, v); return p + 4; }
} // namespace

void addr_root(SecBytes& a) { begin_addr(a, 1, 0x52); }
void addr_entity_slot(SecBytes& a, uint32_t slot, uint16_t chunk) {
    uint8_t* p = begin_addr(a, 7, 0x45);
    p = add_u32(p, slot);
    add_u16(p, chunk);
}
void addr_entity_header(SecBytes& a, Bytes id) {
    uint8_t* p = begin_addr(a, 1 + id.n, 0x48);
    add_bytes(p, id);
}
void addr_attr_slot(SecBytes& a, Bytes id, uint32_t slot, uint16_t chunk) {
    uint8_t* p = begin_addr(a, 1 + 2 + id.n + 4 + 2, 0x41);
    p = add_u16(p, uint16_t(id.n));
    p = add_bytes(p, id);
    p = add_u32(p, slot);
    add_u16(p, chunk);
}
void addr_fact(SecBytes& a, Bytes id, Bytes attr) {
    uint8_t* p = begin_addr(a, 1 + 2 + id.n + attr.n, 0x46);
    p = add_u16(p, uint16_t(id.n));
    p = add_bytes(p, id);
    add_bytes(p, attr);
}
void addr_value(SecBytes& a, Bytes id, Bytes attr, uint16_t chunk) {
    uint8_t* p = begin_addr(a, 1 + 2 + id.n + 2 + attr.n + 2, 0x56);
    p = add_u16(p, uint16_t(id.n));
    p = add_bytes(p, id);
    p = add_u16(p, uint16_t(attr.n));
    p = add_bytes(p, attr);
    add_u16(p, chunk);
}

// ---------------------------------------------------------------- views

bool CellView::read(const SecBytes& addr, uint8_t payload[PAYLOAD], Digest* dout, uint8_t* rawout,
                    bool* from_overlay) {
    ++reads_;
    const Digest d = address_digest(keys_, addr.data(), addr.size());
    uint8_t raw[TARGET];
    bool staged = false;
    if (overlay_) {
        Overlay::const_iterator it = overlay_->find(d);
        if (it != overlay_->end()) {
            if (it->second.erased) {
                if (dout) *dout = d;
                if (from_overlay) *from_overlay = true;
                return false;
            }
            std::memcpy(raw, it->second.target, TARGET);
            staged = true;
        }
    }
    if (!staged) {
        Features f;
        derive_features(keys_, W_.shape(), d, f);
        forward(W_, f, raw);
    }
    const bool ok = open_cell(keys_, d, raw, payload);
    if (dout) *dout = d;
    if (rawout) std::memcpy(rawout, raw, TARGET);
    if (from_overlay) *from_overlay = staged;
    return ok;
}

// ---------------------------------------------------------------- structure: encoders

void encode_root(const Root& r, uint8_t payload[PAYLOAD]) {
    std::memcpy(payload, "NDB1", 4);
    set_u32(payload + 4, r.n_entities);
    set_u64(payload + 8, r.n_cells);
    set_u32(payload + 16, r.n_scrubbed);
    set_u32(payload + 20, 0);
}

void encode_entity_header(const EntityRef& e, uint8_t payload[PAYLOAD]) {
    std::memset(payload, 0, PAYLOAD);
    set_u32(payload, e.slot);
    set_u32(payload + 4, e.n_attrs);
}

void encode_fact_header(uint32_t slot, const Value& v, uint8_t payload[PAYLOAD]) {
    std::memset(payload, 0, PAYLOAD);
    set_u32(payload, slot);
    payload[4] = v.type;
    if (v.type == T_INT) {
        set_u16(payload + 6, 8);
        uint64_t u;
        std::memcpy(&u, &v.i, sizeof(u));
        set_u64(payload + 8, u);
    } else if (v.type == T_STR) {
        set_u16(payload + 6, uint16_t(v.s.size()));
        size_t take = v.s.size() < 16 ? v.s.size() : 16;
        if (take) std::memcpy(payload + 8, v.s.data(), take);
    }
}

// ---------------------------------------------------------------- structure: readers

Root read_root(CellView& v, ConstraintList* sink) {
    SecBytes a;
    addr_root(a);
    uint8_t p[PAYLOAD], raw[TARGET];
    WipeOnExit wipe(p, sizeof(p));
    Digest d;
    bool staged = false;
    if (!v.read(a, p, &d, raw, &staged)) throw ArchiveError("the root cell does not open");
    if (std::memcmp(p, "NDB1", 4) != 0 || get_u32(p + 20) != 0) throw ArchiveError("the root cell is malformed");
    Root r;
    r.n_entities = get_u32(p + 4);
    r.n_cells = get_u64(p + 8);
    r.n_scrubbed = get_u32(p + 16);
    sink_cell(sink, d, raw, staged);
    return r;
}

void read_record(CellView& v, const ChunkAddr& addr_of, SecBytes& out, bool name_rules,
                 ConstraintList* sink) {
    SecBytes& a = v.scratch();
    uint8_t p[PAYLOAD], raw[TARGET];
    WipeOnExit wipe(p, sizeof(p));
    Digest d;
    bool staged = false;
    addr_of(a, 0);
    if (!v.read(a, p, &d, raw, &staged)) throw ArchiveError("a directory record does not open");
    sink_cell(sink, d, raw, staged);
    const size_t len = get_u16(p);
    if (name_rules && (len == 0 || len > MAX_NAME)) throw ArchiveError("a directory record has an invalid length");
    out.clear();
    out.reserve(len);
    size_t take = len < 22 ? len : 22;
    append(out, p + 2, take);
    if (!all_zero(p + 2 + take, 22 - take)) throw ArchiveError("a directory record is malformed");
    const uint32_t chunks = record_chunks(len);
    for (uint32_t c = 1; c < chunks; ++c) {
        addr_of(a, uint16_t(c));
        if (!v.read(a, p, &d, raw, &staged)) throw ArchiveError("a directory record does not open");
        sink_cell(sink, d, raw, staged);
        take = len - out.size();
        if (take > PAYLOAD) take = PAYLOAD;
        append(out, p, take);
        if (!all_zero(p + take, PAYLOAD - take)) throw ArchiveError("a directory record is malformed");
    }
    if (!utf8_valid(out.data(), out.size(), name_rules)) throw ArchiveError("a directory record is not valid text");
}

void put_record(CellWriter& w, const ChunkAddr& addr_of, Bytes s) {
    SecBytes& a = w.scratch();
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    std::memset(p, 0, sizeof(p));
    set_u16(p, uint16_t(s.n));
    size_t take = s.n < 22 ? s.n : 22;
    if (take) std::memcpy(p + 2, s.p, take);
    addr_of(a, 0);
    w.put(a, p);
    size_t off = take;
    const uint32_t chunks = record_chunks(s.n);
    for (uint32_t c = 1; c < chunks; ++c) {
        std::memset(p, 0, sizeof(p));
        take = s.n - off;
        if (take > PAYLOAD) take = PAYLOAD;
        std::memcpy(p, s.p + off, take);
        off += take;
        addr_of(a, uint16_t(c));
        w.put(a, p);
    }
}

void erase_record(CellWriter& w, const ChunkAddr& addr_of, size_t len) {
    SecBytes a;
    const uint32_t chunks = record_chunks(len);
    for (uint32_t c = 0; c < chunks; ++c) {
        addr_of(a, uint16_t(c));
        w.erase(a);
    }
}

bool find_entity(CellView& v, const Root& root, Bytes id, EntityRef* out) {
    SecBytes a;
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    addr_entity_header(a, id);
    if (!v.read(a, p)) return false;                       // untrained or stale address
    const uint32_t slot = get_u32(p), n_attrs = get_u32(p + 4);
    const bool well_formed = all_zero(p + 8, 16);
    if (slot >= root.n_entities) return false;
    SecBytes name;
    read_record(v, [slot](SecBytes& x, uint16_t c) { addr_entity_slot(x, slot, c); }, name, true);
    if (!Bytes(name).equals(id)) return false;             // the directory does not vouch for it
    if (!well_formed) throw ArchiveError("an entity header is malformed");
    out->slot = slot;
    out->n_attrs = n_attrs;
    return true;
}

bool find_fact(CellView& v, Bytes id, const EntityRef& e, Bytes attr, FactRef* out) {
    SecBytes a;
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    addr_fact(a, id, attr);
    if (!v.read(a, p)) return false;
    const uint32_t slot = get_u32(p);
    if (slot >= e.n_attrs) return false;
    SecBytes name;
    read_record(v, [&id, slot](SecBytes& x, uint16_t c) { addr_attr_slot(x, id, slot, c); }, name, true);
    if (!Bytes(name).equals(attr)) return false;
    *out = decode_fact_header(p);                          // live from here on: must be well formed
    return true;
}

void read_value(CellView& v, Bytes id, Bytes attr, const FactRef& f, Value* out,
                ConstraintList* sink) {
    out->type = f.type;
    out->i = 0;
    out->s.clear();
    if (f.type == T_INT) {
        uint64_t u = get_u64(f.inl);
        std::memcpy(&out->i, &u, sizeof(u));
        return;
    }
    if (f.type != T_STR) return;
    const size_t len = f.len;
    out->s.reserve(len);
    append(out->s, f.inl, len < 16 ? len : 16);
    SecBytes& a = v.scratch();
    uint8_t p[PAYLOAD], raw[TARGET];
    WipeOnExit wipe(p, sizeof(p));
    Digest d;
    bool staged = false;
    const uint32_t chunks = value_chunks(len);
    for (uint32_t c = 0; c < chunks; ++c) {
        addr_value(a, id, attr, uint16_t(c));
        if (!v.read(a, p, &d, raw, &staged)) throw ArchiveError("a value chunk does not open");
        sink_cell(sink, d, raw, staged);
        size_t take = len - out->s.size();
        if (take > PAYLOAD) take = PAYLOAD;
        append(out->s, p, take);
        if (!all_zero(p + take, PAYLOAD - take)) throw ArchiveError("a value chunk is malformed");
    }
    if (!utf8_valid(out->s.data(), out->s.size(), false)) throw ArchiveError("a stored string is not valid UTF-8");
}

void put_fact(CellWriter& w, Bytes id, Bytes attr, uint32_t slot, const Value& value) {
    SecBytes& a = w.scratch();
    uint8_t p[PAYLOAD];
    WipeOnExit wipe(p, sizeof(p));
    encode_fact_header(slot, value, p);
    addr_fact(a, id, attr);
    w.put(a, p);
    if (value.type != T_STR) return;
    const size_t len = value.s.size();
    const uint32_t chunks = value_chunks(len);
    size_t off = 16;
    for (uint32_t c = 0; c < chunks; ++c) {
        std::memset(p, 0, sizeof(p));
        size_t take = len - off;
        if (take > PAYLOAD) take = PAYLOAD;
        std::memcpy(p, value.s.data() + off, take);
        off += take;
        addr_value(a, id, attr, uint16_t(c));
        w.put(a, p);
    }
}

void erase_fact(CellWriter& w, Bytes id, Bytes attr, const FactRef& f) {
    SecBytes a;
    addr_fact(a, id, attr);
    w.erase(a);
    if (f.type != T_STR) return;
    const uint32_t chunks = value_chunks(f.len);
    for (uint32_t c = 0; c < chunks; ++c) {
        addr_value(a, id, attr, uint16_t(c));
        w.erase(a);
    }
}

// ---------------------------------------------------------------- traversal

namespace {

bool constraint_less(const Constraint& x, const Constraint& y) { return x.digest < y.digest; }

// Walks the entities in directory slots [lo, hi), in order: every live cell of theirs goes to
// `sink`, their decoded content (optional) to the end of `logical`.
void walk_entities(CellView& v, uint32_t lo, uint32_t hi, ConstraintList& sink, EntityList* logical) {
    SecBytes a, id, attr;
    uint8_t p[PAYLOAD], raw[TARGET];
    WipeOnExit wipe(p, sizeof(p));
    Digest d;
    bool staged = false;
    Value unused;                                        // decoded only to be checked: one buffer for all

    for (uint32_t i = lo; i < hi; ++i) {
        read_record(v, [i](SecBytes& x, uint16_t c) { addr_entity_slot(x, i, c); }, id, true, &sink);
        addr_entity_header(a, id);
        if (!v.read(a, p, &d, raw, &staged)) throw ArchiveError("an entity header does not open");
        sink_cell(&sink, d, raw, staged);
        if (!all_zero(p + 8, 16)) throw ArchiveError("an entity header is malformed");
        if (get_u32(p) != i) throw ArchiveError("an entity header does not point back to its directory slot");
        const uint32_t m = get_u32(p + 4);

        LogicalEntity* le = nullptr;
        if (logical) {
            logical->emplace_back();
            le = &logical->back();
            le->id = id;
            le->facts.reserve(std::min<uint32_t>(m, 64));         // the count is not trusted with more than a hint
        }
        const Bytes idb(id);
        for (uint32_t j = 0; j < m; ++j) {
            read_record(v, [&idb, j](SecBytes& x, uint16_t c) { addr_attr_slot(x, idb, j, c); }, attr, true, &sink);
            addr_fact(a, idb, attr);
            if (!v.read(a, p, &d, raw, &staged)) throw ArchiveError("a fact header does not open");
            sink_cell(&sink, d, raw, staged);
            const FactRef f = decode_fact_header(p);
            if (f.slot != j) throw ArchiveError("a fact header does not point back to its attribute slot");
            if (!le) { read_value(v, idb, attr, f, &unused, &sink); continue; }
            Value val;
            read_value(v, idb, attr, f, &val, &sink);
            le->facts.emplace_back();
            le->facts.back().attr = attr;
            le->facts.back().value = std::move(val);
        }
    }
}

// Merges sorted lists two by two, the pairs of a round side by side, into `out`.
void merge_sorted(std::vector<ConstraintList>& lists, unsigned threads, ConstraintList& out) {
    while (lists.size() > 1) {
        std::vector<ConstraintList> merged((lists.size() + 1) / 2);
        parallel_ranges(merged.size(), 1, threads, [&](unsigned, uint64_t lo, uint64_t hi) {
            for (size_t i = size_t(lo); i < size_t(hi); ++i) {
                if (2 * i + 1 == lists.size()) { merged[i].swap(lists[2 * i]); continue; }
                ConstraintList &x = lists[2 * i], &y = lists[2 * i + 1];
                merged[i].reserve(x.size() + y.size());
                std::merge(x.begin(), x.end(), y.begin(), y.end(), std::back_inserter(merged[i]), constraint_less);
                ConstraintList().swap(x);
                ConstraintList().swap(y);
            }
        });
        lists.swap(merged);
    }
    out.swap(lists.front());
}

constexpr uint64_t READS_PER_THREAD = 512;               // a thread costs about as much as a few dozen reads

} // namespace

Root traverse(CellView& v, ConstraintList* cells, EntityList* logical, bool check_count, unsigned threads) {
    ConstraintList local;
    ConstraintList& sink = cells ? *cells : local;
    sink.clear();
    if (logical) logical->clear();

    const Root root = read_root(v, &sink);
    const uint32_t n = root.n_entities;
    // The count in the root may be out of date while changes are staged; every entity has two cells at least.
    unsigned T = threads_for(threads, std::max<uint64_t>(root.n_cells, 2 * uint64_t(n)), READS_PER_THREAD);
    T = unsigned(std::min<uint64_t>(T, n));
    if (T <= 1) {
        walk_entities(v, 0, n, sink, logical);
        std::sort(sink.begin(), sink.end(), constraint_less);
    } else {
        struct Part { uint32_t first; EntityList entities; };
        struct alignas(64) Worker {                       // no two of them in one cache line
            CellView view;
            ConstraintList cells;
            std::vector<Part> parts;
        };
        std::vector<Worker> workers;
        workers.reserve(T);
        for (unsigned t = 0; t < T; ++t) workers.push_back(Worker{CellView(v.weights(), v.keys(), v.overlay()), {}, {}});
        workers[0].cells.swap(sink);                      // the root cell
        const uint64_t range = std::min<uint64_t>(64, std::max<uint64_t>(1, n / (16 * uint64_t(T))));
        parallel_ranges(n, range, T, [&](unsigned me, uint64_t lo, uint64_t hi) {
            Worker& w = workers[me];
            EntityList* into = nullptr;
            if (logical) {
                w.parts.push_back(Part{uint32_t(lo), {}});
                into = &w.parts.back().entities;
            }
            walk_entities(w.view, uint32_t(lo), uint32_t(hi), w.cells, into);
        });
        std::vector<ConstraintList> lists(T);
        for (unsigned t = 0; t < T; ++t) {
            v.add_reads(workers[t].view.reads());
            lists[t].swap(workers[t].cells);
        }
        parallel_ranges(T, 1, T, [&](unsigned, uint64_t lo, uint64_t hi) {
            for (size_t t = size_t(lo); t < size_t(hi); ++t) std::sort(lists[t].begin(), lists[t].end(), constraint_less);
        });
        merge_sorted(lists, T, sink);
        if (logical) {
            std::vector<Part*> parts;
            for (Worker& w : workers) for (Part& p : w.parts) parts.push_back(&p);
            std::sort(parts.begin(), parts.end(), [](const Part* x, const Part* y) { return x->first < y->first; });
            logical->reserve(n);
            for (Part* p : parts) for (LogicalEntity& e : p->entities) logical->push_back(std::move(e));
        }
    }

    for (size_t i = 1; i < sink.size(); ++i) {
        if (sink[i - 1].digest == sink[i].digest)
            throw ArchiveError("the same cell is reachable twice (duplicate name, or digest collision)");
    }
    if (check_count && root.n_cells != sink.size())
        throw ArchiveError("the root cell count does not match the cells reachable from it");
    return root;
}

// ---------------------------------------------------------------- canonical layout

namespace {
class ListWriter : public CellWriter {
public:
    ListWriter(const Keys& keys, ConstraintList& out) : keys_(keys), out_(out) {}
    void put(const SecBytes& addr, const uint8_t payload[PAYLOAD]) override {
        Constraint c;
        c.digest = address_digest(keys_, addr.data(), addr.size());
        seal(keys_, c.digest, payload, c.target);
        c.fresh = true;
        out_.push_back(c);
    }
    void erase(const SecBytes&) override { throw std::logic_error("erase in canonical layout"); }
private:
    const Keys& keys_;
    ConstraintList& out_;
};

// Reorders `items` ascending by the digest that `digest_of` assigns to each item.
template <class List, class DigestOf>
void sort_by_digest(List& items, DigestOf digest_of) {
    struct Key { Digest d; size_t index; };
    std::vector<Key, WipingAllocator<Key>> keys(items.size());       // digests with their positions: wiped on release
    for (size_t i = 0; i < items.size(); ++i) { keys[i].d = digest_of(items[i]); keys[i].index = i; }
    std::sort(keys.begin(), keys.end(), [](const Key& x, const Key& y) { return x.d < y.d; });
    List ordered;
    ordered.reserve(items.size());
    for (const Key& kq : keys) ordered.push_back(std::move(items[kq.index]));
    items.swap(ordered);
}
} // namespace

void build_canonical(const Keys& keys, EntityList& ents, ConstraintList& out, unsigned threads) {
    out.clear();
    uint64_t facts = 0;
    for (const LogicalEntity& e : ents) facts += e.facts.size();
    unsigned T = threads_for(threads, 2 * (uint64_t(ents.size()) + facts), READS_PER_THREAD);
    T = unsigned(std::min<uint64_t>(T, std::max<size_t>(1, ents.size())));
    const uint64_t range = std::min<uint64_t>(64, std::max<uint64_t>(1, ents.size() / (16 * uint64_t(T))));

    // The order is a function of keyed digests, not of the names themselves.
    {
        struct Key { Digest d; size_t index; };
        std::vector<Key, WipingAllocator<Key>> order(ents.size());
        parallel_ranges(ents.size(), range, T, [&](unsigned, uint64_t lo, uint64_t hi) {
            SecBytes a;
            for (size_t i = size_t(lo); i < size_t(hi); ++i) {
                addr_entity_header(a, Bytes(ents[i].id));
                order[i].d = address_digest(keys, a.data(), a.size());
                order[i].index = i;
            }
        });
        std::sort(order.begin(), order.end(), [](const Key& x, const Key& y) { return x.d < y.d; });
        EntityList sorted;
        sorted.reserve(ents.size());
        for (const Key& k : order) sorted.push_back(std::move(ents[k.index]));
        ents.swap(sorted);
    }

    std::vector<ConstraintList> lists(T);
    parallel_ranges(ents.size(), range, T, [&](unsigned me, uint64_t lo, uint64_t hi) {
        ConstraintList mine;
        mine.swap(lists[me]);                             // kept here while it grows: its own cache line
        ListWriter w(keys, mine);
        SecBytes a;
        uint8_t p[PAYLOAD];
        WipeOnExit wipe(p, sizeof(p));
        for (size_t i = size_t(lo); i < size_t(hi); ++i) {
            LogicalEntity& e = ents[i];
            sort_by_digest(e.facts, [&](const LogicalFact& f) {
                addr_fact(a, Bytes(e.id), Bytes(f.attr));
                return address_digest(keys, a.data(), a.size());
            });
            const uint32_t slot = uint32_t(i);
            const Bytes idb(e.id);
            put_record(w, [slot](SecBytes& x, uint16_t c) { addr_entity_slot(x, slot, c); }, idb);
            EntityRef ref;
            ref.slot = slot;
            ref.n_attrs = uint32_t(e.facts.size());
            encode_entity_header(ref, p);
            addr_entity_header(a, idb);
            w.put(a, p);
            for (size_t j = 0; j < e.facts.size(); ++j) {
                const uint32_t js = uint32_t(j);
                const Bytes ab(e.facts[j].attr);
                put_record(w, [&idb, js](SecBytes& x, uint16_t c) { addr_attr_slot(x, idb, js, c); }, ab);
                put_fact(w, idb, ab, js, e.facts[j].value);
            }
        }
        mine.swap(lists[me]);
    });
    uint64_t cells = 1;
    for (const ConstraintList& l : lists) cells += l.size();
    {
        SecBytes a;
        uint8_t p[PAYLOAD];
        WipeOnExit wipe(p, sizeof(p));
        Root r;
        r.n_entities = uint32_t(ents.size());
        r.n_cells = cells;
        r.n_scrubbed = 0;
        encode_root(r, p);
        addr_root(a);
        ListWriter(keys, lists[0]).put(a, p);
    }
    parallel_ranges(T, 1, T, [&](unsigned, uint64_t lo, uint64_t hi) {
        for (size_t t = size_t(lo); t < size_t(hi); ++t) std::sort(lists[t].begin(), lists[t].end(), constraint_less);
    });
    merge_sorted(lists, T, out);
    for (size_t i = 1; i < out.size(); ++i) {
        if (out[i - 1].digest == out[i].digest)
            throw ArchiveError("duplicate name in the logical content, or digest collision");
    }
}

// ---------------------------------------------------------------- fillers

uint64_t filler_count(const Shape& shape, uint64_t n_cells) {
    const uint64_t floor = shape.filler_floor();
    return n_cells >= floor ? 0 : floor - n_cells;
}

void append_fillers(const Keys& keys, const Shape& shape, uint64_t n_cells, uint64_t known, ConstraintList& out) {
    const uint64_t n = filler_count(shape, n_cells);
    for (uint64_t i = 0; i < n; ++i) {
        uint8_t in[5];
        in[0] = 0x00;
        set_u32(in + 1, uint32_t(i));
        Constraint c;
        keys.fill.mac(in, sizeof(in), c.digest.b);
        in[0] = 0x01;
        keys.fill.mac(in, sizeof(in), c.target);
        uint8_t payload[PAYLOAD];
        if (open_cell(keys, c.digest, c.target, payload)) c.target[31] ^= 1;     // must not look like a cell
        c.fresh = i >= known;
        out.push_back(c);
    }
}

} // namespace ndb
