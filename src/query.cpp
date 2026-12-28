#include "query.hpp"
#include "text.hpp"

#include <algorithm>
#include <map>
#include <new>

namespace ndb {

namespace {

// ---------------------------------------------------------------- tokens

struct Token {
    enum Kind { Word, Str, Sym };
    Kind kind = Word;
    SecBytes text;
};
using Tokens = std::vector<Token, SecureAllocator<Token>>;

inline bool is_sym_char(uint8_t c) {
    return c == '(' || c == ')' || c == ',' || c == ';' || c == '=' || c == '!' || c == '<' || c == '>';
}
inline int hex_value(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Splits a line into tokens. Quoted strings are unescaped here; nothing is trimmed,
// folded or normalized. Returns false with a reason if the line is not acceptable.
bool tokenize(const SecBytes& line, Tokens& out, std::string& err) {
    out.clear();
    const uint8_t* s = line.data();
    const size_t n = line.size();
    if (!utf8_valid(s, n, false)) { err = "the statement is not well-formed UTF-8"; return false; }
    size_t i = 0;
    while (i < n && (s[i] == ' ' || s[i] == '\t')) ++i;
    if (i < n && s[i] == '#') return true;                 // comment line
    while (i < n) {
        uint8_t c = s[i];
        if (c == ' ' || c == '\t') { ++i; continue; }
        if (c < 0x20 || c == 0x7F) { err = "control character in the statement (use an escape inside quotes)"; return false; }
        if (c == '"') {
            Token t;
            t.kind = Token::Str;
            ++i;
            bool closed = false;
            while (i < n) {
                c = s[i];
                if (c == '"') { closed = true; ++i; break; }
                if (c < 0x20 || c == 0x7F) { err = "raw control character inside quotes (use \\n, \\t or \\u{...})"; return false; }
                if (c != '\\') { t.text.push_back(c); ++i; continue; }
                if (i + 1 >= n) { err = "unfinished escape sequence"; return false; }
                const uint8_t e = s[i + 1];
                i += 2;
                if (e == '\\') t.text.push_back('\\');
                else if (e == '"') t.text.push_back('"');
                else if (e == 'n') t.text.push_back('\n');
                else if (e == 'r') t.text.push_back('\r');
                else if (e == 't') t.text.push_back('\t');
                else if (e == '0') t.text.push_back(0);
                else if (e == 'u') {
                    if (i >= n || s[i] != '{') { err = "\\u must be written as \\u{hex}"; return false; }
                    ++i;
                    uint32_t cp = 0;
                    int digits = 0;
                    while (i < n && s[i] != '}') {
                        const int h = hex_value(s[i]);
                        if (h < 0 || digits >= 6) { err = "invalid \\u{...} escape"; return false; }
                        cp = cp * 16 + uint32_t(h);
                        ++digits;
                        ++i;
                    }
                    if (i >= n || digits == 0) { err = "invalid \\u{...} escape"; return false; }
                    ++i;
                    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) { err = "\\u{...} is not a Unicode scalar value"; return false; }
                    utf8_append(t.text, cp);
                } else { err = "unknown escape sequence"; return false; }
            }
            if (!closed) { err = "unterminated quoted string"; return false; }
            out.push_back(std::move(t));
            continue;
        }
        if (is_sym_char(c)) {
            Token t;
            t.kind = Token::Sym;
            t.text.push_back(c);
            ++i;
            if ((c == '!' || c == '<' || c == '>') && i < n && s[i] == '=') { t.text.push_back('='); ++i; }
            else if (c == '!') { err = "'!' must be followed by '='"; return false; }
            out.push_back(std::move(t));
            continue;
        }
        Token t;
        t.kind = Token::Word;
        while (i < n) {
            c = s[i];
            if (c == ' ' || c == '\t' || c == '"' || is_sym_char(c) || c < 0x20 || c == 0x7F) break;
            t.text.push_back(c);
            ++i;
        }
        out.push_back(std::move(t));
    }
    return true;
}

bool word_is(const Token& t, const char* kw) {
    if (t.kind != Token::Word) return false;
    size_t i = 0;
    for (; kw[i]; ++i) {
        if (i >= t.text.size()) return false;
        uint8_t c = t.text[i];
        if (c >= 'a' && c <= 'z') c = uint8_t(c - 'a' + 'A');
        if (c != uint8_t(kw[i])) return false;
    }
    return i == t.text.size();
}
bool sym_is(const Token& t, const char* s) {
    if (t.kind != Token::Sym) return false;
    size_t i = 0;
    for (; s[i]; ++i) if (i >= t.text.size() || t.text[i] != uint8_t(s[i])) return false;
    return i == t.text.size();
}

// ---------------------------------------------------------------- conditions

enum Op { EQ, NE, LT, LE, GT, GE };
enum Tri : int { TF = 0, TU = 1, TT = 2 };

struct Atom {
    enum Kind { Cmp, Has, IsType };
    Kind kind = Cmp;
    SecBytes attr;
    Op op = EQ;
    Value lit;
    uint8_t type = 0;
    bool is_not = false;
    // Among the entities whose whole condition is undetermined (Cmp only):
    uint64_t missing = 0;      // ... those lacking this attribute
    uint64_t mismatch = 0;     // ... those whose value has another type
};
struct Node {
    enum Kind { Leaf, And, Or, Not };
    Kind kind = Leaf;
    int a = -1, b = -1, atom = -1;
};
struct Cond {
    std::vector<Atom, SecureAllocator<Atom>> atoms;
    std::vector<Node> nodes;
    int root = -1;
};

struct Parser {
    const Tokens& t;
    size_t pos = 0;
    std::string err;
    explicit Parser(const Tokens& tokens) : t(tokens) {}
    bool at_end() const { return pos >= t.size(); }
    const Token* peek() const { return at_end() ? nullptr : &t[pos]; }
    bool fail(const std::string& why) { if (err.empty()) err = why; return false; }
    bool accept_word(const char* kw) { if (!at_end() && word_is(t[pos], kw)) { ++pos; return true; } return false; }
    bool accept_sym(const char* s) { if (!at_end() && sym_is(t[pos], s)) { ++pos; return true; } return false; }
};

bool take_name(Parser& p, SecBytes& out, const char* what) {
    const Token* tk = p.peek();
    if (!tk || tk->kind == Token::Sym) return p.fail(std::string("expected ") + what);
    std::string why;
    if (!valid_name(Bytes(tk->text), &why)) return p.fail(std::string(what) + ": " + why);
    out = tk->text;
    ++p.pos;
    return true;
}

// Integers are written bare, strings always in quotes, NULL as the bare word NULL.
// Unquoted text is never taken as a string: types are explicit.
bool take_value(Parser& p, Value& v, bool allow_null) {
    const Token* tk = p.peek();
    if (!tk || tk->kind == Token::Sym) return p.fail("expected a value: an integer, a \"quoted string\" or NULL");
    if (tk->kind == Token::Str) {
        v.type = T_STR;
        v.s = tk->text;
        std::string why;
        if (!valid_value(v, &why)) return p.fail(why);
        ++p.pos;
        return true;
    }
    if (word_is(*tk, "NULL")) {
        if (!allow_null) return p.fail("NULL cannot be compared; use IS NULL / IS NOT NULL");
        v.type = T_NULL;
        ++p.pos;
        return true;
    }
    int64_t i = 0;
    if (!parse_i64(tk->text.data(), tk->text.size(), &i))
        return p.fail("not a 64-bit integer (range -9223372036854775808 to 9223372036854775807); "
                      "write strings in double quotes");
    v.type = T_INT;
    v.i = i;
    ++p.pos;
    return true;
}

int parse_or(Parser& p, Cond& c, int depth);

int add_node(Cond& c, Node::Kind kind, int a, int b, int atom) {
    Node nd;
    nd.kind = kind;
    nd.a = a;
    nd.b = b;
    nd.atom = atom;
    c.nodes.push_back(nd);
    return int(c.nodes.size()) - 1;
}

int parse_primary(Parser& p, Cond& c, int depth) {
    if (depth > 64) { p.fail("the condition is nested too deeply"); return -1; }
    if (p.accept_sym("(")) {
        int inner = parse_or(p, c, depth + 1);
        if (inner < 0) return -1;
        if (!p.accept_sym(")")) { p.fail("expected ')'"); return -1; }
        return inner;
    }
    Atom at;
    if (p.accept_word("HAS")) {
        at.kind = Atom::Has;
        if (!take_name(p, at.attr, "an attribute name after HAS")) return -1;
    } else {
        if (!take_name(p, at.attr, "an attribute name")) return -1;
        if (p.accept_word("IS")) {
            at.kind = Atom::IsType;
            at.is_not = p.accept_word("NOT");
            if (p.accept_word("INT") || p.accept_word("INTEGER")) at.type = T_INT;
            else if (p.accept_word("STRING") || p.accept_word("STR")) at.type = T_STR;
            else if (p.accept_word("NULL")) at.type = T_NULL;
            else { p.fail("expected INT, STRING or NULL after IS"); return -1; }
        } else {
            at.kind = Atom::Cmp;
            if (p.accept_sym("=")) at.op = EQ;
            else if (p.accept_sym("!=")) at.op = NE;
            else if (p.accept_sym("<=")) at.op = LE;
            else if (p.accept_sym(">=")) at.op = GE;
            else if (p.accept_sym("<")) at.op = LT;
            else if (p.accept_sym(">")) at.op = GT;
            else { p.fail("expected a comparison (=, !=, <, <=, >, >=) or IS"); return -1; }
            if (!take_value(p, at.lit, false)) return -1;
        }
    }
    c.atoms.push_back(std::move(at));
    return add_node(c, Node::Leaf, -1, -1, int(c.atoms.size()) - 1);
}

int parse_not(Parser& p, Cond& c, int depth) {
    if (depth > 64) { p.fail("the condition is nested too deeply"); return -1; }
    if (p.accept_word("NOT")) {
        int inner = parse_not(p, c, depth + 1);
        if (inner < 0) return -1;
        return add_node(c, Node::Not, inner, -1, -1);
    }
    return parse_primary(p, c, depth);
}

int parse_and(Parser& p, Cond& c, int depth) {
    int left = parse_not(p, c, depth);
    while (left >= 0 && p.accept_word("AND")) {
        int right = parse_not(p, c, depth);
        if (right < 0) return -1;
        left = add_node(c, Node::And, left, right, -1);
    }
    return left;
}

int parse_or(Parser& p, Cond& c, int depth) {
    int left = parse_and(p, c, depth);
    while (left >= 0 && p.accept_word("OR")) {
        int right = parse_and(p, c, depth);
        if (right < 0) return -1;
        left = add_node(c, Node::Or, left, right, -1);
    }
    return left;
}

// Parses an optional "WHERE cond". Returns false on a syntax error.
bool parse_where(Parser& p, Cond& c, bool* present) {
    *present = false;
    if (!p.accept_word("WHERE")) return true;
    *present = true;
    c.root = parse_or(p, c, 0);
    return c.root >= 0;
}

// ---------------------------------------------------------------- evaluation

// Attributes of the entity being examined, fetched from the network at most once each.
struct EntityCache {
    struct Item {
        SecBytes attr;
        bool found = false;
        Value value;
    };
    std::vector<Item, SecureAllocator<Item>> items;
};

const EntityCache::Item& fetch(Archive& a, const SecBytes& id, const EntityRef& ref, const SecBytes& attr,
                               EntityCache& cache) {
    for (const EntityCache::Item& it : cache.items)
        if (it.attr == attr) return it;
    cache.items.emplace_back();
    EntityCache::Item& it = cache.items.back();
    it.attr = attr;
    it.found = a.lookup(Bytes(id), ref, Bytes(attr), &it.value);
    return it;
}

int compare_values(const Value& x, const Value& y) {     // same type guaranteed by the caller
    if (x.type == T_INT) return x.i < y.i ? -1 : (x.i > y.i ? 1 : 0);
    const size_t m = x.s.size() < y.s.size() ? x.s.size() : y.s.size();
    const int c = m ? std::memcmp(x.s.data(), y.s.data(), m) : 0;
    if (c != 0) return c < 0 ? -1 : 1;
    return x.s.size() < y.s.size() ? -1 : (x.s.size() > y.s.size() ? 1 : 0);
}

// reason: 0 decided, 1 attribute missing, 2 value of another type
Tri eval_atom(Archive& a, const SecBytes& id, const EntityRef& ref, const Atom& at, EntityCache& cache, int* reason) {
    const EntityCache::Item& it = fetch(a, id, ref, at.attr, cache);
    *reason = 0;
    switch (at.kind) {
        case Atom::Has:
            return it.found ? TT : TF;
        case Atom::IsType:
            if (!it.found) return TF;
            return ((it.value.type == at.type) != at.is_not) ? TT : TF;
        case Atom::Cmp:
        default: {
            if (!it.found) { *reason = 1; return TU; }
            if (it.value.type != at.lit.type) { *reason = 2; return TU; }
            const int c = compare_values(it.value, at.lit);
            bool r = false;
            switch (at.op) {
                case EQ: r = c == 0; break;
                case NE: r = c != 0; break;
                case LT: r = c < 0; break;
                case LE: r = c <= 0; break;
                case GT: r = c > 0; break;
                case GE: r = c >= 0; break;
            }
            return r ? TT : TF;
        }
    }
}

// Kleene three-valued logic. Every atom is evaluated on the same entity. When the whole
// condition is undetermined for the entity, each comparison that could not be decided
// records why.
Tri eval_cond(Archive& a, const SecBytes& id, const EntityRef& ref, Cond& c, EntityCache& cache) {
    using Ints = std::vector<int, WipingAllocator<int>>;      // what the comparisons said about stored values
    Ints at(c.atoms.size()), why(c.atoms.size());
    for (size_t i = 0; i < c.atoms.size(); ++i) at[i] = eval_atom(a, id, ref, c.atoms[i], cache, &why[i]);
    Ints val(c.nodes.size());
    for (size_t i = 0; i < c.nodes.size(); ++i) {              // children precede parents
        const Node& nd = c.nodes[i];
        switch (nd.kind) {
            case Node::Leaf: val[i] = at[size_t(nd.atom)]; break;
            case Node::And:  val[i] = std::min(val[size_t(nd.a)], val[size_t(nd.b)]); break;
            case Node::Or:   val[i] = std::max(val[size_t(nd.a)], val[size_t(nd.b)]); break;
            case Node::Not:  val[i] = 2 - val[size_t(nd.a)]; break;
        }
    }
    const Tri result = Tri(val[size_t(c.root)]);
    if (result == TU) {
        for (size_t i = 0; i < c.atoms.size(); ++i) {
            if (why[i] == 1) ++c.atoms[i].missing;
            else if (why[i] == 2) ++c.atoms[i].mismatch;
        }
    }
    return result;
}

struct ScanStats {
    uint64_t total = 0, selected = 0, unknown = 0;
};

// Visits every entity; calls on_selected for those whose condition is TRUE (or all of
// them when there is no condition).
template <class Fn>
void scan(Archive& a, Cond* cond, ScanStats& st, Fn&& on_selected) {
    EntityCache cache;
    a.for_each_entity([&](const SecBytes& id, const EntityRef& ref) {
        cache.items.clear();
        ++st.total;
        Tri r = TT;
        if (cond) r = eval_cond(a, id, ref, *cond, cache);
        if (r == TU) ++st.unknown;
        if (r != TT) return;
        ++st.selected;
        on_selected(id, ref, cache);
    });
}

// ---------------------------------------------------------------- output helpers

void put(SecBytes& out, const char* s) { append(out, s); }
void put(SecBytes& out, const std::string& s) { append(out, s.data(), s.size()); }
void put_u(SecBytes& out, uint64_t v) { append_u64(out, v); }
void put_q(SecBytes& out, Bytes s, bool ascii) { append_quoted(out, s.p, s.n, ascii); }
void put_value(SecBytes& out, const Value& v, bool ascii) {
    if (v.type == T_INT) append_i64(out, v.i);
    else if (v.type == T_STR) append_quoted(out, v.s.data(), v.s.size(), ascii);
    else put(out, "NULL");
}
void put_seconds(SecBytes& out, double s) {
    if (s < 0) s = 0;
    const uint64_t ms = uint64_t(s * 1000.0 + 0.5);
    put_u(out, ms / 1000);
    out.push_back('.');
    const uint64_t frac = ms % 1000;
    out.push_back(uint8_t('0' + frac / 100));
    out.push_back(uint8_t('0' + (frac / 10) % 10));
    out.push_back(uint8_t('0' + frac % 10));
    put(out, " s");
}
const char* plural(uint64_t n, const char* one, const char* many) { return n == 1 ? one : many; }
// Non-negative number with three decimals (statistics only; never used for stored data).
void put_fixed3(SecBytes& out, double x) {
    if (x < 0) x = 0;
    const uint64_t m = uint64_t(x * 1000.0 + 0.5);
    put_u(out, m / 1000);
    out.push_back('.');
    out.push_back(uint8_t('0' + (m % 1000) / 100));
    out.push_back(uint8_t('0' + (m % 100) / 10));
    out.push_back(uint8_t('0' + m % 10));
}

void put_commit(SecBytes& out, const CommitReport& r, const std::string& state) {
    put(out, "generation ");
    put_u(out, r.generation);
    put(out, ", ");
    put_u(out, r.cells);
    put(out, plural(r.cells, " cell", " cells"));
    put(out, r.rebuilt ? ", rebuilt from zero" : ", incremental");
    put(out, ", ");
    put_u(out, r.epochs);
    put(out, plural(r.epochs, " epoch", " epochs"));
    if (r.scrubbed) {
        put(out, ", ");
        put_u(out, r.scrubbed);
        put(out, " scrubbed");
    }
    put(out, ", ");
    put_seconds(out, r.t_total);
    put(out, ", state ");
    put(out, state);
    if (!r.note.empty()) {
        put(out, " (");
        put(out, r.note);
        put(out, ")");
    }
}

void put_undetermined(SecBytes& out, const Cond& c, const ScanStats& st, bool ascii) {
    if (st.unknown == 0) return;
    put(out, "  undetermined, hence not selected: ");
    put_u(out, st.unknown);
    put(out, plural(st.unknown, " entity", " entities"));
    put(out, " (");
    bool first = true;
    for (const Atom& at : c.atoms) {
        if (at.kind != Atom::Cmp || (at.missing == 0 && at.mismatch == 0)) continue;
        if (!first) put(out, "; ");
        first = false;
        put_q(out, Bytes(at.attr), ascii);
        put(out, ": missing in ");
        put_u(out, at.missing);
        put(out, ", other type in ");
        put_u(out, at.mismatch);
    }
    put(out, ")\n");
}

const char HELP_TEXT[] =
    "OK statements (one per line; keywords are case-insensitive; '#' starts a comment line)\n"
    "  names   entity ids and attribute names: bare words or \"quoted strings\"\n"
    "  values  integers (64-bit signed), \"quoted strings\" (UTF-8), NULL\n"
    "          escapes inside quotes: \\\\ \\\" \\n \\r \\t \\0 \\u{HEX}\n"
    "  CREATE id                      create an entity without attributes\n"
    "  SET id attr = value            insert or overwrite (creates the entity if needed)\n"
    "  INSERT id attr = value         insert only; refuses to overwrite\n"
    "  UPDATE id attr = value         overwrite only; refuses to create\n"
    "  DELETE id attr                 remove one attribute\n"
    "  DROP id                        remove an entity and all its attributes\n"
    "  GET id attr | GET id           one value | all attributes of an entity\n"
    "  EXISTS id [attr]               existence test\n"
    "  ENTITIES | ATTRIBUTES          complete list of entities | attribute names with counts\n"
    "  FIND [WHERE cond] [SHOW attr, attr ...]\n"
    "  COUNT [WHERE cond]\n"
    "  SUM attr [WHERE cond] | AVG ... | MIN ... | MAX ...\n"
    "  cond    attr = v | != | < | <= | > | >= ;  HAS attr ;  attr IS [NOT] INT|STRING|NULL ;\n"
    "          NOT, AND, OR, parentheses. A comparison with a missing attribute or a value of\n"
    "          another type is undetermined; only entities whose condition is true are selected.\n"
    "  BEGIN | COMMIT | ROLLBACK      group changes into one commit\n"
    "  VACUUM                         retrain from zero (removes residue of deleted data)\n"
    "  VERIFY | STATS | REKEY | HELP | EXIT\n";

} // namespace

// ---------------------------------------------------------------- session

Session::Session(Archive& archive, const SessionOptions& opts, NewPassphrase new_passphrase)
    : a_(archive), opts_(opts), new_passphrase_(std::move(new_passphrase)) {}

void Session::finish(SecBytes& out) {
    if (!in_tx_) return;
    const size_t n = a_.staged_ops();
    a_.rollback();
    in_tx_ = false;
    refused_in_tx_ = 0;
    put(out, "OK end of input: the open transaction was discarded (");
    put_u(out, n);
    put(out, plural(n, " staged operation", " staged operations"));
    put(out, " not committed)\n");
}

Outcome Session::refuse_line(const char* why, SecBytes& out) {
    put(out, "INVALID ");
    put(out, why);
    put(out, "\n");
    if (in_tx_) ++refused_in_tx_;
    return Outcome::Invalid;
}

Outcome Session::execute(const SecBytes& line, SecBytes& out) {
    const size_t start = out.size();
    // Room for the longest answer of the handler below, taken while nothing has been done yet:
    // reporting that memory ran out must not need memory.
    if (out.capacity() - start < 512) out.reserve(std::max(start + 512, 2 * out.capacity()));
    const uint64_t generation_before = a_.generation();
    const bool tx_before = in_tx_;                    // COMMIT leaves the transaction before it starts to work
    Outcome oc;
    try {
        oc = execute_statement(line, out);
    } catch (const std::bad_alloc&) {
        // Memory ran out in the middle of a statement. Say exactly what is known to be true.
        if (out.size() > start) {
            secure_zero(out.data() + start, out.size() - start);
            out.resize(start);
        }
        const bool had_tx = tx_before || in_tx_;
        in_tx_ = false;
        refused_in_tx_ = 0;
        a_.rollback();
        if (a_.failed()) {
            put(out, a_.commit_in_doubt()
                         ? "ARCHIVE_ERROR memory ran out while the archive file was being replaced, before the outcome could be "
                           "checked: the file is either the previous or the new state; this session cannot tell which and gives "
                           "no further answers; reopen the archive (the generation and state id printed at open tell)\n"
                         : "ARCHIVE_ERROR memory ran out while an archive error was being reported; the archive is not reliable "
                           "and no further answers will be given\n");
            oc = Outcome::ArchiveError;
        } else if (a_.generation() != generation_before) {
            put(out, "COMMITTED the change was acquired (generation ");
            put_u(out, a_.generation());
            put(out, ", state ");
            char state[17];
            a_.state_id_hex(state);
            put(out, state);
            put(out, "); its report could not be composed for lack of memory");
            if (a_.last_commit_unconfirmed()) put(out, "; durability not confirmed");
            put(out, "\n");
            oc = Outcome::Committed;
        } else {
            put(out, "REJECTED not enough memory to execute this statement; the archive is unchanged");
            if (had_tx) put(out, " and the open transaction was discarded");
            put(out, "\n");
            oc = Outcome::Rejected;
        }
    }
    // The frames of everything that ran for this statement are dead now, but still hold
    // what they handled: names, values, intermediate results.
    scrub_stack();
    return oc;
}

Outcome Session::execute_statement(const SecBytes& line, SecBytes& out) {
    const bool was_in_tx = in_tx_;
    bool is_query = false;
    const size_t start = out.size();
    Outcome oc = run(line, out, is_query);
    if (oc == Outcome::NotFound && opts_.confirm_absence) {
        try {
            a_.reauthenticate();
        } catch (const ArchiveError& e) {
            // the answer "absent" cannot be trusted: withdraw it
            secure_zero(out.data() + start, out.size() - start);
            out.resize(start);
            in_tx_ = false;
            refused_in_tx_ = 0;
            a_.rollback();
            put(out, "ARCHIVE_ERROR ");
            put(out, e.what());
            put(out, "; the archive is not reliable and no further answers will be given\n");
            return Outcome::ArchiveError;
        }
    }
    if (was_in_tx && in_tx_) {
        // Queries never see staged changes; say so every time. Count what was refused.
        if (is_query && a_.staged_ops() > 0 && (oc == Outcome::Ok || oc == Outcome::NotFound)) {
            put(out, "  note: this answer reads the committed archive; ");
            put_u(out, a_.staged_ops());
            put(out, plural(a_.staged_ops(), " staged operation is", " staged operations are"));
            put(out, " not included\n");
        }
        if (oc == Outcome::Invalid || oc == Outcome::Exists || oc == Outcome::Rejected || (oc == Outcome::NotFound && !is_query))
            ++refused_in_tx_;
    }
    return oc;
}

Outcome Session::run(const SecBytes& line, SecBytes& out, bool& is_query) {
    const bool ascii = opts_.ascii;
    const size_t mark = out.size();
    Tokens toks;
    std::string err;
    auto invalid = [&](const std::string& why) {
        put(out, "INVALID ");
        put(out, why);
        put(out, "\n");
        return Outcome::Invalid;
    };
    if (!tokenize(line, toks, err)) return invalid(err);
    if (!toks.empty() && sym_is(toks.back(), ";")) toks.pop_back();
    if (toks.empty()) return Outcome::Empty;

    Parser p(toks);
    auto done = [&]() { return p.at_end() || p.fail("unexpected text after the statement"); };

    // A commit that was rejected. When the rejection ended the session (the file on disk is
    // no longer the image this session knows) the outcome is an archive error.
    auto rejected = [&](const CommitReport& r) {
        put(out, "REJECTED ");
        put(out, r.reason);
        if (r.session_ended) {
            in_tx_ = false;
            refused_in_tx_ = 0;
            put(out, "; nothing was written and this session gives no further answers\n");
            return Outcome::ArchiveError;
        }
        put(out, "; the archive is unchanged\n");
        return Outcome::Rejected;
    };

    // Reports the result of staging one mutation, then commits it unless a transaction is open.
    auto finish_mutation = [&](const StageResult& sr, const std::function<void()>& describe,
                               const char* exists_hint, const char* missing_hint) {
        switch (sr.code) {
            case StageCode::Invalid:
                return invalid(sr.detail);
            case StageCode::Limit:
                put(out, "REJECTED limit reached: ");
                put(out, sr.detail);
                put(out, "; nothing was changed\n");
                return Outcome::Rejected;
            case StageCode::Exists:
                put(out, "EXISTS ");
                describe();
                put(out, " already exists");
                if (in_tx_) put(out, " in the staged state of the open transaction");
                put(out, exists_hint);
                put(out, "; nothing was changed\n");
                return Outcome::Exists;
            case StageCode::NoEntity:
            case StageCode::NoAttribute:
                put(out, "NOT_FOUND ");
                describe();
                put(out, sr.code == StageCode::NoEntity ? ": the entity does not exist" : ": the entity has no such attribute");
                if (in_tx_) put(out, " in the staged state of the open transaction");
                put(out, missing_hint);
                put(out, "; nothing was changed\n");
                return Outcome::NotFound;
            case StageCode::Unchanged:
                put(out, "UNCHANGED ");
                describe();
                put(out, " already has this value\n");
                return Outcome::Unchanged;
            case StageCode::Ok:
                break;
        }
        if (in_tx_) {
            put(out, "STAGED ");
            describe();
            if (sr.entity_created) put(out, " (new entity)");
            if (sr.replaced) put(out, " (replaces the stored value)");
            put(out, "; not acquired until COMMIT\n");
            return Outcome::Staged;
        }
        const CommitReport r = a_.commit();
        if (r.kind == CommitReport::Committed) {
            put(out, "COMMITTED ");
            describe();
            if (sr.entity_created) put(out, " (new entity)");
            if (sr.replaced) put(out, " (replaces the stored value)");
            put(out, "; ");
            put_commit(out, r, a_.state_id());
            put(out, "\n");
            return Outcome::Committed;
        }
        if (r.kind == CommitReport::NoChange) {
            put(out, "UNCHANGED ");
            describe();
            put(out, ": nothing to commit\n");
            return Outcome::Unchanged;
        }
        return rejected(r);
    };

    try {
        // ---- session control -------------------------------------------------------------
        if (p.accept_word("HELP")) {
            if (!done()) return invalid(p.err);
            put(out, HELP_TEXT);
            return Outcome::Ok;
        }
        if (p.accept_word("EXIT") || p.accept_word("QUIT")) {
            if (!done()) return invalid(p.err);
            return Outcome::Exit;
        }
        if (p.accept_word("BEGIN")) {
            if (!done()) return invalid(p.err);
            if (in_tx_) return invalid("a transaction is already open");
            in_tx_ = true;
            refused_in_tx_ = 0;
            put(out, "OK transaction started; changes are staged until COMMIT\n");
            return Outcome::Ok;
        }
        if (p.accept_word("ROLLBACK")) {
            if (!done()) return invalid(p.err);
            if (!in_tx_) return invalid("no transaction is open");
            const size_t n = a_.staged_ops();
            a_.rollback();
            in_tx_ = false;
            refused_in_tx_ = 0;
            put(out, "OK rolled back ");
            put_u(out, n);
            put(out, plural(n, " staged operation", " staged operations"));
            put(out, "; the archive is unchanged\n");
            return Outcome::Ok;
        }
        if (p.accept_word("COMMIT")) {
            if (!done()) return invalid(p.err);
            if (!in_tx_) return invalid("no transaction is open");
            const size_t n = a_.staged_ops();
            const size_t refused = refused_in_tx_;
            in_tx_ = false;
            refused_in_tx_ = 0;
            const CommitReport r = a_.commit();
            if (r.kind == CommitReport::Committed) {
                put(out, "COMMITTED ");
                put_u(out, n);
                put(out, plural(n, " staged operation", " staged operations"));
                if (refused) {
                    put(out, " (");
                    put_u(out, refused);
                    put(out, plural(refused, " statement of this transaction was refused and is", " statements of this transaction were refused and are"));
                    put(out, " not part of it)");
                }
                put(out, "; ");
                put_commit(out, r, a_.state_id());
                put(out, "\n");
                return Outcome::Committed;
            }
            // Every outcome of COMMIT says how much was staged and how much had been refused.
            auto put_refused = [&]() {
                if (!refused) return;
                put(out, " (");
                put_u(out, refused);
                put(out, plural(refused, " statement of this transaction was refused", " statements of this transaction were refused"));
                put(out, ")");
            };
            if (r.kind == CommitReport::NoChange) {
                put(out, "UNCHANGED nothing to commit");
                if (n) {
                    put(out, ": the ");
                    put_u(out, n);
                    put(out, plural(n, " staged operation leaves", " staged operations leave"));
                    put(out, " the archive as it was");
                }
                put_refused();
                put(out, "\n");
                return Outcome::Unchanged;
            }
            put(out, "REJECTED ");
            put(out, r.reason);
            put(out, r.session_ended ? "; nothing was written; the " : "; the archive is unchanged and the ");
            put_u(out, n);
            put(out, plural(n, " staged operation was", " staged operations were"));
            put(out, " discarded");
            put_refused();
            if (r.session_ended) {                     // in_tx_ and refused_in_tx_ were cleared before the commit
                put(out, "; this session gives no further answers\n");
                return Outcome::ArchiveError;
            }
            put(out, "\n");
            return Outcome::Rejected;
        }

        // ---- mutations -------------------------------------------------------------------
        if (p.accept_word("CREATE")) {
            SecBytes id;
            if (!take_name(p, id, "an entity id") || !done()) return invalid(p.err);
            const StageResult sr = a_.stage_create(Bytes(id));
            return finish_mutation(sr, [&]() { put(out, sr.code == StageCode::Ok ? "created entity " : "entity "); put_q(out, Bytes(id), ascii); },
                                   " (CREATE refuses to replace an entity)", "");
        }
        if (p.accept_word("DROP")) {
            SecBytes id;
            if (!take_name(p, id, "an entity id") || !done()) return invalid(p.err);
            const StageResult sr = a_.stage_drop(Bytes(id));
            return finish_mutation(sr, [&]() { put(out, "dropped entity "); put_q(out, Bytes(id), ascii); }, "", "");
        }
        {
            WriteMode mode = WriteMode::Upsert;
            const char* verb = nullptr;
            if (p.accept_word("SET")) { mode = WriteMode::Upsert; verb = "set "; }
            else if (p.accept_word("INSERT")) { mode = WriteMode::InsertOnly; verb = "inserted "; }
            else if (p.accept_word("UPDATE")) { mode = WriteMode::UpdateOnly; verb = "updated "; }
            if (verb) {
                SecBytes id, attr;
                Value v;
                if (!take_name(p, id, "an entity id") || !take_name(p, attr, "an attribute name")) return invalid(p.err);
                if (!p.accept_sym("=")) return invalid("expected '=' between the attribute and the value");
                if (!take_value(p, v, true) || !done()) return invalid(p.err);
                const StageResult sr = a_.stage_set(Bytes(id), Bytes(attr), v, mode);
                return finish_mutation(
                    sr,
                    [&]() {
                        if (sr.code == StageCode::Ok) put(out, verb);
                        put_q(out, Bytes(id), ascii);
                        put(out, ".");
                        put_q(out, Bytes(attr), ascii);
                        if (sr.code == StageCode::Ok) { put(out, " = "); put_value(out, v, ascii); }
                    },
                    " (INSERT refuses to overwrite; use UPDATE or SET)", " (UPDATE refuses to create; use INSERT or SET)");
            }
        }
        if (p.accept_word("DELETE") || p.accept_word("DEL")) {
            SecBytes id, attr;
            if (!take_name(p, id, "an entity id") || !take_name(p, attr, "an attribute name") || !done()) return invalid(p.err);
            const StageResult sr = a_.stage_delete(Bytes(id), Bytes(attr));
            return finish_mutation(
                sr,
                [&]() {
                    if (sr.code == StageCode::Ok) put(out, "deleted ");
                    put_q(out, Bytes(id), ascii);
                    put(out, ".");
                    put_q(out, Bytes(attr), ascii);
                },
                "", "");
        }

        // ---- maintenance -----------------------------------------------------------------
        if (p.accept_word("VACUUM")) {
            if (!done()) return invalid(p.err);
            if (in_tx_) return invalid("VACUUM is not allowed inside a transaction");
            const CommitReport r = a_.vacuum();
            if (r.kind == CommitReport::Committed) {
                put(out, "COMMITTED vacuum: weights retrained from zero from the current content; ");
                put_commit(out, r, a_.state_id());
                put(out, "\n");
                return Outcome::Committed;
            }
            return rejected(r);
        }
        if (p.accept_word("REKEY")) {
            if (!done()) return invalid(p.err);
            if (in_tx_) return invalid("REKEY is not allowed inside a transaction");
            SecBytes np;
            std::string why;
            if (!new_passphrase_ || !new_passphrase_(np, &why))
                return invalid(why.empty() ? "no new passphrase was supplied" : "the new passphrase was not accepted: " + why);
            const CommitReport r = a_.rekey(np, a_.stats().kdf_logN);
            if (r.kind == CommitReport::Committed) {
                put(out, "COMMITTED rekey: new salt and keys, weights retrained from zero; ");
                put_commit(out, r, a_.state_id());
                put(out, "\n");
                return Outcome::Committed;
            }
            return rejected(r);
        }
        if (p.accept_word("VERIFY")) {
            if (!done()) return invalid(p.err);
            is_query = true;
            uint64_t reads = 0;
            const Root r = a_.verify(&reads);
            put(out, "OK verified: ");
            put_u(out, r.n_entities);
            put(out, plural(r.n_entities, " entity, ", " entities, "));
            put_u(out, r.n_cells);
            put(out, " cells, every cell opened and every back-pointer matched (");
            put_u(out, reads);
            put(out, " network reads)\n");
            return Outcome::Ok;
        }
        if (p.accept_word("STATS")) {
            if (!done()) return invalid(p.err);
            is_query = true;
            const Stats s = a_.stats();
            put(out, "OK statistics\n  archive id: ");
            put(out, a_.archive_id());
            put(out, ", state ");
            put(out, a_.state_id());
            put(out, "\n  generation: ");
            put_u(out, s.generation);
            put(out, " (key epoch ");
            put_u(out, s.epoch);
            put(out, ")");
            put(out, "\n  network: ");
            put_u(out, s.shape.rows());
            put(out, " input rows (");
            put_u(out, s.shape.k);
            put(out, " blocks x ");
            put_u(out, s.shape.R());
            put(out, "), ");
            put_u(out, s.shape.k);
            put(out, " active inputs per read, 32 output neurons of one byte each, 16-bit weights\n  persistent size: ");
            put_u(out, s.file_bytes);
            put(out, " bytes (header 128 + weights ");
            put_u(out, s.shape.weight_bytes());
            put(out, " + authentication code 32)\n  live cells: ");
            put_u(out, s.root.n_cells);
            put(out, " of at most ");
            put_u(out, s.shape.capacity());
            put(out, " at this size; entities: ");
            put_u(out, s.root.n_entities);
            put(out, "; scrubbed since last rebuild: ");
            put_u(out, s.root.n_scrubbed);
            put(out, "; filler cells: ");
            put_u(out, s.fillers);
            put(out, "\n  load: ");
            put_fixed3(out, s.load);
            put(out, " live cells per input row (");
            put_fixed3(out, s.trained_load);
            put(out, " with fillers); each weight row is shared by about ");
            put_fixed3(out, s.trained_load * double(s.shape.k));
            put(out, " trained cells\n  weights: largest magnitude ");
            put_u(out, uint64_t(s.max_abs_weight));
            put(out, " of ");
            put_u(out, uint64_t(W_LIMIT));
            put(out, ", rms ");
            put_fixed3(out, s.weight_rms);
            put(out, "\n  key derivation: scrypt N=2^");
            put_u(out, s.kdf_logN);
            put(out, ", r=8, p=1\n  sensitive allocations: ");
            put_u(out, secure_stats().allocations.load());
            put(out, ", page-lock refusals: ");
            put_u(out, secure_stats().lock_failures.load());
            put(out, "\n  network reads this session: ");
            put_u(out, a_.reads());
            put(out, "\n  staged operations: ");
            put_u(out, s.staged_ops);
            put(out, "\n");
            return Outcome::Ok;
        }

        // ---- point queries ---------------------------------------------------------------
        if (p.accept_word("GET")) {
            SecBytes id, attr;
            if (!take_name(p, id, "an entity id")) return invalid(p.err);
            is_query = true;
            if (p.at_end()) {
                FactList facts;
                if (!a_.get_all(Bytes(id), &facts)) {
                    put(out, "NOT_FOUND entity ");
                    put_q(out, Bytes(id), ascii);
                    put(out, " does not exist\n");
                    return Outcome::NotFound;
                }
                std::sort(facts.begin(), facts.end(),
                          [](const LogicalFact& x, const LogicalFact& y) { return bytes_less(x.attr, y.attr); });
                put(out, "OK entity ");
                put_q(out, Bytes(id), ascii);
                put(out, " has ");
                put_u(out, facts.size());
                put(out, plural(facts.size(), " attribute\n", " attributes\n"));
                for (const LogicalFact& f : facts) {
                    put(out, "  ");
                    put_q(out, Bytes(f.attr), ascii);
                    put(out, " = ");
                    put_value(out, f.value, ascii);
                    put(out, "\n");
                }
                return Outcome::Ok;
            }
            if (!take_name(p, attr, "an attribute name") || !done()) return invalid(p.err);
            Value v;
            const GetResult g = a_.get(Bytes(id), Bytes(attr), &v);
            if (g == GetResult::NoEntity) {
                put(out, "NOT_FOUND entity ");
                put_q(out, Bytes(id), ascii);
                put(out, " does not exist\n");
                return Outcome::NotFound;
            }
            if (g == GetResult::NoAttribute) {
                put(out, "NOT_FOUND entity ");
                put_q(out, Bytes(id), ascii);
                put(out, " has no attribute ");
                put_q(out, Bytes(attr), ascii);
                put(out, "\n");
                return Outcome::NotFound;
            }
            put(out, "OK ");
            put_q(out, Bytes(id), ascii);
            put(out, ".");
            put_q(out, Bytes(attr), ascii);
            put(out, " = ");
            put_value(out, v, ascii);
            put(out, "\n");
            return Outcome::Ok;
        }
        if (p.accept_word("EXISTS")) {
            SecBytes id, attr;
            if (!take_name(p, id, "an entity id")) return invalid(p.err);
            is_query = true;
            const bool with_attr = !p.at_end();
            if (with_attr && (!take_name(p, attr, "an attribute name") || !done())) return invalid(p.err);
            EntityRef ref;
            if (!a_.entity_exists(Bytes(id), &ref)) {
                put(out, "NOT_FOUND entity ");
                put_q(out, Bytes(id), ascii);
                put(out, " does not exist\n");
                return Outcome::NotFound;
            }
            if (!with_attr) {
                put(out, "OK entity ");
                put_q(out, Bytes(id), ascii);
                put(out, " exists\n");
                return Outcome::Ok;
            }
            Value v;
            if (!a_.lookup(Bytes(id), ref, Bytes(attr), &v)) {
                put(out, "NOT_FOUND entity ");
                put_q(out, Bytes(id), ascii);
                put(out, " has no attribute ");
                put_q(out, Bytes(attr), ascii);
                put(out, "\n");
                return Outcome::NotFound;
            }
            put(out, "OK ");
            put_q(out, Bytes(id), ascii);
            put(out, ".");
            put_q(out, Bytes(attr), ascii);
            put(out, " exists\n");
            return Outcome::Ok;
        }

        // ---- listings --------------------------------------------------------------------
        if (p.accept_word("ENTITIES")) {
            if (!done()) return invalid(p.err);
            is_query = true;
            NameList ids;
            a_.list_entities(&ids);
            std::sort(ids.begin(), ids.end(), bytes_less);
            put(out, "OK ");
            put_u(out, ids.size());
            put(out, plural(ids.size(), " entity (complete list)\n", " entities (complete list)\n"));
            for (const SecBytes& id : ids) {
                put(out, "  ");
                put_q(out, Bytes(id), ascii);
                put(out, "\n");
            }
            return Outcome::Ok;
        }
        if (p.accept_word("ATTRIBUTES")) {
            if (!done()) return invalid(p.err);
            is_query = true;
            struct Counts { uint64_t ints = 0, strs = 0, nulls = 0; };
            struct Less { bool operator()(const SecBytes& x, const SecBytes& y) const { return bytes_less(x, y); } };
            std::map<SecBytes, Counts, Less, SecureAllocator<std::pair<const SecBytes, Counts>>> seen;
            NameList ids;
            a_.list_entities(&ids);
            FactList facts;
            for (const SecBytes& id : ids) {
                if (!a_.get_all(Bytes(id), &facts)) throw ArchiveError("a listed entity cannot be read");
                for (const LogicalFact& f : facts) {
                    Counts& c = seen[f.attr];
                    if (f.value.type == T_INT) ++c.ints;
                    else if (f.value.type == T_STR) ++c.strs;
                    else ++c.nulls;
                }
            }
            put(out, "OK ");
            put_u(out, seen.size());
            put(out, plural(seen.size(), " attribute name across ", " attribute names across "));
            put_u(out, ids.size());
            put(out, plural(ids.size(), " entity\n", " entities\n"));
            for (const auto& kv : seen) {
                put(out, "  ");
                put_q(out, Bytes(kv.first), ascii);
                put(out, ": ");
                put_u(out, kv.second.ints + kv.second.strs + kv.second.nulls);
                put(out, " (integer ");
                put_u(out, kv.second.ints);
                put(out, ", string ");
                put_u(out, kv.second.strs);
                put(out, ", NULL ");
                put_u(out, kv.second.nulls);
                put(out, ")\n");
            }
            return Outcome::Ok;
        }

        // ---- selection and aggregation ---------------------------------------------------
        if (p.accept_word("FIND")) {
            Cond cond;
            bool has_where = false;
            if (!parse_where(p, cond, &has_where)) return invalid(p.err);
            NameList show;
            if (p.accept_word("SHOW")) {
                do {
                    SecBytes nm;
                    if (!take_name(p, nm, "an attribute name after SHOW")) return invalid(p.err);
                    show.push_back(std::move(nm));
                } while (p.accept_sym(","));
            }
            if (!done()) return invalid(p.err);
            is_query = true;
            struct Row { SecBytes id; SecBytes text; };
            std::vector<Row, SecureAllocator<Row>> rows;
            ScanStats st;
            scan(a_, has_where ? &cond : nullptr, st, [&](const SecBytes& id, const EntityRef& ref, EntityCache& cache) {
                rows.emplace_back();
                Row& row = rows.back();
                row.id = id;
                for (const SecBytes& nm : show) {
                    const EntityCache::Item& it = fetch(a_, id, ref, nm, cache);
                    put(row.text, "    ");
                    put_q(row.text, Bytes(nm), ascii);
                    if (it.found) { put(row.text, " = "); put_value(row.text, it.value, ascii); }
                    else put(row.text, " is absent");
                    put(row.text, "\n");
                }
            });
            std::sort(rows.begin(), rows.end(), [](const Row& x, const Row& y) { return bytes_less(x.id, y.id); });
            put(out, "OK ");
            put_u(out, st.selected);
            put(out, " of ");
            put_u(out, st.total);
            put(out, plural(st.total, " entity selected", " entities selected"));
            if (st.unknown) { put(out, ", "); put_u(out, st.unknown); put(out, " undetermined"); }
            put(out, " (complete list)\n");
            for (const Row& row : rows) {
                put(out, "  ");
                put_q(out, Bytes(row.id), ascii);
                put(out, "\n");
                append(out, row.text);
            }
            put_undetermined(out, cond, st, ascii);
            return Outcome::Ok;
        }
        if (p.accept_word("COUNT")) {
            Cond cond;
            bool has_where = false;
            if (!parse_where(p, cond, &has_where) || !done()) return invalid(p.err);
            is_query = true;
            ScanStats st;
            scan(a_, has_where ? &cond : nullptr, st, [](const SecBytes&, const EntityRef&, EntityCache&) {});
            put(out, "OK COUNT = ");
            put_u(out, st.selected);
            put(out, " (of ");
            put_u(out, st.total);
            put(out, plural(st.total, " entity", " entities"));
            if (st.unknown) { put(out, ", "); put_u(out, st.unknown); put(out, " undetermined"); }
            put(out, ")\n");
            put_undetermined(out, cond, st, ascii);
            return Outcome::Ok;
        }
        {
            enum Agg { NONE, SUM, AVG, MIN, MAX } agg = NONE;
            const char* name = "";
            if (p.accept_word("SUM")) { agg = SUM; name = "SUM"; }
            else if (p.accept_word("AVG")) { agg = AVG; name = "AVG"; }
            else if (p.accept_word("MIN")) { agg = MIN; name = "MIN"; }
            else if (p.accept_word("MAX")) { agg = MAX; name = "MAX"; }
            if (agg != NONE) {
                SecBytes attr;
                Cond cond;
                bool has_where = false;
                if (!take_name(p, attr, "an attribute name") || !parse_where(p, cond, &has_where) || !done()) return invalid(p.err);
                is_query = true;
                I128 sum;
                uint64_t used = 0, missing = 0, not_int = 0;
                int64_t lo = 0, hi = 0;
                ScanStats st;
                scan(a_, has_where ? &cond : nullptr, st, [&](const SecBytes& id, const EntityRef& ref, EntityCache& cache) {
                    const EntityCache::Item& it = fetch(a_, id, ref, attr, cache);
                    if (!it.found) { ++missing; return; }
                    if (it.value.type != T_INT) { ++not_int; return; }
                    const int64_t x = it.value.i;
                    if (used == 0) { lo = x; hi = x; }
                    else { if (x < lo) lo = x; if (x > hi) hi = x; }
                    sum.add(x);
                    ++used;
                });
                put(out, "OK ");
                put(out, name);
                put(out, "(");
                put_q(out, Bytes(attr), ascii);
                put(out, ")");
                if (used == 0 && agg != SUM) {
                    put(out, " is undefined: no integer values to aggregate");
                } else {
                    put(out, " = ");
                    if (agg == SUM) {
                        append_i128(out, sum);
                        if (!sum.fits_i64()) put(out, " (exact; exceeds the 64-bit range)");
                    } else if (agg == AVG) {
                        bool exact = false;
                        append_average(out, sum, used, &exact);
                        if (!exact) put(out, " (exact fraction; decimal rounded half away from zero to 6 places)");
                    } else if (agg == MIN) {
                        append_i64(out, lo);
                    } else {
                        append_i64(out, hi);
                    }
                }
                put(out, " over ");
                put_u(out, used);
                put(out, plural(used, " integer value", " integer values"));
                put(out, " (entities selected: ");
                put_u(out, st.selected);
                put(out, " of ");
                put_u(out, st.total);
                if (st.unknown) { put(out, ", undetermined: "); put_u(out, st.unknown); }
                put(out, "; attribute absent: ");
                put_u(out, missing);
                put(out, "; not an integer: ");
                put_u(out, not_int);
                put(out, ")\n");
                put_undetermined(out, cond, st, ascii);
                secure_zero(&sum, sizeof(sum));
                secure_zero(&lo, sizeof(lo));
                secure_zero(&hi, sizeof(hi));
                return Outcome::Ok;
            }
        }
        return invalid("unknown statement (type HELP)");
    } catch (const ArchiveError& e) {
        in_tx_ = false;
        refused_in_tx_ = 0;
        a_.rollback();
        // Never present a partial answer next to an error: drop whatever was composed.
        if (out.size() > mark) {
            secure_zero(out.data() + mark, out.size() - mark);
            out.resize(mark);
        }
        put(out, "ARCHIVE_ERROR ");
        put(out, e.what());
        put(out, "; the archive is not reliable and no further answers will be given\n");
        return Outcome::ArchiveError;
    }
}

} // namespace ndb
