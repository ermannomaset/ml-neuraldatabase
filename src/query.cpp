#include "query.hpp"
#include "text.hpp"

#include <algorithm>
#include <map>
#include <new>
#include <stdexcept>
#include <string_view>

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
    int root = -1;                     // none: there is no condition, every entity is selected
    bool present() const { return root >= 0; }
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
bool parse_where(Parser& p, Cond& c) {
    if (!p.accept_word("WHERE")) return true;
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

bool holds(Op op, int order) {                           // order: the result of compare_values
    switch (op) {
        case EQ: return order == 0;
        case NE: return order != 0;
        case LT: return order < 0;
        case LE: return order <= 0;
        case GT: return order > 0;
        case GE: return order >= 0;
    }
    return false;
}

// Kleene's three truth values, in the order that makes AND the minimum and OR the maximum.
enum class Truth : int { False = 0, Unknown = 1, True = 2 };
Truth truth_of(bool b) { return b ? Truth::True : Truth::False; }
Truth negation(Truth t) { return Truth(int(Truth::True) - int(t)); }

// Why an atom has the truth value it has: decided, or the obstacle that left it Unknown.
enum class EvaluationReason { Decided, MissingAttribute, TypeMismatch };
struct AtomResult {
    Truth truth = Truth::Unknown;
    EvaluationReason reason = EvaluationReason::Decided;
};

AtomResult eval_atom(Archive& a, const SecBytes& id, const EntityRef& ref, const Atom& atom, EntityCache& cache) {
    const EntityCache::Item& it = fetch(a, id, ref, atom.attr, cache);
    const auto decided = [](bool b) { return AtomResult{truth_of(b), EvaluationReason::Decided}; };
    switch (atom.kind) {
        case Atom::Has:
            return decided(it.found);
        case Atom::IsType:
            return decided(it.found && (it.value.type == atom.type) != atom.is_not);
        case Atom::Cmp:
            break;
    }
    if (!it.found) return {Truth::Unknown, EvaluationReason::MissingAttribute};
    if (it.value.type != atom.lit.type) return {Truth::Unknown, EvaluationReason::TypeMismatch};
    return decided(holds(atom.op, compare_values(it.value, atom.lit)));
}

// Three-valued logic. Every atom is evaluated on the same entity. When the whole condition is
// undetermined for the entity, each comparison that could not be decided records why.
Truth eval_cond(Archive& a, const SecBytes& id, const EntityRef& ref, Cond& c, EntityCache& cache) {
    // Both lists tell something about stored values: wiped on release.
    std::vector<AtomResult, WipingAllocator<AtomResult>> atoms(c.atoms.size());
    for (size_t i = 0; i < c.atoms.size(); ++i) atoms[i] = eval_atom(a, id, ref, c.atoms[i], cache);
    std::vector<Truth, WipingAllocator<Truth>> nodes(c.nodes.size());
    for (size_t i = 0; i < c.nodes.size(); ++i) {              // children precede parents
        const Node& nd = c.nodes[i];
        switch (nd.kind) {
            case Node::Leaf: nodes[i] = atoms[size_t(nd.atom)].truth; break;
            case Node::And:  nodes[i] = std::min(nodes[size_t(nd.a)], nodes[size_t(nd.b)]); break;
            case Node::Or:   nodes[i] = std::max(nodes[size_t(nd.a)], nodes[size_t(nd.b)]); break;
            case Node::Not:  nodes[i] = negation(nodes[size_t(nd.a)]); break;
        }
    }
    const Truth result = nodes[size_t(c.root)];
    if (result == Truth::Unknown) {
        for (size_t i = 0; i < c.atoms.size(); ++i) {
            switch (atoms[i].reason) {
                case EvaluationReason::Decided:          break;
                case EvaluationReason::MissingAttribute: ++c.atoms[i].missing; break;
                case EvaluationReason::TypeMismatch:     ++c.atoms[i].mismatch; break;
            }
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
void scan(Archive& a, Cond& cond, ScanStats& st, Fn&& on_selected) {
    EntityCache cache;
    a.for_each_entity([&](const SecBytes& id, const EntityRef& ref) {
        cache.items.clear();
        ++st.total;
        const Truth selected = cond.present() ? eval_cond(a, id, ref, cond, cache) : Truth::True;
        if (selected == Truth::Unknown) ++st.unknown;
        if (selected != Truth::True) return;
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
// A number and the text that goes with it: `one` after 1, `many` after any other.
void put_counted(SecBytes& out, uint64_t n, const char* one, const char* many) {
    put_u(out, n);
    put(out, n == 1 ? one : many);
}
// Non-negative number with three decimals (times and statistics only; never used for stored data).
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
    put_counted(out, r.cells, " cell", " cells");
    put(out, r.rebuilt ? ", rebuilt from zero" : ", incremental");
    put(out, ", ");
    put_counted(out, r.epochs, " epoch", " epochs");
    if (r.scrubbed) {
        put(out, ", ");
        put_u(out, r.scrubbed);
        put(out, " scrubbed");
    }
    put(out, ", ");
    put_fixed3(out, r.t_total);
    put(out, " s, state ");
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
    put_counted(out, st.unknown, " entity", " entities");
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

// Takes back whatever was composed after `start`: no part of it is shown, and none is kept.
void withdraw(SecBytes& out, size_t start) {
    if (out.size() <= start) return;
    secure_zero(out.data() + start, out.size() - start);
    out.resize(start);
}

// Takes a view: refusing a line must not need memory for a copy of the reason.
Outcome answer_invalid(SecBytes& out, std::string_view why) {
    put(out, "INVALID ");
    append(out, why.data(), why.size());
    put(out, "\n");
    return Outcome::Invalid;
}
Outcome answer_unreliable(SecBytes& out, const ArchiveError& e) {
    put(out, "ARCHIVE_ERROR ");
    put(out, e.what());
    put(out, "; the archive is not reliable and no further answers will be given\n");
    return Outcome::ArchiveError;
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

// What SUM, AVG, MIN and MAX need to know about the selected entities.
struct IntegerSummary {
    I128 sum;
    int64_t lowest = 0, highest = 0;
    uint64_t used = 0;                 // integers taken into account
    uint64_t absent = 0;               // entities without the attribute
    uint64_t not_integer = 0;          // entities whose value has another type

    IntegerSummary() = default;
    IntegerSummary(const IntegerSummary&) = delete;
    IntegerSummary& operator=(const IntegerSummary&) = delete;
    ~IntegerSummary() {                // computed from stored values
        secure_zero(&sum, sizeof(sum));
        secure_zero(&lowest, sizeof(lowest));
        secure_zero(&highest, sizeof(highest));
    }
    void add(const EntityCache::Item& item) {
        if (!item.found) { ++absent; return; }
        if (item.value.type != T_INT) { ++not_integer; return; }
        const int64_t x = item.value.i;
        if (used == 0 || x < lowest) lowest = x;
        if (used == 0 || x > highest) highest = x;
        sum.add(x);
        ++used;
    }
};

enum class Aggregate { Sum, Average, Minimum, Maximum };

void put_aggregate(SecBytes& out, Aggregate which, const IntegerSummary& s) {
    if (s.used == 0 && which != Aggregate::Sum) {
        put(out, " is undefined: no integer values to aggregate");
        return;
    }
    put(out, " = ");
    switch (which) {
        case Aggregate::Sum:
            append_i128(out, s.sum);
            if (!s.sum.fits_i64()) put(out, " (exact; exceeds the 64-bit range)");
            break;
        case Aggregate::Average: {
            bool exact = false;
            append_average(out, s.sum, s.used, &exact);
            if (!exact) put(out, " (exact fraction; decimal rounded half away from zero to 6 places)");
            break;
        }
        case Aggregate::Minimum:
            append_i64(out, s.lowest);
            break;
        case Aggregate::Maximum:
            append_i64(out, s.highest);
            break;
    }
}

} // namespace

// ---------------------------------------------------------------- statements

// One statement being executed: what its handlers share. It lives for that statement only and
// refers to tokens owned by Session::run(). A handler checks the whole statement, its end
// included, before it changes anything. An ArchiveError passes through it to Session::run(),
// which answers it.
class Session::Statement {
public:
    Statement(Session& session, const Tokens& tokens, SecBytes& out)
        : session_(session), a_(session.a_), p_(tokens), out_(out), ascii_(session.opts_.ascii) {}

    // Finds the handler by the first word and runs it. `is_query` tells whether the statement
    // only reads the archive; it means nothing when the answer is Invalid.
    Outcome execute(bool& is_query);

private:
    using Handler = Outcome (Statement::*)();
    using Describe = std::function<void()>;              // names, in the answer, what a mutation is about

    // ---- parsing and answers common to several statements --------------------------------
    bool expect_end() { return p_.at_end() || p_.fail("unexpected text after the statement"); }
    bool take_id(SecBytes& id) { return take_name(p_, id, "an entity id"); }
    bool take_attr(SecBytes& attr) { return take_name(p_, attr, "an attribute name"); }
    Outcome invalid(std::string_view why) { return answer_invalid(out_, why); }
    Outcome syntax_error() { return invalid(p_.err); }

    void put_name(const SecBytes& name) { put_q(out_, Bytes(name), ascii_); }
    void put_fact_name(const SecBytes& id, const SecBytes& attr);
    Outcome no_entity(const SecBytes& id);
    Outcome no_attribute(const SecBytes& id, const SecBytes& attr);
    void put_unknown(const ScanStats& st);

    // ---- outcomes of commits and mutations -----------------------------------------------
    Outcome rejected(const CommitReport& r);
    Outcome committed(const char* what, const CommitReport& r);
    Outcome not_staged(const StageResult& sr, const Describe& describe, const char* exists_hint, const char* missing_hint);
    void put_mutation(const char* status, const StageResult& sr, const Describe& describe);
    Outcome finish_mutation(const StageResult& sr, const Describe& describe, const char* exists_hint = "", const char* missing_hint = "");
    void put_refused(size_t refused, const char* one, const char* many);

    // ---- handlers ------------------------------------------------------------------------
    Outcome help();
    Outcome exit();

    Outcome begin();
    Outcome rollback();
    Outcome commit();

    Outcome create();
    Outcome drop();
    Outcome set() { return write(WriteMode::Upsert, "set "); }
    Outcome insert() { return write(WriteMode::InsertOnly, "inserted "); }
    Outcome update() { return write(WriteMode::UpdateOnly, "updated "); }
    Outcome write(WriteMode mode, const char* verb);
    Outcome remove();

    Outcome vacuum();
    Outcome rekey();
    Outcome verify();
    Outcome stats();

    Outcome get();
    Outcome get_entity(const SecBytes& id);
    Outcome exists();

    Outcome entities();
    Outcome attributes();

    Outcome find();
    Outcome count();
    Outcome sum() { return aggregate(Aggregate::Sum, "SUM"); }
    Outcome average() { return aggregate(Aggregate::Average, "AVG"); }
    Outcome minimum() { return aggregate(Aggregate::Minimum, "MIN"); }
    Outcome maximum() { return aggregate(Aggregate::Maximum, "MAX"); }
    Outcome aggregate(Aggregate which, const char* name);

    Session& session_;
    Archive& a_;
    Parser p_;
    SecBytes& out_;
    const bool ascii_;
};

Outcome Session::Statement::execute(bool& is_query) {
    struct Entry { const char* keyword; Handler handler; bool is_query; };
    static const Entry statements[] = {
        {"HELP", &Statement::help, false},
        {"EXIT", &Statement::exit, false},
        {"QUIT", &Statement::exit, false},
        {"BEGIN", &Statement::begin, false},
        {"ROLLBACK", &Statement::rollback, false},
        {"COMMIT", &Statement::commit, false},
        {"CREATE", &Statement::create, false},
        {"DROP", &Statement::drop, false},
        {"SET", &Statement::set, false},
        {"INSERT", &Statement::insert, false},
        {"UPDATE", &Statement::update, false},
        {"DELETE", &Statement::remove, false},
        {"DEL", &Statement::remove, false},
        {"VACUUM", &Statement::vacuum, false},
        {"REKEY", &Statement::rekey, false},
        {"VERIFY", &Statement::verify, true},
        {"STATS", &Statement::stats, true},
        {"GET", &Statement::get, true},
        {"EXISTS", &Statement::exists, true},
        {"ENTITIES", &Statement::entities, true},
        {"ATTRIBUTES", &Statement::attributes, true},
        {"FIND", &Statement::find, true},
        {"COUNT", &Statement::count, true},
        {"SUM", &Statement::sum, true},
        {"AVG", &Statement::average, true},
        {"MIN", &Statement::minimum, true},
        {"MAX", &Statement::maximum, true},
    };
    for (const Entry& e : statements) {
        if (!p_.accept_word(e.keyword)) continue;
        is_query = e.is_query;
        return (this->*e.handler)();
    }
    return invalid("unknown statement (type HELP)");
}

// ---- answers common to several statements

void Session::Statement::put_fact_name(const SecBytes& id, const SecBytes& attr) {
    put_name(id);
    put(out_, ".");
    put_name(attr);
}

Outcome Session::Statement::no_entity(const SecBytes& id) {
    put(out_, "NOT_FOUND entity ");
    put_name(id);
    put(out_, " does not exist\n");
    return Outcome::NotFound;
}

Outcome Session::Statement::no_attribute(const SecBytes& id, const SecBytes& attr) {
    put(out_, "NOT_FOUND entity ");
    put_name(id);
    put(out_, " has no attribute ");
    put_name(attr);
    put(out_, "\n");
    return Outcome::NotFound;
}

void Session::Statement::put_unknown(const ScanStats& st) {
    if (!st.unknown) return;
    put(out_, ", ");
    put_u(out_, st.unknown);
    put(out_, " undetermined");
}

// ---- outcomes of commits and mutations

// A commit that was rejected. When the rejection ended the session (the file on disk is no
// longer the image this session knows) the outcome is an archive error.
Outcome Session::Statement::rejected(const CommitReport& r) {
    put(out_, "REJECTED ");
    put(out_, r.reason);
    if (r.session_ended) {
        session_.leave_transaction();
        put(out_, "; nothing was written and this session gives no further answers\n");
        return Outcome::ArchiveError;
    }
    put(out_, "; the archive is unchanged\n");
    return Outcome::Rejected;
}

// A commit that is not about staged changes (VACUUM, REKEY).
Outcome Session::Statement::committed(const char* what, const CommitReport& r) {
    put(out_, "COMMITTED ");
    put(out_, what);
    put(out_, "; ");
    put_commit(out_, r, a_.state_id());
    put(out_, "\n");
    return Outcome::Committed;
}

// The answer to a mutation that staged nothing.
Outcome Session::Statement::not_staged(const StageResult& sr, const Describe& describe, const char* exists_hint,
                                       const char* missing_hint) {
    const auto put_which_state = [&]() {
        if (session_.in_tx_) put(out_, " in the staged state of the open transaction");
    };
    switch (sr.code) {
        case StageCode::Ok:
            break;
        case StageCode::Invalid:
            return invalid(sr.detail);
        case StageCode::Limit:
            put(out_, "REJECTED limit reached: ");
            put(out_, sr.detail);
            put(out_, "; nothing was changed\n");
            return Outcome::Rejected;
        case StageCode::Exists:
            put(out_, "EXISTS ");
            describe();
            put(out_, " already exists");
            put_which_state();
            put(out_, exists_hint);
            put(out_, "; nothing was changed\n");
            return Outcome::Exists;
        case StageCode::NoEntity:
        case StageCode::NoAttribute:
            put(out_, "NOT_FOUND ");
            describe();
            put(out_, sr.code == StageCode::NoEntity ? ": the entity does not exist" : ": the entity has no such attribute");
            put_which_state();
            put(out_, missing_hint);
            put(out_, "; nothing was changed\n");
            return Outcome::NotFound;
        case StageCode::Unchanged:
            put(out_, "UNCHANGED ");
            describe();
            put(out_, " already has this value\n");
            return Outcome::Unchanged;
    }
    throw std::logic_error("a mutation that was staged is not answered here");
}

void Session::Statement::put_mutation(const char* status, const StageResult& sr, const Describe& describe) {
    put(out_, status);
    describe();
    if (sr.entity_created) put(out_, " (new entity)");
    if (sr.replaced) put(out_, " (replaces the stored value)");
}

// Reports the result of staging one mutation, then commits it unless a transaction is open.
Outcome Session::Statement::finish_mutation(const StageResult& sr, const Describe& describe, const char* exists_hint,
                                            const char* missing_hint) {
    if (sr.code != StageCode::Ok) return not_staged(sr, describe, exists_hint, missing_hint);
    if (session_.in_tx_) {
        put_mutation("STAGED ", sr, describe);
        put(out_, "; not acquired until COMMIT\n");
        return Outcome::Staged;
    }
    const CommitReport r = a_.commit();
    switch (r.kind) {
        case CommitReport::Committed:
            put_mutation("COMMITTED ", sr, describe);
            put(out_, "; ");
            put_commit(out_, r, a_.state_id());
            put(out_, "\n");
            return Outcome::Committed;
        case CommitReport::NoChange:
            put(out_, "UNCHANGED ");
            describe();
            put(out_, ": nothing to commit\n");
            return Outcome::Unchanged;
        case CommitReport::Rejected:
            break;
    }
    return rejected(r);
}

// How many statements of the transaction had been refused, if any.
void Session::Statement::put_refused(size_t refused, const char* one, const char* many) {
    if (!refused) return;
    put(out_, " (");
    put_counted(out_, refused, one, many);
    put(out_, ")");
}

// ---- session control and transactions

Outcome Session::Statement::help() {
    if (!expect_end()) return syntax_error();
    put(out_, HELP_TEXT);
    return Outcome::Ok;
}

Outcome Session::Statement::exit() {
    if (!expect_end()) return syntax_error();
    return Outcome::Exit;
}

Outcome Session::Statement::begin() {
    if (!expect_end()) return syntax_error();
    if (session_.in_tx_) return invalid("a transaction is already open");
    session_.in_tx_ = true;
    session_.refused_in_tx_ = 0;
    put(out_, "OK transaction started; changes are staged until COMMIT\n");
    return Outcome::Ok;
}

Outcome Session::Statement::rollback() {
    if (!expect_end()) return syntax_error();
    if (!session_.in_tx_) return invalid("no transaction is open");
    const size_t staged = a_.staged_ops();
    a_.rollback();
    session_.leave_transaction();
    put(out_, "OK rolled back ");
    put_counted(out_, staged, " staged operation", " staged operations");
    put(out_, "; the archive is unchanged\n");
    return Outcome::Ok;
}

// Every outcome of COMMIT says how much was staged and how much had been refused.
Outcome Session::Statement::commit() {
    if (!expect_end()) return syntax_error();
    if (!session_.in_tx_) return invalid("no transaction is open");
    const size_t staged = a_.staged_ops();
    const size_t refused = session_.refused_in_tx_;
    session_.leave_transaction();                        // before the work starts: it ends whatever the outcome
    const CommitReport r = a_.commit();
    if (r.kind == CommitReport::Committed) {
        put(out_, "COMMITTED ");
        put_counted(out_, staged, " staged operation", " staged operations");
        put_refused(refused, " statement of this transaction was refused and is not part of it",
                    " statements of this transaction were refused and are not part of it");
        put(out_, "; ");
        put_commit(out_, r, a_.state_id());
        put(out_, "\n");
        return Outcome::Committed;
    }
    const auto put_refused_too = [&]() {
        put_refused(refused, " statement of this transaction was refused", " statements of this transaction were refused");
    };
    if (r.kind == CommitReport::NoChange) {
        put(out_, "UNCHANGED nothing to commit");
        if (staged) {
            put(out_, ": the ");
            put_counted(out_, staged, " staged operation leaves", " staged operations leave");
            put(out_, " the archive as it was");
        }
        put_refused_too();
        put(out_, "\n");
        return Outcome::Unchanged;
    }
    put(out_, "REJECTED ");
    put(out_, r.reason);
    put(out_, r.session_ended ? "; nothing was written; the " : "; the archive is unchanged and the ");
    put_counted(out_, staged, " staged operation was", " staged operations were");
    put(out_, " discarded");
    put_refused_too();
    put(out_, r.session_ended ? "; this session gives no further answers\n" : "\n");
    return r.session_ended ? Outcome::ArchiveError : Outcome::Rejected;
}

// ---- mutations

Outcome Session::Statement::create() {
    SecBytes id;
    if (!take_id(id) || !expect_end()) return syntax_error();
    const StageResult sr = a_.stage_create(Bytes(id));
    return finish_mutation(
        sr,
        [&]() {
            put(out_, sr.code == StageCode::Ok ? "created entity " : "entity ");
            put_name(id);
        },
        " (CREATE refuses to replace an entity)");
}

Outcome Session::Statement::drop() {
    SecBytes id;
    if (!take_id(id) || !expect_end()) return syntax_error();
    const StageResult sr = a_.stage_drop(Bytes(id));
    return finish_mutation(sr, [&]() {
        put(out_, "dropped entity ");
        put_name(id);
    });
}

Outcome Session::Statement::write(WriteMode mode, const char* verb) {
    SecBytes id, attr;
    Value value;
    if (!take_id(id) || !take_attr(attr)) return syntax_error();
    if (!p_.accept_sym("=")) return invalid("expected '=' between the attribute and the value");
    if (!take_value(p_, value, true) || !expect_end()) return syntax_error();
    const StageResult sr = a_.stage_set(Bytes(id), Bytes(attr), value, mode);
    return finish_mutation(
        sr,
        [&]() {
            if (sr.code == StageCode::Ok) put(out_, verb);
            put_fact_name(id, attr);
            if (sr.code == StageCode::Ok) { put(out_, " = "); put_value(out_, value, ascii_); }
        },
        " (INSERT refuses to overwrite; use UPDATE or SET)", " (UPDATE refuses to create; use INSERT or SET)");
}

Outcome Session::Statement::remove() {
    SecBytes id, attr;
    if (!take_id(id) || !take_attr(attr) || !expect_end()) return syntax_error();
    const StageResult sr = a_.stage_delete(Bytes(id), Bytes(attr));
    return finish_mutation(sr, [&]() {
        if (sr.code == StageCode::Ok) put(out_, "deleted ");
        put_fact_name(id, attr);
    });
}

// ---- maintenance

Outcome Session::Statement::vacuum() {
    if (!expect_end()) return syntax_error();
    if (session_.in_tx_) return invalid("VACUUM is not allowed inside a transaction");
    const CommitReport r = a_.vacuum();
    if (r.kind != CommitReport::Committed) return rejected(r);
    return committed("vacuum: weights retrained from zero from the current content", r);
}

Outcome Session::Statement::rekey() {
    if (!expect_end()) return syntax_error();
    if (session_.in_tx_) return invalid("REKEY is not allowed inside a transaction");
    SecBytes passphrase;
    std::string why;
    if (!session_.new_passphrase_ || !session_.new_passphrase_(passphrase, &why))
        return invalid(why.empty() ? "no new passphrase was supplied" : "the new passphrase was not accepted: " + why);
    // An archive that can no longer be trusted answers here, before any key is derived. The
    // read counts among those of the session, like every other.
    a_.root();
    const CommitReport r = a_.rekey(passphrase, a_.kdf_logN());
    if (r.kind != CommitReport::Committed) return rejected(r);
    return committed("rekey: new salt and keys, weights retrained from zero", r);
}

Outcome Session::Statement::verify() {
    if (!expect_end()) return syntax_error();
    uint64_t reads = 0;
    const Root r = a_.verify(&reads);
    put(out_, "OK verified: ");
    put_counted(out_, r.n_entities, " entity, ", " entities, ");
    put_u(out_, r.n_cells);
    put(out_, " cells, every cell opened and every back-pointer matched (");
    put_u(out_, reads);
    put(out_, " network reads)\n");
    return Outcome::Ok;
}

Outcome Session::Statement::stats() {
    if (!expect_end()) return syntax_error();
    const Stats s = a_.stats();
    put(out_, "OK statistics\n  archive id: ");
    put(out_, a_.archive_id());
    put(out_, ", state ");
    put(out_, a_.state_id());
    put(out_, "\n  generation: ");
    put_u(out_, s.generation);
    put(out_, " (key epoch ");
    put_u(out_, s.epoch);
    put(out_, ")");
    put(out_, "\n  network: ");
    put_u(out_, s.shape.rows());
    put(out_, " input rows (");
    put_u(out_, s.shape.k);
    put(out_, " blocks x ");
    put_u(out_, s.shape.R());
    put(out_, "), ");
    put_u(out_, s.shape.k);
    put(out_, " active inputs per read, 32 output neurons of one byte each, 16-bit weights\n  persistent size: ");
    put_u(out_, s.file_bytes);
    put(out_, " bytes (header 128 + weights ");
    put_u(out_, s.shape.weight_bytes());
    put(out_, " + authentication code 32)\n  live cells: ");
    put_u(out_, s.root.n_cells);
    put(out_, " of at most ");
    put_u(out_, s.shape.capacity());
    put(out_, " at this size; entities: ");
    put_u(out_, s.root.n_entities);
    put(out_, "; scrubbed since last rebuild: ");
    put_u(out_, s.root.n_scrubbed);
    put(out_, "; filler cells: ");
    put_u(out_, s.fillers);
    put(out_, "\n  load: ");
    put_fixed3(out_, s.load);
    put(out_, " live cells per input row (");
    put_fixed3(out_, s.trained_load);
    put(out_, " with fillers); each weight row is shared by about ");
    put_fixed3(out_, s.trained_load * double(s.shape.k));
    put(out_, " trained cells\n  weights: largest magnitude ");
    put_u(out_, uint64_t(s.max_abs_weight));
    put(out_, " of ");
    put_u(out_, uint64_t(W_LIMIT));
    put(out_, ", rms ");
    put_fixed3(out_, s.weight_rms);
    put(out_, "\n  key derivation: scrypt N=2^");
    put_u(out_, s.kdf_logN);
    put(out_, ", r=8, p=1\n  sensitive allocations: ");
    put_u(out_, secure_stats().allocations.load());
    put(out_, ", page-lock refusals: ");
    put_u(out_, secure_stats().lock_failures.load());
    put(out_, "\n  network reads this session: ");
    put_u(out_, a_.reads());
    put(out_, "\n  staged operations: ");
    put_u(out_, s.staged_ops);
    put(out_, "\n");
    return Outcome::Ok;
}

// ---- point queries

Outcome Session::Statement::get() {
    SecBytes id, attr;
    if (!take_id(id)) return syntax_error();
    if (p_.at_end()) return get_entity(id);
    if (!take_attr(attr) || !expect_end()) return syntax_error();
    Value value;
    switch (a_.get(Bytes(id), Bytes(attr), &value)) {
        case GetResult::NoEntity:    return no_entity(id);
        case GetResult::NoAttribute: return no_attribute(id, attr);
        case GetResult::Found:       break;
    }
    put(out_, "OK ");
    put_fact_name(id, attr);
    put(out_, " = ");
    put_value(out_, value, ascii_);
    put(out_, "\n");
    return Outcome::Ok;
}

Outcome Session::Statement::get_entity(const SecBytes& id) {
    FactList facts;
    if (!a_.get_all(Bytes(id), &facts)) return no_entity(id);
    std::sort(facts.begin(), facts.end(),
              [](const LogicalFact& x, const LogicalFact& y) { return bytes_less(x.attr, y.attr); });
    put(out_, "OK entity ");
    put_name(id);
    put(out_, " has ");
    put_counted(out_, facts.size(), " attribute\n", " attributes\n");
    for (const LogicalFact& f : facts) {
        put(out_, "  ");
        put_name(f.attr);
        put(out_, " = ");
        put_value(out_, f.value, ascii_);
        put(out_, "\n");
    }
    return Outcome::Ok;
}

Outcome Session::Statement::exists() {
    SecBytes id, attr;
    if (!take_id(id)) return syntax_error();
    const bool with_attr = !p_.at_end();
    if (with_attr && (!take_attr(attr) || !expect_end())) return syntax_error();
    EntityRef ref;
    if (!a_.entity_exists(Bytes(id), &ref)) return no_entity(id);
    if (!with_attr) {
        put(out_, "OK entity ");
        put_name(id);
        put(out_, " exists\n");
        return Outcome::Ok;
    }
    Value value;
    if (!a_.lookup(Bytes(id), ref, Bytes(attr), &value)) return no_attribute(id, attr);
    put(out_, "OK ");
    put_fact_name(id, attr);
    put(out_, " exists\n");
    return Outcome::Ok;
}

// ---- listings

Outcome Session::Statement::entities() {
    if (!expect_end()) return syntax_error();
    NameList ids;
    a_.list_entities(&ids);
    std::sort(ids.begin(), ids.end(), bytes_less);
    put(out_, "OK ");
    put_counted(out_, ids.size(), " entity (complete list)\n", " entities (complete list)\n");
    for (const SecBytes& id : ids) {
        put(out_, "  ");
        put_name(id);
        put(out_, "\n");
    }
    return Outcome::Ok;
}

Outcome Session::Statement::attributes() {
    if (!expect_end()) return syntax_error();
    struct TypeCounts { uint64_t integers = 0, strings = 0, nulls = 0; };
    struct Less { bool operator()(const SecBytes& x, const SecBytes& y) const { return bytes_less(x, y); } };
    std::map<SecBytes, TypeCounts, Less, SecureAllocator<std::pair<const SecBytes, TypeCounts>>> seen;
    NameList ids;
    a_.list_entities(&ids);
    FactList facts;
    for (const SecBytes& id : ids) {
        if (!a_.get_all(Bytes(id), &facts)) throw ArchiveError("a listed entity cannot be read");
        for (const LogicalFact& f : facts) {
            TypeCounts& counts = seen[f.attr];
            if (f.value.type == T_INT) ++counts.integers;
            else if (f.value.type == T_STR) ++counts.strings;
            else ++counts.nulls;
        }
    }
    put(out_, "OK ");
    put_counted(out_, seen.size(), " attribute name across ", " attribute names across ");
    put_counted(out_, ids.size(), " entity\n", " entities\n");
    for (const auto& [name, counts] : seen) {
        put(out_, "  ");
        put_name(name);
        put(out_, ": ");
        put_u(out_, counts.integers + counts.strings + counts.nulls);
        put(out_, " (integer ");
        put_u(out_, counts.integers);
        put(out_, ", string ");
        put_u(out_, counts.strings);
        put(out_, ", NULL ");
        put_u(out_, counts.nulls);
        put(out_, ")\n");
    }
    return Outcome::Ok;
}

// ---- selection and aggregation

Outcome Session::Statement::find() {
    Cond cond;
    if (!parse_where(p_, cond)) return syntax_error();
    NameList show;
    if (p_.accept_word("SHOW")) {
        do {
            SecBytes name;
            if (!take_name(p_, name, "an attribute name after SHOW")) return syntax_error();
            show.push_back(std::move(name));
        } while (p_.accept_sym(","));
    }
    if (!expect_end()) return syntax_error();

    struct Row { SecBytes id; SecBytes text; };
    std::vector<Row, SecureAllocator<Row>> rows;
    ScanStats st;
    scan(a_, cond, st, [&](const SecBytes& id, const EntityRef& ref, EntityCache& cache) {
        rows.emplace_back();
        Row& row = rows.back();
        row.id = id;
        for (const SecBytes& name : show) {
            const EntityCache::Item& it = fetch(a_, id, ref, name, cache);
            put(row.text, "    ");
            put_q(row.text, Bytes(name), ascii_);
            if (it.found) { put(row.text, " = "); put_value(row.text, it.value, ascii_); }
            else put(row.text, " is absent");
            put(row.text, "\n");
        }
    });
    std::sort(rows.begin(), rows.end(), [](const Row& x, const Row& y) { return bytes_less(x.id, y.id); });

    put(out_, "OK ");
    put_u(out_, st.selected);
    put(out_, " of ");
    put_counted(out_, st.total, " entity selected", " entities selected");
    put_unknown(st);
    put(out_, " (complete list)\n");
    for (const Row& row : rows) {
        put(out_, "  ");
        put_name(row.id);
        put(out_, "\n");
        append(out_, row.text);
    }
    put_undetermined(out_, cond, st, ascii_);
    return Outcome::Ok;
}

Outcome Session::Statement::count() {
    Cond cond;
    if (!parse_where(p_, cond) || !expect_end()) return syntax_error();
    ScanStats st;
    scan(a_, cond, st, [](const SecBytes&, const EntityRef&, EntityCache&) {});
    put(out_, "OK COUNT = ");
    put_u(out_, st.selected);
    put(out_, " (of ");
    put_counted(out_, st.total, " entity", " entities");
    put_unknown(st);
    put(out_, ")\n");
    put_undetermined(out_, cond, st, ascii_);
    return Outcome::Ok;
}

Outcome Session::Statement::aggregate(Aggregate which, const char* name) {
    SecBytes attr;
    Cond cond;
    if (!take_attr(attr) || !parse_where(p_, cond) || !expect_end()) return syntax_error();
    IntegerSummary summary;
    ScanStats st;
    scan(a_, cond, st, [&](const SecBytes& id, const EntityRef& ref, EntityCache& cache) {
        summary.add(fetch(a_, id, ref, attr, cache));
    });
    put(out_, "OK ");
    put(out_, name);
    put(out_, "(");
    put_name(attr);
    put(out_, ")");
    put_aggregate(out_, which, summary);
    put(out_, " over ");
    put_counted(out_, summary.used, " integer value", " integer values");
    put(out_, " (entities selected: ");
    put_u(out_, st.selected);
    put(out_, " of ");
    put_u(out_, st.total);
    if (st.unknown) { put(out_, ", undetermined: "); put_u(out_, st.unknown); }
    put(out_, "; attribute absent: ");
    put_u(out_, summary.absent);
    put(out_, "; not an integer: ");
    put_u(out_, summary.not_integer);
    put(out_, ")\n");
    put_undetermined(out_, cond, st, ascii_);
    return Outcome::Ok;
}

// ---------------------------------------------------------------- session

Session::Session(Archive& archive, const SessionOptions& opts, NewPassphrase new_passphrase)
    : a_(archive), opts_(opts), new_passphrase_(std::move(new_passphrase)) {}

void Session::finish(SecBytes& out) {
    if (!in_tx_) return;
    const size_t n = a_.staged_ops();
    a_.rollback();
    leave_transaction();
    put(out, "OK end of input: the open transaction was discarded (");
    put_counted(out, n, " staged operation", " staged operations");
    put(out, " not committed)\n");
}

Outcome Session::refuse_line(const char* why, SecBytes& out) {
    const Outcome oc = answer_invalid(out, why);
    if (in_tx_) ++refused_in_tx_;
    return oc;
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
        withdraw(out, start);
        const bool had_tx = tx_before || in_tx_;
        leave_transaction();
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
            withdraw(out, start);
            leave_transaction();
            a_.rollback();
            return answer_unreliable(out, e);
        }
    }
    if (was_in_tx && in_tx_) {
        // Queries never see staged changes; say so every time. Count what was refused.
        if (is_query && a_.staged_ops() > 0 && (oc == Outcome::Ok || oc == Outcome::NotFound)) {
            put(out, "  note: this answer reads the committed archive; ");
            put_counted(out, a_.staged_ops(), " staged operation is", " staged operations are");
            put(out, " not included\n");
        }
        if (oc == Outcome::Invalid || oc == Outcome::Exists || oc == Outcome::Rejected || (oc == Outcome::NotFound && !is_query))
            ++refused_in_tx_;
    }
    return oc;
}

Outcome Session::run(const SecBytes& line, SecBytes& out, bool& is_query) {
    const size_t start = out.size();
    Tokens tokens;
    std::string why;
    if (!tokenize(line, tokens, why)) return answer_invalid(out, why);
    if (!tokens.empty() && sym_is(tokens.back(), ";")) tokens.pop_back();
    if (tokens.empty()) return Outcome::Empty;
    try {
        return Statement(*this, tokens, out).execute(is_query);
    } catch (const ArchiveError& e) {
        leave_transaction();
        a_.rollback();
        withdraw(out, start);                            // never a partial answer next to an error
        return answer_unreliable(out, e);
    }
}

} // namespace ndb
