// ml-database — command-line front end.
#include "archive.hpp"
#include "crypto.hpp"
#include "query.hpp"
#include "text.hpp"

#include <algorithm>
#include <cstring>
#include <new>
#include <string>
#include <vector>

using namespace ndb;

namespace {

constexpr size_t MAX_LINE = size_t(1) << 20;

const char USAGE[] =
    "ML Database - an archive whose content lives only in the trained weights of a neural network\n"
    "\n"
    "  ml-database create <file> [--kdf-log2n N]\n"
    "  ml-database open   <file> [--canonical] [--ascii] [--strict] [--echo] [--max-rho R] [--threads T]\n"
    "                            [--confirm-absence] [--expect-id HEX8] [--expect-state HEX16] [--min-generation G]\n"
    "  ml-database selftest [--heavy]\n"
    "\n"
    "  open reads statements from standard input, one per line (type HELP for the language).\n"
    "  Results go to standard output, each starting with a status word; the banner, the\n"
    "  prompt and notes go to standard error.\n"
    "  --canonical   retrain from zero on every commit (no residue of earlier states)\n"
    "  --ascii       show every non-ASCII character as \\u{...}\n"
    "  --strict      stop at the first statement that is not acquired or answered\n"
    "  --echo        repeat each statement, as a quoted literal, before its result (shows\n"
    "                your data on screen)\n"
    "  --max-rho R   largest network allowed: 2^R rows per block, R in 1..15 (default 15)\n"
    "  --confirm-absence\n"
    "                after every NOT_FOUND, re-authenticate the model held in memory\n"
    "  --expect-state HEX16\n"
    "                refuse the archive unless it is exactly the state you last saw (the state is\n"
    "                printed at creation, at open and after every commit); detects rollback,\n"
    "                forks and swaps\n"
    "  --expect-id HEX8, --min-generation G\n"
    "                weaker checks: the right archive, and not older than generation G\n"
    "  --kdf-log2n N scrypt work factor 2^N, N in 10..18 (default 15 = 32 MiB)\n"
    "\n"
    "  The passphrase is typed at the terminal when standard input is a terminal (the\n"
    "  environment is then not consulted). Otherwise it is taken from the environment\n"
    "  variable NDB_PASSPHRASE (REKEY: NDB_NEW_PASSPHRASE). The program removes these\n"
    "  variables from its own environment as soon as it starts using the archive.\n"
    "\n"
    "  exit status: 0 success, 2 usage, 3 an invalid statement, 4 a statement answered\n"
    "  REJECTED (nothing was acquired), 5 the archive could not be opened or became\n"
    "  unreliable, 6 an internal error (a failure outside any statement, or a broken\n"
    "  invariant), 7 standard input could not be read or a result could not be written to\n"
    "  standard output. NOT_FOUND and EXISTS do not change the exit status, except that\n"
    "  with --strict the session stops at the first of them with status 4.\n"
#ifdef NDB_TEST_HOOKS
    "\n"
    "  TEST BUILD: the environment variable NDB_FAULT arms one fault-injection point; an\n"
    "  injected crash ends the process with status 77. Not for real archives.\n"
#endif
    ;

bool out_text(const std::string& s) { return plat::write_stdout(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
void err_text(const std::string& s) { plat::write_stderr(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
// The same without needing memory (except at a Windows console, where a failure is silent).
void err_fixed(const char* s) {
    try { plat::write_stderr(reinterpret_cast<const uint8_t*>(s), std::strlen(s)); } catch (const std::bad_alloc&) {}
}

bool parse_uint(const std::string& s, uint32_t* out) {
    if (s.empty() || s.size() > 9) return false;
    uint32_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + uint32_t(c - '0');
    }
    *out = v;
    return true;
}

// Exactly `digits` hexadecimal digits; stored in lower case, as the program prints them.
bool parse_hex_id(const std::string& s, size_t digits, std::string* out) {
    if (s.size() != digits) return false;
    out->clear();
    for (char c : s) {
        if (c >= 'A' && c <= 'F') c = char(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        out->push_back(c);
    }
    return true;
}

bool prompt_passphrase(const char* prompt, bool confirm, SecBytes& pass, std::string* why) {
    if (!plat::read_passphrase(prompt, pass)) { *why = "the passphrase could not be read"; return false; }
    if (confirm) {
        SecBytes again;
        if (!plat::read_passphrase("Repeat it: ", again)) { *why = "the passphrase could not be read"; return false; }
        if (again != pass) { *why = "the two passphrases differ"; return false; }
    }
    return valid_passphrase(pass, why);
}

// At a terminal the passphrase is typed and the environment is not consulted, so that a
// variable left over from some earlier use can never be taken unseen. Without a terminal
// it comes from the environment. Either way the variable is removed from this process.
bool obtain_passphrase(const char* env_name, const char* prompt, bool confirm, SecBytes& pass, std::string* why) {
    if (plat::stdin_is_terminal()) {
        plat::forget_env(env_name);
        return prompt_passphrase(prompt, confirm, pass, why);
    }
    const bool have = plat::get_env(env_name, pass);
    plat::forget_env(env_name);
    if (!have) {
        *why = std::string("no passphrase: set ") + env_name + " or run from a terminal";
        return false;
    }
    return valid_passphrase(pass, why);
}

int cmd_selftest(bool heavy) {
    std::string failure;
    if (!crypto_selftest(heavy, &failure)) {
        err_text("selftest FAILED: " + failure + "\n");
        return 5;
    }
    // The learning core, in memory only: store 200 cells, read every one back.
    uint8_t master[32];
    for (int i = 0; i < 32; ++i) master[i] = uint8_t(i * 7 + 1);
    Keys keys;
    keys.derive(master);
    Shape s;
    s.k = 32;
    s.rho = 4;
    ConstraintList cons;
    for (uint32_t i = 0; i < 200; ++i) {
        uint8_t addr[5] = {'t', uint8_t(i), uint8_t(i >> 8), 0, 0};
        uint8_t payload[PAYLOAD];
        for (size_t j = 0; j < PAYLOAD; ++j) payload[j] = uint8_t(i * 31 + j * 17);
        Constraint c;
        c.digest = address_digest(keys, addr, sizeof(addr));
        seal(keys, c.digest, payload, c.target);
        cons.push_back(c);
    }
    std::sort(cons.begin(), cons.end(), [](const Constraint& a, const Constraint& b) { return a.digest < b.digest; });
    Weights W(s);
    TrainResult tr = train(W, keys, cons, 1);
    bool ok = tr.ok();
    for (size_t i = 0; ok && i < cons.size(); ++i) {
        Features f;
        uint8_t raw[TARGET], payload[PAYLOAD];
        derive_features(keys, s, cons[i].digest, f);
        forward(W, f, raw);
        ok = std::memcmp(raw, cons[i].target, TARGET) == 0 && open_cell(keys, cons[i].digest, raw, payload);
    }
    if (!ok) {
        err_text("selftest FAILED: the learning core did not store and return 200 cells\n");
        return 5;
    }
    return out_text("selftest passed: SHA-256, HMAC, PBKDF2, scrypt known answers; learning core store/read-back\n") ? 0 : 7;
}

int cmd_create(const std::vector<std::string>& args) {
    if (args.size() < 3) { err_text(USAGE); return 2; }
    CreateParams cp;
    Options opts;
    for (size_t i = 3; i < args.size(); ++i) {
        if (args[i] == "--kdf-log2n" && i + 1 < args.size() && parse_uint(args[i + 1], &cp.kdf_logN)) ++i;
        else { err_text("unknown or incomplete option: " + args[i] + "\n"); return 2; }
    }
    if (cp.kdf_logN < KDF_LOGN_MIN || cp.kdf_logN > KDF_LOGN_MAX) { err_text("--kdf-log2n needs a number from 10 to 18\n"); return 2; }
    SecBytes pass;
    std::string why;
    if (!obtain_passphrase("NDB_PASSPHRASE", "New passphrase: ", true, pass, &why)) { err_text(why + "\n"); return 2; }
    if (cp.kdf_logN < KDF_LOGN_DEFAULT) err_text("warning: key derivation weaker than the default (2^15)\n");
    std::string err;
    std::unique_ptr<Archive> a = Archive::create(args[2], pass, cp, opts, &err);
    if (!a) { err_text("cannot create archive: " + err + "\n"); return 5; }
    if (!a->open_note().empty()) err_text("note: " + a->open_note() + "\n");
    return out_text("OK created empty archive (id " + a->archive_id() + ", generation 1, state " + a->state_id() + ")\n") ? 0 : 7;
}

// ---- open -------------------------------------------------------------------------------

// What the command line of `open` asks for.
struct OpenOptions {
    Options archive;
    SessionOptions session;
    bool strict = false, echo = false;
    std::string expected_id, expected_state;             // empty: not to be checked
    uint64_t min_generation = 0;
};

// False (after saying why) if the options cannot be used.
bool parse_open_options(const std::vector<std::string>& args, OpenOptions& o) {
    for (size_t i = 3; i < args.size(); ++i) {
        const bool has_value = i + 1 < args.size();
        if (args[i] == "--canonical") o.archive.canonical = true;
        else if (args[i] == "--ascii") o.session.ascii = true;
        else if (args[i] == "--strict") o.strict = true;
        else if (args[i] == "--echo") o.echo = true;
        else if (args[i] == "--max-rho" && has_value && parse_uint(args[i + 1], &o.archive.rho_max)) ++i;
        else if (args[i] == "--threads" && has_value && parse_uint(args[i + 1], &o.archive.threads)) ++i;
        else if (args[i] == "--confirm-absence") o.session.confirm_absence = true;
        else if (args[i] == "--expect-id" && has_value) {
            // An empty or malformed value must not silently switch the check off.
            if (!parse_hex_id(args[++i], 8, &o.expected_id)) { err_text("--expect-id needs 8 hexadecimal digits\n"); return false; }
        }
        else if (args[i] == "--expect-state" && has_value) {
            if (!parse_hex_id(args[++i], 16, &o.expected_state)) { err_text("--expect-state needs 16 hexadecimal digits\n"); return false; }
        }
        else if (args[i] == "--min-generation" && has_value) {
            uint32_t generation = 0;
            if (!parse_uint(args[++i], &generation)) { err_text("--min-generation needs a number\n"); return false; }
            o.min_generation = generation;
        }
        else { err_text("unknown or incomplete option: " + args[i] + "\n"); return false; }
    }
    if (o.archive.rho_max < RHO_MIN || o.archive.rho_max > RHO_MAX) { err_text("--max-rho needs a number from 1 to 15\n"); return false; }
    return true;
}

// Null (after saying why) if the archive cannot be opened. The passphrase is wiped either way.
std::unique_ptr<Archive> open_archive(const std::string& path, SecBytes& passphrase, const Options& opts) {
    OpenStatus status = OpenStatus::IoError;
    std::string err;
    std::unique_ptr<Archive> archive = Archive::open(path, passphrase, opts, &status, &err);
    secure_zero(passphrase.data(), passphrase.size());
    passphrase.clear();
    if (!archive) {
        // Only damage is an archive error; the other refusals say nothing about the archive.
        const char* kind = "CANNOT_OPEN";
        if (status == OpenStatus::Corrupt) kind = "ARCHIVE_ERROR";
        else if (status == OpenStatus::WrongPassphrase) kind = "WRONG_PASSPHRASE";
        else if (status == OpenStatus::Busy) kind = "IN_USE";
        err_text(std::string(kind) + " " + err + "\n");
    }
    return archive;
}

// The file authenticates under the passphrase; is it the archive the caller means? False
// after saying why not.
bool is_expected(const Archive& a, const OpenOptions& o) {
    if (!o.expected_id.empty() && o.expected_id != a.archive_id()) {
        err_text("ARCHIVE_ERROR this is archive " + a.archive_id() + ", not the expected " + o.expected_id + "\n");
        return false;
    }
    if (!o.expected_state.empty() && o.expected_state != a.state_id()) {
        err_text("ARCHIVE_ERROR the archive is in state " + a.state_id() + " (generation " + std::to_string(a.generation()) +
                 "), not the expected " + o.expected_state + ": an older copy, a diverged copy or another archive\n");
        return false;
    }
    if (a.generation() < o.min_generation) {
        err_text("ARCHIVE_ERROR generation " + std::to_string(a.generation()) + " is older than the expected minimum " +
                 std::to_string(o.min_generation) + " (an earlier copy of the archive?)\n");
        return false;
    }
    return true;
}

// Throws ArchiveError if the root of the archive cannot be read.
void show_banner(Archive& a, bool tty) {
    const Root r = a.root();
    std::string banner = "archive open: id " + a.archive_id() + ", generation " + std::to_string(a.generation()) +
                         ", state " + a.state_id() + ", " +
                         std::to_string(r.n_entities) + " entities, " + std::to_string(r.n_cells) + " cells";
    if (!a.open_note().empty()) banner += "\nnote: " + a.open_note();
    if (tty) banner += "\ntype HELP for the statement language, EXIT to leave";
    err_text(banner + "\n");
}

// Why a line that was read cannot be handed over as a statement; null if it can.
const char* why_refused(plat::LineResult result) {
    switch (result) {
        case plat::LineResult::TooLong:
            return "the line is longer than 1 MiB";
        case plat::LineResult::BadEncoding:
            return "the input is not valid Unicode text";
        case plat::LineResult::Cut:
            return "the terminal delivered a line at its length limit, so its end may be missing; "
                   "put long statements in a file or a pipe";
        case plat::LineResult::Unterminated:
            return "the input ends in the middle of this line (it has no line terminator), so the statement "
                   "may be incomplete; it was not executed";
        case plat::LineResult::Ok:
        case plat::LineResult::Eof:
        case plat::LineResult::Error:
            break;
    }
    return nullptr;
}

enum class NextLine { Handled, EndOfInput, InputError };

// Reads one line and executes or refuses it; what there is to say goes to `out` (nothing for a
// blank line or a comment). An input error is reported here. std::bad_alloc leaves this function
// only from before the line was acted on (query.hpp).
NextLine handle_next_line(Session& session, const OpenOptions& o, bool tty, SecBytes& line, SecBytes& out, Outcome& outcome) {
    // The prompt goes where the banner goes: results on standard output keep starting
    // with their status word also when they are piped or saved.
    if (tty) err_text(session.in_transaction() ? "ndb (transaction)> " : "ndb> ");
    const plat::LineResult result = plat::read_line(line, MAX_LINE);
    if (result == plat::LineResult::Eof) return NextLine::EndOfInput;
    if (result == plat::LineResult::Error) { err_text("input error: standard input could not be read\n"); return NextLine::InputError; }
    if (testhook::hit("line_memory") && session.in_transaction()) throw std::bad_alloc();      // only the test build can arm this
    if (const char* why = why_refused(result)) {
        outcome = session.refuse_line(why, out);
        return NextLine::Handled;
    }
    if (o.echo) {
        // Quoted like every other piece of text that came from outside: an echoed
        // line can never pass for a result line or carry terminal control codes.
        append(out, "> ");
        append_quoted(out, line.data(), line.size(), o.session.ascii);
        append(out, "\n");
    }
    outcome = session.execute(line, out);
    return NextLine::Handled;
}

// With --strict: a statement that was neither acquired nor answered.
bool fails_strict(Outcome outcome) {
    return outcome == Outcome::Invalid || outcome == Outcome::Rejected || outcome == Outcome::NotFound || outcome == Outcome::Exists;
}

// The exit status after one more answer: that of the most serious outcome so far.
int status_after(int status, Outcome outcome, bool strict) {
    int own = 0;
    if (outcome == Outcome::ArchiveError) own = 5;
    else if (outcome == Outcome::Rejected) own = 4;
    else if (outcome == Outcome::Invalid) own = 3;
    else if (strict && fails_strict(outcome)) own = 4;
    return std::max(status, own);
}

// Overwrites and releases a buffer that held statements or answers.
void discard(SecBytes& buffer) { SecBytes().swap(buffer); }

// Discards an open transaction, says so, and leaves no input or output behind. False if this
// or an earlier answer (`output_failed`: then nothing more is written) could not be written.
bool end_session(Session& session, SecBytes& out, bool output_failed) {
    const bool transaction_open = session.in_transaction();
    bool written = !output_failed;
    try {
        session.finish(out);
        if (written && !out.empty()) written = plat::write_stdout(out.data(), out.size());
    } catch (const std::bad_alloc&) {
        written = false;
        if (transaction_open) err_fixed("end of input: the open transaction was discarded\n");
    }
    discard(out);
    plat::wipe_pending_input();
    return written;
}

int stop_without_memory(const Session& session) {
    plat::wipe_pending_input();
    err_fixed("internal error: not enough memory to read or answer a line; it was not executed");
    if (session.in_transaction()) err_fixed(", the open transaction was discarded");
    err_fixed("; stopped\n");
    return 6;
}

// Answers standard input line by line until it ends or a reason to stop comes up. Returns the
// exit status.
int run_session(Session& session, const OpenOptions& o, bool tty) {
    int status = 0;
    bool output_failed = false;
    SecBytes line, out;
    for (;;) {
        Outcome outcome = Outcome::Empty;
        NextLine next = NextLine::EndOfInput;
        try {
            next = handle_next_line(session, o, tty, line, out, outcome);
        } catch (const std::bad_alloc&) {
            discard(out);
            discard(line);
            return stop_without_memory(session);
        }
        if (next == NextLine::InputError) status = 7;
        if (next != NextLine::Handled) break;

        bool written = out.empty();
        try {
            if (!written) written = plat::write_stdout(out.data(), out.size());
        } catch (const std::bad_alloc&) {}       // a result that cannot be written, whatever the reason
        // Nothing of the statement or of its answer is kept while waiting for the next line.
        discard(out);
        discard(line);
        status = status_after(status, outcome, o.strict);        // also when the answer could not be written
        // Stop at once: statements whose results nobody can see must not go on changing the archive.
        if (!written) { output_failed = true; break; }
        if (outcome == Outcome::Exit || outcome == Outcome::ArchiveError) break;
        if (o.strict && fails_strict(outcome)) {
            err_fixed("stopped at the first statement that was not acquired or answered (--strict)\n");
            break;
        }
    }
    discard(line);
    if (!end_session(session, out, output_failed)) {
        err_fixed("output error: a result could not be written to standard output; stopped\n");
        if (status != 5) status = 7;
    }
    return status;
}

int cmd_open(const std::vector<std::string>& args) {
    if (args.size() < 3) { err_text(USAGE); return 2; }
    OpenOptions options;
    if (!parse_open_options(args, options)) return 2;

    const bool tty = plat::stdin_is_terminal();
    SecBytes passphrase;
    std::string why;
    if (!obtain_passphrase("NDB_PASSPHRASE", "Passphrase: ", false, passphrase, &why)) { err_text(why + "\n"); return 2; }
    // The new passphrase of a later REKEY, when there is no terminal to ask at: read now,
    // into locked memory, so that it does not sit in the environment for the whole session.
    SecBytes rekey_passphrase;
    const bool have_rekey_passphrase = !tty && plat::get_env("NDB_NEW_PASSPHRASE", rekey_passphrase);
    plat::forget_env("NDB_NEW_PASSPHRASE");

    const std::unique_ptr<Archive> archive = open_archive(args[2], passphrase, options.archive);
    if (!archive || !is_expected(*archive, options)) return 5;
    try {
        show_banner(*archive, tty);
    } catch (const ArchiveError& e) {
        err_text(std::string("ARCHIVE_ERROR ") + e.what() + "\n");
        return 5;
    }

    Session session(*archive, options.session, [&](SecBytes& np, std::string* reason) {
        if (tty) return prompt_passphrase("New passphrase: ", true, np, reason);
        if (!have_rekey_passphrase) return false;         // no reason: none was supplied
        np = rekey_passphrase;
        return valid_passphrase(np, reason);
    });
    return run_session(session, options, tty);
}

int run_command(int argc, char** argv) {
    const std::vector<std::string> args = plat::command_line(argc, argv);
#ifdef NDB_TEST_HOOKS
    {
        SecBytes fault;
        if (plat::get_env("NDB_FAULT", fault) && !fault.empty()) {
            const std::string point(fault.begin(), fault.end());
            testhook::arm(point);
            err_text("TEST BUILD: fault injection armed (" + point + ")\n");
        }
    }
#endif
    if (args.size() < 2) { err_text(USAGE); return 2; }
    const std::string& cmd = args[1];
    if (cmd == "create") return cmd_create(args);
    if (cmd == "open") return cmd_open(args);
    if (cmd == "selftest") return cmd_selftest(args.size() > 2 && args[2] == "--heavy");
    if (cmd == "help" || cmd == "--help" || cmd == "-h") { out_text(USAGE); return 0; }
    err_text("unknown command: " + cmd + "\n");
    err_text(USAGE);
    return 2;
}

} // namespace

int main(int argc, char** argv) {
    plat::harden_process();
    try {
        return run_command(argc, argv);
    } catch (const std::bad_alloc&) {
        err_fixed("internal error: not enough memory\n");
        return 6;
    } catch (const ArchiveError& e) {
        err_text(std::string("ARCHIVE_ERROR ") + e.what() + "\n");
        return 5;
    } catch (const std::exception& e) {
        err_text(std::string("internal error: ") + e.what() + "\n");
        return 6;
    }
}
