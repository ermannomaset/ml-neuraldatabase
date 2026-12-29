// Statement language: tokenizer, parser and executor. One statement per line.
// Every result starts with a status word so that outcomes can never be confused:
//   OK  NOT_FOUND  EXISTS  UNCHANGED  STAGED  COMMITTED  REJECTED  INVALID  ARCHIVE_ERROR
#pragma once
#include "archive.hpp"

#include <functional>
#include <string>

namespace ndb {

enum class Outcome {
    Ok,            // a query answered, or a neutral command done
    NotFound,      // the entity or attribute is not in the archive
    Exists,        // INSERT / CREATE refused: already present
    Unchanged,     // the request would not change anything
    Staged,        // accepted into the open transaction, not yet acquired
    Committed,     // acquired: trained, verified, durable
    Rejected,      // a commit failed; the archive is unchanged
    Invalid,       // the request itself is not valid
    ArchiveError,  // the archive cannot be trusted
    Exit,          // EXIT / QUIT
    Empty          // blank line or comment
};

struct SessionOptions {
    bool ascii = false;        // escape every non-ASCII character in output
    // After any NOT_FOUND answer, check that the weights in memory are still exactly the
    // authenticated image, so that absence can never be the echo of memory damage.
    bool confirm_absence = false;
};

class Session {
public:
    // Called by REKEY to obtain the new passphrase. Returns false if there is none that can be
    // used; the string then says why, or stays empty if none was supplied at all.
    using NewPassphrase = std::function<bool(SecBytes&, std::string*)>;
    Session(Archive& archive, const SessionOptions& opts, NewPassphrase new_passphrase = nullptr);

    // Executes one line and appends the complete textual result (newline terminated) to `out`.
    // Afterwards the dead part of the calling thread's stack is overwritten (scrub_stack(),
    // secure.hpp): the caller needs 64 KiB of free stack.
    // Lack of memory is an answer like any other. Only if there is none even for an answer
    // does std::bad_alloc leave this function, and then nothing at all has been done.
    Outcome execute(const SecBytes& line, SecBytes& out);
    // Answers INVALID for a line that could not even be handed over as a statement (too long,
    // cut, not text). Inside a transaction it counts as refused like any other.
    Outcome refuse_line(const char* why, SecBytes& out);

    bool in_transaction() const { return in_tx_; }
    // Called at end of input: discards an open transaction and reports it.
    void finish(SecBytes& out);

private:
    class Statement;                   // one statement being executed: its parser and its handlers (query.cpp)
    Outcome execute_statement(const SecBytes& line, SecBytes& out);
    Outcome run(const SecBytes& line, SecBytes& out, bool& is_query);
    void leave_transaction() { in_tx_ = false; refused_in_tx_ = 0; }

    Archive& a_;
    SessionOptions opts_;
    NewPassphrase new_passphrase_;
    bool in_tx_ = false;
    // Statements of the open transaction that were answered INVALID, EXISTS or REJECTED, and
    // mutations answered NOT_FOUND (FORMAT.md 9); UNCHANGED is neither staged nor refused.
    size_t refused_in_tx_ = 0;
};

} // namespace ndb
