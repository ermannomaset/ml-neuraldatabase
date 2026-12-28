#!/usr/bin/env python3
"""Interactive tests: the program at a real (pseudo) terminal.

Everything the other tests drive through pipes is driven here as a person would: typed
passphrases, the prompt, Ctrl+C, Ctrl+D, a pasted line longer than the terminal accepts.

  tty_test.py <path-to-ml-database> <work-directory> [<path-to-scripts/ndb.sh>]

Standard input is the terminal; standard output is a pipe, so that results and prompts can
be told apart; standard error is the terminal, as in "ml-database open a.ndb | tee log".
"""
import faulthandler, fcntl, os, pty, select, signal, subprocess, sys, termios, time

NDB, WORK = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
LAUNCHER = os.path.abspath(sys.argv[3]) if len(sys.argv) > 3 else None
os.makedirs(WORK, exist_ok=True)
os.chdir(WORK)
passed = failed = 0
faulthandler.dump_traceback_later(300, exit=True)      # never hang: say where, and fail

# On macOS the last process of a session takes the terminal with it (the other side then reads
# as "at its end" for ever), and a line that outgrows the terminal is not handed over cut: the
# terminal takes nothing more, not even the end of the line, until something is deleted.
MACOS = sys.platform == "darwin"


def check(cond, what, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("  FAIL: %s %s" % (what, detail))


class Terminal:
    def __init__(self, args, env=None, ignore_int=False, program=None):
        self.master, self.slave = pty.openpty()
        full = {k: v for k, v in os.environ.items() if not k.startswith("NDB_")}
        full.update(env or {})

        def setup():
            os.setsid()
            fcntl.ioctl(self.slave, termios.TIOCSCTTY, 0)
            signal.signal(signal.SIGINT, signal.SIG_IGN if ignore_int else signal.SIG_DFL)

        self.p = subprocess.Popen([program or NDB] + args, stdin=self.slave, stdout=subprocess.PIPE, stderr=self.slave,
                                  env=full, preexec_fn=setup, close_fds=True)
        self.shown = b""     # what the terminal displayed: prompts, notes and echoed typing
        self.out = b""       # standard output

    def pump(self, seconds):
        r, _, _ = select.select([self.master, self.p.stdout], [], [], seconds)
        if self.master in r and not self.read_master():
            time.sleep(0.01)
        if self.p.stdout in r:
            self.out += os.read(self.p.stdout.fileno(), 65536)
        return bool(r)

    def read_master(self):
        """Takes what the terminal displays; False if its other side is gone."""
        try:
            got = os.read(self.master, 65536)
        except OSError:
            got = b""
        self.shown += got
        return bool(got)

    def wait_shown(self, text, since=0, timeout=15):
        end = time.time() + timeout
        while text not in self.shown[since:]:
            if time.time() > end:
                return False
            self.pump(0.2)
        return True

    def ask(self, prompt, answer, since=None):
        """Waits for the prompt to appear (after `since`), then types."""
        mark = self.mark if since is None else since
        ok = self.wait_shown(prompt, mark)
        check(ok, "prompt %r appears" % prompt, repr(self.shown[-200:]))
        self.mark = self.shown.find(prompt, mark) + len(prompt) if ok else len(self.shown)
        os.write(self.master, answer)
        return ok

    mark = 0

    def echo_on(self):
        return bool(termios.tcgetattr(self.master)[3] & termios.ECHO)     # one terminal, two ends: same settings

    def finish(self, timeout=20):
        end = time.time() + timeout
        while self.p.poll() is None and time.time() < end:
            self.pump(0.05)
        if self.p.poll() is None:
            self.p.kill()
            check(False, "the program ended by itself")
        rest = self.p.stdout.read()
        self.out += rest or b""
        while select.select([self.master], [], [], 0.05)[0] and self.read_master():
            pass
        rc = self.p.wait()
        self.echo_after = self.echo_on()
        os.close(self.master)
        os.close(self.slave)
        return rc


def clean(name):
    for suffix in ("", ".tmp", ".lock"):
        try:
            os.remove(name + suffix)
        except FileNotFoundError:
            pass


SECRET, OTHER = "pàssword à la main".encode(), b"a second one"

# creation: typed twice, never shown; a stale environment variable is not used
clean("t.ndb")
t = Terminal(["create", "t.ndb", "--kdf-log2n", "10"], env={"NDB_PASSPHRASE": "stale"})
t.ask(b"New passphrase: ", SECRET + b"\n")
t.ask(b"Repeat it: ", SECRET + b"\n")
rc = t.finish()
check(rc == 0 and t.out.startswith(b"OK created empty archive"), "create at a terminal", repr((rc, t.out, t.shown)))
check(SECRET not in t.shown and SECRET not in t.out, "the passphrase is not shown")
check(t.echo_after, "echo is on again after the program")

clean("u.ndb")
t = Terminal(["create", "u.ndb", "--kdf-log2n", "10"])
t.ask(b"New passphrase: ", b"one\n")
t.ask(b"Repeat it: ", b"two\n")
rc = t.finish()
check(rc == 2 and b"the two passphrases differ" in t.shown and not os.path.exists("u.ndb"), "a mistyped repetition creates nothing", repr((rc, t.shown)))

# a session: prompt on the terminal, results on standard output
t = Terminal(["open", "t.ndb"], env={"NDB_PASSPHRASE": "stale"})
t.ask(b"Passphrase: ", SECRET + b"\n")
t.ask(b"ndb> ", 'SET Marco Età = 25\n'.encode())
t.ask(b"ndb> ", b"BEGIN\n")
t.ask(b"ndb (transaction)> ", b"SET Anna x = 1\n")
long_line = b'SET Anna note = "' + b"y" * 5000 + b'"\n'          # longer than a Linux terminal hands over
t.ask(b"ndb (transaction)> ", long_line)
if MACOS:
    time.sleep(1)
    os.write(t.master, b"\x15\n")                                   # Ctrl+U deletes the line that got stuck
t.ask(b"ndb (transaction)> ", b"COMMIT\n")
t.ask(b"ndb> ", b"REKEY\n")
t.ask(b"New passphrase: ", OTHER + b"\n")
t.ask(b"Repeat it: ", b"something else\n")
t.ask(b"ndb> ", b"REKEY\n")
t.ask(b"New passphrase: ", OTHER + b"\n")
t.ask(b"Repeat it: ", OTHER + b"\n")
t.ask(b"ndb> ", 'GET Marco Età\n'.encode())
t.ask(b"ndb> ", b"\x04")                                          # Ctrl+D
rc = t.finish()
lines = t.out.decode().splitlines()
check(rc == 3, "exit status of the session (it contains invalid statements)", str(rc))
check(any(l.startswith('COMMITTED set "Marco"."Età" = 25') for l in lines), "a typed statement is executed", repr(lines))
if MACOS:
    check(not any("yyy" in l for l in lines), "a line too long for the terminal is not executed", repr(lines))
    check(any(l.startswith("COMMITTED 1 staged operation") for l in lines), "and the transaction goes on without it", repr(lines))
else:
    check(any(l.startswith("INVALID the terminal delivered a line at its length limit") for l in lines), "a line cut by the terminal is refused", repr(lines))
    check(any(l.startswith("COMMITTED 1 staged operation (1 statement of this transaction was refused") for l in lines), "and counted as refused", repr(lines))
check("INVALID the new passphrase was not accepted: the two passphrases differ" in lines, "REKEY says why", repr(lines))
check(any(l.startswith("COMMITTED rekey") for l in lines), "REKEY at the terminal", repr(lines))
check('OK "Marco"."Età" = 25' in lines, "the content after REKEY", repr(lines))
check(b"ndb> " not in t.out and all(l.split(" ")[0] in ("OK", "COMMITTED", "INVALID", "STAGED") for l in lines), "standard output holds results only", repr(lines))
check(OTHER not in t.shown and OTHER not in t.out and SECRET not in t.shown, "no passphrase is shown")
check(b"archive open: id " in t.shown, "the banner goes to the terminal")

t = Terminal(["open", "t.ndb"])
t.ask(b"Passphrase: ", SECRET + b"\n")
rc = t.finish()
check(rc == 5 and b"WRONG_PASSPHRASE" in t.shown, "the old passphrase no longer opens", repr((rc, t.shown)))

# Ctrl+D in the middle of a line: twice, the second time as end of input
t = Terminal(["open", "t.ndb"])
t.ask(b"Passphrase: ", OTHER + b"\n")
t.ask(b"ndb> ", b"SET Marco x = 1\x04\x04")
rc = t.finish()
check(rc == 3 and t.out.startswith(b"INVALID the input ends in the middle of this line"), "an unfinished typed line is not executed", repr((rc, t.out)))

# Ctrl+C at the passphrase prompt ends the program and leaves the terminal usable
t = Terminal(["open", "t.ndb"])
t.wait_shown(b"Passphrase: ")
check(not t.echo_on(), "echo is off while the passphrase is typed")
os.write(t.master, b"half of it\x03")
rc = t.finish()
check(rc == -signal.SIGINT, "Ctrl+C at the passphrase prompt ends the program", str(rc))
check(t.echo_after, "echo is on again after Ctrl+C")
check(b"half of it" not in t.shown, "what was typed is not shown")
t = Terminal(["open", "t.ndb"])
t.wait_shown(b"Passphrase: ")
t.p.send_signal(signal.SIGTERM)
rc = t.finish()
check(rc == -signal.SIGTERM and t.echo_after, "the same for a termination signal", str(rc))

# a caller that ignores Ctrl+C keeps it ignored at the prompt
t = Terminal(["open", "t.ndb"], ignore_int=True)
t.wait_shown(b"Passphrase: ")
os.write(t.master, b"\x03")
time.sleep(0.3)
check(t.p.poll() is None, "an ignored Ctrl+C stays ignored")
os.write(t.master, OTHER + b"\n")
t.ask(b"ndb> ", b"EXIT\n")
rc = t.finish()
check(rc == 0, "and the session goes on", repr((rc, t.shown)))

# a passphrase longer than the terminal hands over is refused, not used cut
clean("v.ndb")
t = Terminal(["create", "v.ndb", "--kdf-log2n", "10"])
t.wait_shown(b"New passphrase: ")
os.write(t.master, b"p" * 5000 + b"\n")
if MACOS:
    time.sleep(1)
    check(t.p.poll() is None and not os.path.exists("v.ndb"), "an over-long passphrase is not taken by the terminal")
    os.write(t.master, b"\x03")
rc = t.finish()
check(b"Repeat it: " not in t.shown, "a part of an over-long passphrase is not taken for the whole", repr(t.shown[-200:]))
if MACOS:
    check(rc == -signal.SIGINT and not os.path.exists("v.ndb"), "Ctrl+C ends that prompt and nothing was created", repr((rc, t.shown[-200:])))
else:
    check(rc == 2 and not os.path.exists("v.ndb"), "an over-long typed passphrase is refused", repr((rc, t.shown[-200:])))

# the launcher that the VS Code tasks start: creates the archive the first time, then opens it
if LAUNCHER:
    home = os.path.join(WORK, "home")
    env = {"NDB_HOME": home, "NDB_BUILD": os.path.dirname(NDB)}
    for name in ("people.ndb", "people.ndb.lock"):
        if os.path.exists(os.path.join(home, name)):
            os.remove(os.path.join(home, name))
    t = Terminal([LAUNCHER, "open", "people"], env=env, program="bash")
    t.ask(b"New passphrase: ", SECRET + b"\n")
    t.ask(b"Repeat it: ", SECRET + b"\n")
    t.ask(b"Passphrase: ", SECRET + b"\n")
    t.ask(b"ndb> ", 'SET Marco Età = 25\n'.encode())
    t.ask(b"ndb> ", b"EXIT\n")
    rc = t.finish()
    check(rc == 0 and b"OK created empty archive" in t.out and 'COMMITTED set "Marco"."Età" = 25'.encode() in t.out,
          "the launcher creates and opens an archive", repr((rc, t.out, t.shown[-300:])))
    t = Terminal([LAUNCHER, "open", "people"], env=env, program="bash")
    t.ask(b"Passphrase: ", SECRET + b"\n")
    t.ask(b"ndb> ", 'GET Marco Età\n'.encode())
    t.ask(b"ndb> ", b"EXIT\n")
    rc = t.finish()
    check(rc == 0 and t.out.decode() == 'OK "Marco"."Età" = 25\n', "the launcher opens it again with its content", repr((rc, t.out)))
    check(SECRET not in t.shown, "the launcher shows no passphrase")

print("[tty] %d checks passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
