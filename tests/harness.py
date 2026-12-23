"""Running bloodwalk and the oracle (Binwalk 3.1.0), and remembering results.

The oracle never changes, so its answers are kept in a database keyed by file
content; a file that hangs or crashes it is asked about once, ever. Checks that
passed are remembered per bloodwalk binary, so repeating a run is free.
"""
import collections, hashlib, json, os, pickle, shutil, signal, sqlite3, stat, subprocess, sys, tempfile, threading

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.environ.get("BW_REF", "/usr/bin/binwalk")
SAMPLES = os.path.realpath(os.environ.get("BW_SAMPLES", os.path.join(HERE, "../../toolchain/samples")))
FIELDS = ("offset", "size", "name", "confidence", "description", "always_display", "extraction_declined")
HANG, CRASH = "HANG", "CRASH"
HUGE = "huge"  # stands for the content of a file too large to hash
MINE_TIMEOUT = 60


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while piece := f.read(1 << 20):
            h.update(piece)
    return h.hexdigest()


class Store:
    """A key-value table shared by threads."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("pragma journal_mode=wal")
        self.db.execute("pragma synchronous=off")
        self.db.execute("create table if not exists kv (k text primary key, v blob)")

    def get(self, *key):
        with self.lock:
            row = self.db.execute("select v from kv where k=?", (repr(key),)).fetchone()
        return pickle.loads(row[0]) if row else None

    def put(self, value, *key):
        with self.lock:
            self.db.execute("insert or replace into kv values (?,?)", (repr(key), pickle.dumps(value)))


store = Store(os.path.expanduser("~/.cache/bloodwalk-tests/results.sqlite"))


def run(argv, cwd, timeout):
    """Completed process, or None on timeout. Kills the whole process group
    either way: upstream can exit while a tool it started still runs."""
    p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE, start_new_session=True)
    try:
        _, err = p.communicate(timeout=timeout)
        return subprocess.CompletedProcess(argv, p.returncode, b"", err)
    except subprocess.TimeoutExpired:
        return None
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.communicate()


def lost(p):
    """The oracle's main loop can exit before collecting its last result: no
    output, and either success or a worker panic. Ask again."""
    return p.returncode == 0 or b"closed channel" in p.stderr


def scan(tool, path, flags, timeout):
    for _ in range(20):
        with tempfile.TemporaryDirectory(prefix="bwt-") as d:
            p = run([tool, "-q", "-l", "log.json", *flags, path], d, timeout)
            if p is None:
                return HANG
            log = os.path.join(d, "log.json")
            if os.path.exists(log):
                try:
                    hits = json.load(open(log))[0]["Analysis"]["file_map"]
                except ValueError:
                    if tool == REF:
                        continue  # it exited while still writing
                    return CRASH
                return sorted(tuple(h[f] for f in FIELDS) for h in hits)
        if not lost(p):
            return CRASH
    return CRASH


def tree(root):
    """path -> type, mode, content. Never opens FIFOs; hashes in pieces."""
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            st = os.lstat(p)
            body = ""
            if stat.S_ISLNK(st.st_mode):
                body = os.readlink(p).replace(root, "<root>")
            elif stat.S_ISREG(st.st_mode):
                body = HUGE if st.st_size > 1 << 30 else digest(p)[:16]
            out[os.path.relpath(p, root)] = (oct(stat.S_IFMT(st.st_mode)), oct(stat.S_IMODE(st.st_mode)), body)
    return out


def extract(tool, path, timeout, flags=("-e", "-M")):
    d = os.path.realpath(tempfile.mkdtemp(prefix="bwt-"))
    try:
        p = run([tool, "-q", *flags, path], d, timeout)
        if p is None:
            return HANG
        if p.returncode not in (0, 1) and not lost(p):
            return CRASH
        return tree(d)
    finally:
        # Extracted trees may contain unreadable directories.
        subprocess.run(["chmod", "-R", "u+rwX", d], stderr=subprocess.DEVNULL)
        shutil.rmtree(d, ignore_errors=True)


def oracle(kind, path, sha, ask):
    """The oracle's remembered answer; ask() supplies it the first time."""
    got = store.get("ref", kind, sha)
    if got is None:
        got = ask()
        store.put(got, "ref", kind, sha)
    return got


def compare(kind, path, sha, ask, mine, again=None):
    """("ok" | "no-ref" | "DIFF" | "FAIL", details). again() reruns bloodwalk;
    give it only where external tools, some of which fail at random on damaged
    input, take part in the result."""
    if mine in (HANG, CRASH):
        # An external tool that hangs on damaged input stops upstream just the same.
        if again and mine == HANG and ask() == HANG:
            return "no-ref", []
        return "FAIL", [f"  bloodwalk: {mine}"]
    if isinstance(mine, dict) and any(body == HUGE for _, _, body in mine.values()):
        return "no-ref", []  # upstream may exit while its tool is still writing it
    ref = oracle(kind, path, sha, ask) if sha else ask()
    if ref in (HANG, CRASH):
        return "no-ref", []
    # Some oracle answers are random: lost results, UBI size ties broken by hash
    # order, equal hits by UUID. A difference must survive fresh attempts.
    for _ in range(6):
        if ref == mine:
            return "ok", []
        ref = ask()
        if ref in (HANG, CRASH):
            return "no-ref", []  # its first answer was from exiting too early
        if again and ref != mine:
            mine = again()
        if ref == mine and sha:
            store.put(ref, "ref", kind, sha)
    return "DIFF", describe(ref, mine)


def describe(ref, mine):
    if isinstance(mine, dict) and isinstance(ref, dict):
        return [f"  {len(ref)} entries, mine {len(mine)}"] + [
            f"  {k}: ref={ref.get(k)} mine={mine.get(k)}"
            for k in sorted(ref.keys() | mine.keys()) if ref.get(k) != mine.get(k)]
    if not isinstance(ref, list) or not isinstance(mine, list):
        return [f"  ref   {ref}", f"  mine  {mine}"]
    r, m = collections.Counter(ref), collections.Counter(mine)
    return [f"  ref   {x}" for x in r - m] + [f"  mine  {x}" for x in m - r]


# With stub tools on PATH, each extraction tool records its arguments and input
# instead of extracting, so that how it is called can be compared.
TOOLS = """7z 7zzs tar sasquatch sasquatch-v4be tsk_recover cabextract dmg2img dtc dumpifs jefferson
vmlinux-to-elf lz4 lzfse lzop unrar srec2bin ubireader_extract_images ubireader_extract_files
uefi-firmware-parser unyaffs zstd""".split()
STUB = """#!/bin/sh
{
    echo "tool ${0##*/}"
    for a in "$@"; do
        echo "arg ${a##*/}"
        [ -f "$a" ] && sha256sum < "$a" && { [ -L "$a" ] && echo link || echo file; }
    done
} > stub.txt
exit 0
"""


def stub_wrapper(tool, into):
    """A command that runs `tool` with every extraction tool stubbed."""
    bins = os.path.join(into, "stubs")
    os.makedirs(bins, exist_ok=True)
    for t in TOOLS:
        with open(os.path.join(bins, t), "w") as f:
            f.write(STUB)
        os.chmod(os.path.join(bins, t), 0o755)
    path = os.path.join(into, "stubbed-" + os.path.basename(tool))
    with open(path, "w") as f:
        f.write(f'#!/bin/sh\nPATH="{bins}:$PATH" exec "{tool}" "$@"\n')
    os.chmod(path, 0o755)
    return path


def cost(argv, cwd):
    """(user-mode instructions, peak RSS in KiB) of a command and its children;
    None if it fails. Unlike time, instruction counts barely vary between runs
    or under load."""
    p = subprocess.run([sys.executable, "-IS", os.path.join(HERE, "cost.py"), *argv], cwd=cwd, capture_output=True, text=True)
    if p.returncode == 2:
        sys.exit(p.stderr)
    return tuple(map(int, p.stdout.split())) if p.returncode == 0 else None
