"""Running bloodwalk and the oracle (Binwalk), and remembering results.

The oracle never changes, so its answers are kept in a database keyed by file
content; a file that hangs or crashes it is not asked about again. Checks that
passed are remembered per bloodwalk binary and version of these scripts, so
repeating a run is free. $BW_RESULTS names another database.
"""
import collections, hashlib, json, os, pickle, shutil, signal, sqlite3, stat, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.environ.get("BW_REF") or os.path.join(HERE, "../../toolchain/binwalk-dev/binwalk")
SAMPLES = os.path.realpath(os.environ.get("BW_SAMPLES", os.path.join(HERE, "../../toolchain/samples")))
FIELDS = ("offset", "size", "name", "confidence", "description", "always_display", "extraction_declined")
HANG, CRASH = "HANG", "CRASH"
HUGE = "huge"  # stands for the content of a file too large to hash
TREE_LOG = "<log>"  # stands for a path: what the log says of each extraction
MINE_TIMEOUT = 20


def no_browser():
    """-E opens a browser. While testing, put a stand-in first on PATH that only
    writes down what it was asked to open, in the file $BW_OPENED names."""
    d = os.path.expanduser("~/.cache/bloodwalk-tests/no-browser")
    os.makedirs(d, exist_ok=True)
    for name in ("xdg-open", "open", "x-www-browser", "sensible-browser"):
        path = os.path.join(d, name)
        with open(f"{path}.{os.getpid()}", "w") as f:
            f.write('#!/bin/sh\n[ -n "$BW_OPENED" ] && printf "%s\\n" "$@" >> "$BW_OPENED"\nexit 0\n')
        os.chmod(f"{path}.{os.getpid()}", 0o755)
        os.replace(f"{path}.{os.getpid()}", path)
    os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "")
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER"):
        os.environ.pop(name, None)


no_browser()


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while piece := f.read(1 << 20):
            h.update(piece)
    return h.hexdigest()


# Answers and passes are kept apart by what gave them.
REF_ID = digest(REF)[:12] if os.path.exists(REF) else ""


class Store:
    """A key-value table shared by threads."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.lock = threading.Lock()
        # Other runs may use the same file; wait for them.
        self.db = sqlite3.connect(path, timeout=120, check_same_thread=False, isolation_level=None)
        if self.db.execute("pragma journal_mode").fetchone()[0] != "wal":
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


RESULTS = os.environ.get("BW_RESULTS") or os.path.expanduser("~/.cache/bloodwalk-tests/results.sqlite")
GENERATED = os.path.join(os.path.dirname(os.path.abspath(RESULTS)), "generated")
store = Store(RESULTS)


def generated(group):
    """The directory of what tests/samples/GROUP.py writes. There is one for each
    version of the script, as worktrees with different versions may run at once."""
    script = os.path.join(HERE, "samples", group + ".py")
    out = os.path.join(GENERATED, f"{group}-{digest(script)[:12]}")
    if not os.path.isdir(out):
        # Built aside: a script that fails halfway must not leave a partial set.
        new = f"{out}.{os.getpid()}"
        try:
            subprocess.run([sys.executable, script, new], check=True, stdout=subprocess.DEVNULL, timeout=120)
            os.rename(new, out)
        except OSError:
            if not os.path.isdir(out):  # else another run was faster
                raise
        finally:
            shutil.rmtree(new, ignore_errors=True)
        for name in os.listdir(GENERATED):
            path = os.path.join(GENERATED, name)
            if time.time() - os.stat(path).st_mtime > 30 * 86400:
                shutil.rmtree(path, ignore_errors=True)
    os.utime(out)
    return out


last = threading.local()  # .why: how this thread's last command ended


def cpu_seconds(pid):
    """CPU time used by all threads of a process, without its children."""
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rpartition(")")[2].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def run(argv, cwd, timeout):
    """Completed process, or None if it hangs: it used `timeout` seconds of CPU
    time itself, so that a busy machine does not count, or four times that went
    by. Kills the whole process group either way: upstream can exit while a tool
    it started still runs."""
    p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE, start_new_session=True)
    try:
        end = time.monotonic() + 4 * timeout
        while True:
            try:
                _, err = p.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if cpu_seconds(p.pid) > timeout or time.monotonic() > end:
                    return None
        last.why = f"exit {p.returncode}, stderr: {err[:150].decode(errors='replace').strip()!r}"
        return subprocess.CompletedProcess(argv, p.returncode, b"", err)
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
    # Not the file's fault: a full disk, say. Must not be remembered.
    raise OSError(f"{tool} keeps writing no log: {last.why}")


def tree(root):
    """path -> type, mode, content. Never opens FIFOs; hashes in pieces. Makes
    everything readable, since archives may say otherwise."""
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            st = os.lstat(p)
            body = ""
            if stat.S_ISLNK(st.st_mode):
                body = os.readlink(p).replace(root, "<root>")
            elif stat.S_ISREG(st.st_mode):
                if not st.st_mode & stat.S_IRUSR:
                    os.chmod(p, 0o600)
                body = HUGE if st.st_size > 1 << 30 else digest(p)[:16]
            elif stat.S_ISDIR(st.st_mode) and st.st_mode & 0o500 != 0o500:
                os.chmod(p, 0o700)
            out[os.path.relpath(p, root)] = (oct(stat.S_IFMT(st.st_mode)), oct(stat.S_IMODE(st.st_mode)), body)
    return out


def logged_extractions(path, root):
    """What the log says about extracting the first file: which hits, by what
    extractor and with what result. (Upstream's later entries are not valid JSON.)"""
    try:
        with open(path) as f:
            first = json.JSONDecoder().raw_decode(f.read().lstrip("[\n"))[0]["Analysis"]
    except (OSError, ValueError):
        return None
    hits = {h["id"]: (h["offset"], h["name"]) for h in first["file_map"]}
    return sorted((*hits[i], x["success"], x["extractor"], x["size"], x["do_not_recurse"], x["output_directory"].replace(root, "<root>"))
                  for i, x in first["extractions"].items())


def extract(tool, path, timeout, flags=("-e", "-M")):
    d = os.path.realpath(tempfile.mkdtemp(prefix="bwt-"))
    try:
        log = os.path.join(d, "log.json")
        p = run([tool, "-q", "-l", log, *flags, path], d, timeout)
        if p is None:
            return HANG
        if p.returncode not in (0, 1) and not lost(p):
            return CRASH
        said = logged_extractions(log, d)
        if os.path.exists(log):
            os.remove(log)
        return {**tree(d), TREE_LOG: ("log", "", repr(said))}
    finally:
        # Extracted trees may contain unreadable directories.
        subprocess.run(["chmod", "-R", "u+rwX", d], stderr=subprocess.DEVNULL)
        shutil.rmtree(d, ignore_errors=True)


def finishes(tool, path):
    """Where the oracle has no answer, bloodwalk must still finish, extracting too."""
    mine = extract(tool, path, MINE_TIMEOUT)
    return ("FAIL", [f"  bloodwalk: {mine} ({last.why})"]) if mine in (HANG, CRASH) else ("no-ref", [])


def oracle(kind, path, sha, ask):
    """The oracle's remembered answer; ask() supplies it the first time.
    Forgoing a comparison for good takes two failures: one may be due to load."""
    got = store.get("ref", REF_ID, kind, sha)
    if got is None:
        got = ask()
        if got in (HANG, CRASH):
            got = ask()
        store.put(got, "ref", REF_ID, kind, sha)
    return got


differences = []  # confirmed ones in this run


def compare(kind, path, sha, ask, mine, again=None):
    """("ok" | "no-ref" | "DIFF" | "FAIL", details). again() reruns bloodwalk;
    give it only where external tools, some of which fail at random on damaged
    input, take part in the result."""
    if mine in (HANG, CRASH):
        # An external tool that hangs on damaged input stops upstream just the same.
        if again and mine == HANG and ask() == HANG:
            return "no-ref", []
        return "FAIL", [f"  bloodwalk: {mine}" + (f" ({last.why})" if mine == CRASH else "")]
    if isinstance(mine, dict) and any(body == HUGE for _, _, body in mine.values()):
        return "no-ref", []  # upstream may exit while its tool is still writing it
    ref = oracle(kind, path, sha, ask) if sha else ask()
    if ref in (HANG, CRASH):
        return "no-ref", []
    # Some oracle answers are random: lost results, UBI size ties broken by hash
    # order, equal hits by UUID. A difference must survive fresh attempts, until
    # there are so many that the run has failed whatever they say.
    if ref == mine:
        return "ok", []
    for _ in range(6 if len(differences) < 10 else 0):
        ref = ask()
        if ref in (HANG, CRASH):
            return "no-ref", []  # its first answer was from exiting too early
        if again and ref != mine:
            mine = again()
        if ref == mine:
            if sha:
                store.put(ref, "ref", REF_ID, kind, sha)
            return "ok", []
    differences.append(path)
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
TOOLS = """7zz tar sasquatch sasquatch-v4be tsk_recover cabextract dmg2img dtc dumpifs jefferson
vmlinux-to-elf lz4 lzfse lzop unrar srec_cat ubireader_extract_images ubireader_extract_files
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
