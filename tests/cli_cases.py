"""Command-line behaviour: output text, exit codes, files, JSON and entropy logs."""
import json, os, re, shutil, subprocess, tempfile
import harness as H

C = os.path.join(H.SAMPLES, "corpus")
GZ, ZIP, TAR, ELF, PNG = (os.path.join(C, n) for n in ("gzip.gz", "zipdeflate.zip", "tarball.tar", "elf_sysbin.bin", "png.png"))

# Arguments whose output, files and exit code must be the same.
SAME = [
    ([ZIP],), ([ELF],), (["-Me", ELF],), (["-e", PNG],), (["-e", "-C", "out", GZ],), (["-q", GZ],), (["-q", "-l", "-", GZ],),
    ([GZ, "-y", "GZIP"],), ([GZ, "-x", "gzip,zip"],), (["-a", GZ],), (["-t4", GZ],), (["--", GZ],),
    (["-L"],), (["-qL"],), (["-E", GZ],), (["-eM", ZIP],), (["--search-all", "--quiet", GZ],),
    (["--bad", GZ],), (["--carve", GZ],), (["--stdin"],), (["-E", "--png", "x", GZ],), (["-x", "a", "-y", "b", GZ],), (["-eE", GZ],), (["-q", "-q", GZ],), ([GZ, ZIP],),
    (["-t", "0", GZ],), ([],), (["-y", "gzip", GZ],), (["nonexistent"],), (["-e", "nonexistent"],), (["-E", "nonexistent"],), (["/etc"],),
    (["-l", "/nonexistent/x", GZ],), (["-e", "-C", "/proc/x", GZ],), (["-e", "-t", "0", GZ],), (["-E", "-t", "0", GZ],), (["-L", "-t", "0"],),
    ([GZ, "-y", ""],), ([GZ, "-y", "gzip,"],), ([GZ, "-x", ""],), ([b"\xff.gz"],), (["-t", "x", GZ],), (["-l"],), (["-E", "-l", "/nonexistent/x", GZ],),
]


def once(tool, args, env):
    """(exit code, stdout without the elapsed time, files left behind)."""
    d = os.path.realpath(tempfile.mkdtemp(prefix="bwt-"))
    try:
        p = subprocess.run([tool, *args], cwd=d, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, env={**os.environ, **env})
        files = sorted(os.path.relpath(os.path.join(r, n), d) for r, ds, fs in os.walk(d) for n in ds + fs)
        out = re.sub(r"in [\d.]+ (milli)?seconds", "in TIME", p.stdout).replace(d, "<dir>")
        if any("M" in x for x in map(os.fsdecode, args) if x.startswith("-")):
            out = re.sub(r"Analyzed \d+ files?", "Analyzed N", out)  # the oracle miscounts
        return p.returncode, out, files, p.stderr
    finally:
        shutil.rmtree(d, ignore_errors=True)


def same(tool, args, env):
    mine = once(tool, args, env)
    if mine[0] and not mine[3]:
        return "FAIL", ["  failed without a message on stderr"]
    for _ in range(8):  # the oracle can lose results
        ref = once(H.REF, args, env)
        if mine[:3] == ref[:3]:
            return "ok", []
    return "DIFF", [f"  exit {ref[0]} vs {mine[0]}", f"  files ref={ref[2]} mine={mine[2]}"] + [
        f"  {x!r} vs {y!r}" for x, y in zip(ref[1].splitlines(), mine[1].splitlines()) if x != y]


def same_twice(tool, args):
    """The exit code when the output of an earlier run is in the way."""
    def second(t):
        d = tempfile.mkdtemp(prefix="bwt-")
        try:
            return [subprocess.run([t, "-q", *args], cwd=d, capture_output=True, timeout=30).returncode for _ in range(2)]
        finally:
            shutil.rmtree(d, ignore_errors=True)
    mine, ref = second(tool), second(H.REF)
    return ("ok", []) if mine == ref else ("DIFF", [f"  exits {ref} vs {mine}"])


def full(tool, args):
    """The exit code when the output cannot be written."""
    d = tempfile.mkdtemp(prefix="bwt-")
    try:
        with open("/dev/full", "wb") as out:
            mine, ref = (subprocess.run([t, *args], cwd=os.path.join(d), stdout=out, stderr=subprocess.PIPE, timeout=30) for t in (tool, H.REF))
        if not args[0].startswith("-L") and mine.returncode == 0 or bool(mine.stderr) != bool(ref.stderr):
            return "FAIL", ["  lost its output without saying so"]
        return ("ok", []) if mine.returncode == ref.returncode else ("DIFF", [f"  exit {ref.returncode} vs {mine.returncode}"])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def log_text(tool, args, script=None):
    d = os.path.realpath(tempfile.mkdtemp(prefix="bwt-"))
    try:
        subprocess.run([tool, "-q", "-l", "log", *args], cwd=d, capture_output=True, timeout=30)
        with open(os.path.join(d, "log")) as f:
            return re.sub(r'"[0-9a-f]{8}-[0-9a-f-]{27}"', '"ID"', f.read()).replace(d, "<dir>")
    except FileNotFoundError:
        return None
    finally:
        shutil.rmtree(d, ignore_errors=True)


def same_log(tool, args):
    mine = log_text(tool, args)
    for _ in range(8):
        if mine == log_text(H.REF, args):
            return "ok", []
    return "DIFF", ["  logs differ"]


def recursive_log(tool):
    log = json.loads(log_text(tool, ["-eM", TAR]))
    return ("ok", []) if len(log) == 3 else ("FAIL", [f"  {len(log)} entries, expected 3"])


def unreadable(tool):
    """Files whose names are not UTF-8 are reported, not skipped."""
    path = os.path.join(H.SAMPLES, "generated", "archive", "zip_name_not_utf8.zip")
    names = lambda t: sorted(re.findall(r"(?:read|open file) .*?/0/(\S*?):?(?: .*)?$", once(t, ["-eM", path], {})[3], re.M))
    mine = names(tool)
    for _ in range(8):
        if len(mine) == 4 and mine == names(H.REF):
            return "ok", []
    return "DIFF", [f"  {names(H.REF)} vs {mine}"]


def missing_tool(tool):
    """A tool that is not installed is named, as upstream does."""
    code, out, files, err = once(tool, ["-e", ZIP], {"PATH": "/nonexistent"})
    good = "7z" in err and once(H.REF, ["-e", ZIP], {"PATH": "/nonexistent"})[:3] == (code, out, files)
    return ("ok", []) if good else ("FAIL", [f"  {err!r}"])


def threads(tool):
    """Output and extracted files must not depend on the number of threads."""
    fw = sorted(os.listdir(os.path.join(H.SAMPLES, "firmware")))[0]
    args = ["-eM", os.path.join(H.SAMPLES, "firmware", fw)]
    runs = [once(tool, ["-t", n, *args], {})[:3] for n in ("1", "3", "16", "16")]
    return ("ok", []) if all(r == runs[0] for r in runs) else ("FAIL", ["  results depend on --threads"])


def cases(tool):
    for args, in SAME:
        yield " ".join(ascii(os.fsdecode(os.path.basename(x)))[1:-1] for x in args) or "(no arguments)", lambda a=args: same(tool, a, {})
    for args in ([ELF], ["-e", ELF], ["-L"]):
        yield "in color: " + os.path.basename(args[-1]), lambda a=args: same(tool, a, {"CLICOLOR_FORCE": "1"})
    for args in ([ZIP], ["-e", ZIP], ["-e", PNG], ["-E", ELF]):
        yield "log of " + " ".join(os.path.basename(x) for x in args), lambda a=args: same_log(tool, a)
    for args in (["-e", GZ], ["-E", GZ]):
        yield "twice: " + args[0], lambda a=args: same_twice(tool, a)
    for args in (["-L"], [GZ], ["nonexistent"]):
        yield "full disk: " + os.path.basename(args[0]), lambda a=args: full(tool, a)
    yield "recursive log is valid JSON", lambda: recursive_log(tool)
    yield "names that are not UTF-8", lambda: unreadable(tool)
    yield "missing tool", lambda: missing_tool(tool)
    yield "any number of threads", lambda: threads(tool)
