"""Command-line behaviour: output text, exit codes, files, JSON and entropy logs."""
import bz2, fcntl, gzip, io, json, lzma, os, pty, random, re, shutil, struct, subprocess, tarfile, tempfile, termios, zlib
import harness as H

C = H.generated("corpus")
GZ, ZIP, TAR, ELF, PNG, MIXED = (os.path.join(C, n) for n in ("gzip.gz", "zipdeflate.zip", "tarball.tar", "elf_ls.bin", "png.png", "gzip_and_text.bin"))
FIRMWARE = os.path.join(H.SAMPLES, "firmware")

UP = "../" * 20
# Arguments whose output, files and exit code must be the same.
SAME = [
    ([ZIP],), ([ELF],), (["-Me", ELF],), (["-e", PNG],), (["-e", "-d", "out", GZ],), (["-q", GZ],), (["-q", "-l", "-", GZ],),
    ([GZ, "-y", "GZIP"],), ([GZ, "-x", "gzip,zip"],), (["-a", GZ],), (["-t4", GZ],), (["--", GZ],),
    (["-L"],), (["-qL"],), (["-eM", ZIP],), (["--search-all", "--quiet", GZ],),
    (["--bad", GZ],), (["--carve", GZ],), (["--stdin"],), (["-C", "x", GZ],), (["-x", "a", "-y", "b", GZ],), (["-eE", GZ],), (["-q", "-q", GZ],), ([GZ, ZIP],),
    (["-t", "0", GZ],), ([],), (["-y", "gzip", GZ],), (["nonexistent"],), (["-e", "nonexistent"],), (["-E", "nonexistent"],), (["/etc"],),
    (["-edout", GZ],), (["-ed=out", GZ],), (["-e", "-d", "x//y/", GZ],), (["-e", GZ + "/"],), (["//" + GZ],), (["/" + GZ],),
    ([GZ, "-y", "zip", "-y", "gzip"],), ([GZ, "-x", "zip", "-x", "gzip"],),
    (["-l", "/nonexistent/x", GZ],), (["-e", "-d", "/proc/x", GZ],), (["-e", "-t", "0", GZ],), (["-L", "-t", "0"],),
    ([GZ, "-y", ""],), ([GZ, "-y", "gzip,"],), ([GZ, "-x", ""],), ([b"\xff.gz"],), (["-t", "x", GZ],), (["-l"],), 
    (["-c", MIXED],), (["-ce", MIXED],), (["-ceM", TAR],), (["-c", "-d", "out", ZIP],), (["-c", "nonexistent"],), (["-cL"],), (["-L", "-s"],),
    (["--log=l.json", "--directory", "out", "-e", GZ],), (["-y", "gzip,ZIP", "png", "-l", "-", GZ],), ([GZ, "-y", "gzip,ZIP", "png"],), (["-exa,b", GZ],), (["--", "-odd"],), (["-h"],), (["--help"],),
    (["--quiet=1", GZ],), ([GZ, "-t"],), (["-l", "a", "-l", "b", GZ],), (["-e", "-d", "a/", GZ],),
    ([UP + GZ[1:]],), (["./.././" + UP + GZ[1:]],), (["/tmp//../" + GZ[1:]],), (["/." + GZ],), (["///" + GZ[1:]],), (["."],),
    ([""],), (["-e", ""],), (["-E", ""],), (["", GZ],), (["-qh", "--bad"],), (["-hZ"],), (["-Zh"],), (["--help=1"],), (["-q", "-q", "-h"],),
    (["-E", "/dev/null"],), (["-E"],), (["-q"],), (["-eq"],), (["-p", "x", GZ],),
]


ID = re.compile(r'"[0-9a-f]{8}-[0-9a-f-]{27}"')
SPELLING = (("Supress", "Suppress"), ("Do no scan", "Do not scan"))


def once(tool, args, env, stdin=subprocess.DEVNULL):
    """(exit code, stdout without the elapsed time, files left behind, stderr)."""
    d = os.path.realpath(tempfile.mkdtemp(prefix="bwt-"))
    pages = tempfile.mkdtemp(prefix="bwt-")
    try:
        p = subprocess.run([tool, *args], cwd=d, stdin=stdin, capture_output=True, text=True, timeout=30, env={**os.environ, "TMPDIR": pages, **env})
        files = sorted(os.path.relpath(os.path.join(r, n), d) for r, ds, fs in os.walk(d) for n in ds + fs)
        out = re.sub(r"in [\d.]+ (milli)?seconds", "in TIME", p.stdout).replace(d, "<dir>")
        out = ID.sub('"ID"', out).replace("Usage: bloodwalk", "Usage: binwalk")
        for theirs, ours in SPELLING:
            out = out.replace(theirs, ours)
        if p.returncode == 101:
            out = out.removesuffix("Calculating file entropy...")  # we say what is wrong instead
        if any("M" in x for x in map(os.fsdecode, args) if x.startswith("-")):
            out = re.sub(r"Analyzed \d+ files?", "Analyzed N", out)  # the oracle miscounts
        return p.returncode, out, files, p.stderr
    finally:
        shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(pages, ignore_errors=True)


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


def terminal(tool, args, columns, env):
    """What a terminal of this width shows."""
    def shown(t):
        ours, theirs = pty.openpty()
        fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("4H", 50, columns, 0, 0))
        with tempfile.TemporaryDirectory(prefix="bwt-") as d:
            p = subprocess.Popen([t, *args], cwd=d, stdin=subprocess.DEVNULL, stdout=theirs, stderr=subprocess.DEVNULL, env={**os.environ, **env})
            os.close(theirs)
            text = b""
            try:
                while piece := os.read(ours, 65536):
                    text += piece
            except OSError:  # how Linux reports the end
                pass
            os.close(ours)
            return p.wait(timeout=30), re.sub(rb"in [\d.]+ (milli)?seconds", b"in TIME", text).replace(d.encode(), b"<dir>")
    mine = shown(tool)
    for _ in range(8):
        ref = shown(H.REF)
        if mine == ref:
            return "ok", []
    return "DIFF", [f"  {x!r} vs {y!r}" for x, y in zip(ref[1].split(b"\n"), mine[1].split(b"\n")) if x != y][:3] or [f"  {ref[0]} vs {mine[0]}"]


def piped(tool, args, path):
    """Data from standard input, as a pipe and as a file."""
    for pipe in (False, True):
        def go(t):
            with open(path, "rb") as f:
                if not pipe:
                    return once(t, args, {}, f)[:3]
                cat = subprocess.Popen(["cat"], stdin=f, stdout=subprocess.PIPE)
                got = once(t, args, {}, cat.stdout)[:3]
                cat.wait()
                return got
        mine = go(tool)
        ref = next((r for r in (go(H.REF) for _ in range(8)) if r == mine), None) or go(H.REF)
        if mine != ref:
            return "DIFF", [f"  {'pipe' if pipe else 'file'}: {ref} vs {mine}"]
    return "ok", []


def graph(tool, path):
    """-E writes a page and opens it (tests never do: see harness.no_browser)."""
    def page(t):
        with tempfile.TemporaryDirectory(prefix="bwt-") as d:
            opened = os.path.join(d, "opened")
            p = subprocess.run([t, "-E", "-l", "-", path], cwd=d, capture_output=True, text=True, timeout=30, env={**os.environ, "TMPDIR": d, "BW_OPENED": opened})
            with open(opened) as f:
                pages = f.read().split()
            with open(pages[0]) as f:
                return p.returncode, p.stdout, len(pages), f.read()
    mine, ref = page(tool), page(H.REF)
    return ("ok", []) if mine == ref else ("DIFF", [f"  {a[:300]!r} vs {b[:300]!r}" for a, b in zip(map(str, ref), map(str, mine)) if a != b])


def png(tool):
    """--png: the oracle needs a browser engine for this, so only the basics are checked."""
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        p = subprocess.run([tool, "-E", "--png", "g.png", ELF], cwd=d, capture_output=True, text=True, timeout=30)
        with open(os.path.join(d, "g.png"), "rb") as f:
            head = f.read(24)
        good = p.returncode == 0 and p.stdout == "Calculating file entropy...done.\n" and head[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", head[16:]) == (2048, 1024)
        bad = subprocess.run([tool, "-E", "--png", "/nonexistent/g.png", ELF], cwd=d, capture_output=True, text=True, timeout=30)
        return ("ok", []) if good and bad.returncode == 101 and bad.stderr else ("FAIL", [f"  {p.returncode} {p.stdout!r} {head!r} {bad.returncode}"])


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


def text_sample(tool, data, args=()):
    """Odd characters from inside a file, in the display and in the log."""
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        path = os.path.join(d, "sample.bin")
        with open(path, "wb") as f:
            f.write(data)
        status, lines = same(tool, [*args, path], {})
        return (status, lines) if status != "ok" else same_log(tool, [*args, path])


def many_hits(tool):
    """Work must grow with the number of hits, not with its square."""
    member = gzip.compress(b"x" * 30, mtime=0)
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        cost = []
        for n in (4000, 16000):
            path = os.path.join(d, f"{n}.bin")
            with open(path, "wb") as f:
                f.write(member * n)
            cost.append(H.cost([tool, "-e", path], d)[0])
    return ("ok", []) if cost[1] < 5 * cost[0] else ("FAIL", [f"  4 times the hits took {cost[1] / cost[0]:.1f} times the work"])


def progress(tool):
    """An interrupted run has shown and logged the files it finished."""
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        path = os.path.join(d, "many.tar")
        member = gzip.compress(b"x" * 30, mtime=0)
        with tarfile.open(path, "w") as t:
            for i in range(20000):
                info = tarfile.TarInfo(f"{i}.gz")
                info.size = len(member)
                t.addfile(info, io.BytesIO(member))
        p = subprocess.Popen([tool, "-eM", "-l", "log", path], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        seen = b""
        while seen.count(b"\nDECIMAL") < 4 and (piece := os.read(p.stdout.fileno(), 4096)):
            seen += piece
        entries = open(os.path.join(d, "log")).read().count('"Analysis"')
        p.stdout.close()  # which it must notice, and stop
        err = p.stderr.read()
        code = p.wait(timeout=30)
        good = code == 255 and err and 3 < entries < 20000
        return ("ok", []) if good else ("FAIL", [f"  exit {code}, {entries} log entries, {err!r}"])


def closed_pipe(tool):
    """Nobody reads the output: say so instead of being killed by a signal."""
    r, w = os.pipe()
    os.close(r)
    p = subprocess.run([tool, GZ], stdout=w, stderr=subprocess.PIPE, timeout=30)
    os.close(w)
    return ("ok", []) if p.returncode == 255 and p.stderr else ("FAIL", [f"  exit {p.returncode}, {p.stderr!r}"])


def log_text(tool, args, script=None):
    d = os.path.realpath(tempfile.mkdtemp(prefix="bwt-"))
    try:
        subprocess.run([tool, "-q", "-l", "log", *args], cwd=d, capture_output=True, timeout=30)
        with open(os.path.join(d, "log")) as f:
            return ID.sub('"ID"', f.read()).replace(d, "<dir>")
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
    path = os.path.join(H.generated("archive"), "zip_name_not_utf8.zip")
    names = lambda t: sorted(set(re.findall(r"(?:read|open file) .*?/0/(\S*?):?(?: .*)?$", once(t, ["-eM", path], {})[3], re.M)))  # the oracle reports each twice
    mine = names(tool)
    for _ in range(8):
        if len(mine) == 4 and mine == names(H.REF):
            return "ok", []
    return "DIFF", [f"  {names(H.REF)} vs {mine}"]


def no_room(tool, compress, padding):
    """Writing fails halfway through what is extracted. Also when a scan rejects
    the stream afterwards, or finds more behind it."""
    def once_limited(t):
        with tempfile.TemporaryDirectory(prefix="bwt-") as d:
            with open(os.path.join(d, "x.bin"), "wb") as f:
                f.write(compress(random.Random(1).randbytes(1 << 10) * (1 << 10)) + padding)
            # At most 100 KB per file; without the signal, write() returns an error.
            p = subprocess.run(["bash", "-c", 'trap "" XFSZ; ulimit -f 100; exec "$@"', "-", t, "-e", "x.bin"], cwd=d, capture_output=True, text=True, timeout=30)
            return p.returncode, re.findall(r"^\[.\] .*|^\d+ +0x\w+", p.stdout, re.M), {k: v for k, v in H.tree(os.path.join(d, "extractions")).items() if not k.endswith("x.bin")}
    mine = once_limited(tool)
    if compress is bz2.compress:
        # Deviation: Binwalk calls this a success, leaving part of the file.
        return ("ok", []) if "[-] Extraction of bzip2 data at offset 0x0 failed!" in mine[1] and list(mine[2]) == ["x.bin.extracted"] else ("FAIL", [f"  {mine}"])
    for _ in range(8):
        ref = once_limited(H.REF)
        if mine == ref:
            return "ok", []
    return "DIFF", [f"  {ref}", f"  {mine}"]


def dense_bzip2(tool):
    """Deviation: Binwalk gives up on bzip2 data that expands so much that a step of its
    decoder needs no more input. What the data came from tells what is right."""
    data = b"".join(bytes([i]) * 3000000 for i in range(3)) + random.Random(1).randbytes(50000)
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        with open(os.path.join(d, "x.bin"), "wb") as f:
            f.write(bz2.compress(data))
        subprocess.run([tool, "-q", "-e", "x.bin"], cwd=d, stderr=subprocess.DEVNULL, timeout=30)
        try:
            with open(os.path.join(d, "extractions", "x.bin.extracted", "0", "decompressed.bin"), "rb") as f:
                return ("ok", []) if f.read() == data else ("FAIL", ["  extracted something else"])
        except FileNotFoundError:
            return "FAIL", ["  extracted nothing"]


def missing_tool(tool):
    """A tool that is not installed is named, as Binwalk does."""
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        # Also where there is more behind the data, which could be tried next.
        longer = os.path.join(d, "longer.bin")
        with open(ZIP, "rb") as f, open(longer, "wb") as g:
            g.write(f.read() + bytes(5000))
        for path in (ZIP, longer):
            code, out, files, err = once(tool, ["-e", path], {"PATH": "/nonexistent"})
            good = "7z" in err and any(once(H.REF, ["-e", path], {"PATH": "/nonexistent"})[:3] == (code, out, files) for _ in range(8))  # the oracle can lose results
            if not good:
                return "FAIL", [f"  {err!r}"]
    return "ok", []


def threads(tool):
    """Output and extracted files must not depend on the number of threads."""
    args = ["-eM", os.path.join(FIRMWARE, min(os.listdir(FIRMWARE)))]
    runs = [once(tool, ["-t", n, *args], {})[:3] for n in ("1", "3", "16", "16")]
    return ("ok", []) if all(r == runs[0] for r in runs) else ("FAIL", ["  results depend on --threads"])


def known():
    """The expected results in known.txt are what Binwalk gives."""
    with open(os.path.join(H.HERE, "known.txt")) as f:
        entries = re.findall(r"^([^#= ].*?): (.*)\n((?:[= ].*\n)*)", f.read(), re.M)
    wrong = []
    with tempfile.TemporaryDirectory(prefix="bwt-") as d:
        for name, content, results in entries:
            path = os.path.join(d, "x")
            with open(path, "wb") as f:
                for run in content.split():
                    data, _, times = run.partition("*")
                    f.write(bytes.fromhex(data) * int(times or 1))
            # Without tools, only what the built-in extractors write is there.
            H.run(["env", "PATH=/nonexistent", H.REF, "-q", "-e", path], d, 5)
            found = ""
            for offset, size, sig, confidence, text, _, declined in H.scan(H.REF, path, [], 5):
                found += f"= {offset} {size} {sig} {confidence}{' declined' * declined}: {text}\n"
                root = os.path.join(d, "extractions", "x.extracted", f"{offset:X}")
                files = [os.path.join(at, n) for at, _, names in os.walk(root) for n in names]
                for p in sorted(p for p in files if not os.path.islink(p)):
                    with open(p, "rb") as f:
                        data = f.read()
                    found += f"    {os.path.relpath(p, root)} {len(data)} {zlib.crc32(data):08x}\n"
            shutil.rmtree(os.path.join(d, "extractions"), ignore_errors=True)
            if found != results:
                wrong.append(f"  {name}: Binwalk gives\n{found}")
    return ("FAIL", wrong) if wrong else ("ok", [])


def cases(tool):
    yield "known.txt", known
    for args, in SAME:
        yield " ".join(ascii(os.fsdecode(os.path.basename(x)))[1:-1] for x in args) or "(no arguments)", lambda a=args: same(tool, a, {})
    # Also an extraction that is declined, one that fails, and a hit of low confidence.
    damaged = os.path.join(H.generated("extraction"), "rar_second_damaged.rar")
    unsure = os.path.join(H.generated("fwheader"), "seama_le_ok.bin")
    for args in ([ELF], ["-e", ELF], ["-e", PNG], ["-e", damaged], [unsure], ["-L"]):
        yield "in color: " + os.path.basename(args[-1]), lambda a=args: same(tool, a, {"CLICOLOR_FORCE": "1"})
    for columns in (0, 1, 40, 69, 70, 71, 80, 100, 300):
        yield f"terminal of {columns} columns", lambda c=columns: terminal(tool, ["-e", ZIP], c, {})
    for env in ({"NO_COLOR": ""}, {"NO_COLOR": "0"}, {"CLICOLOR": "0"}, {"CLICOLOR": "1"}, {"CLICOLOR_FORCE": "0"}, {"CLICOLOR_FORCE": "1", "NO_COLOR": "1"}, {"CLICOLOR_FORCE": "", "CLICOLOR": "0"}):
        yield f"terminal with {env}", lambda e=env: terminal(tool, [ELF], 90, e)
    for args, path in ((["-s"], GZ), (["-s", "ignored"], GZ), (["-se"], GZ), (["-sc"], MIXED), (["-seM"], TAR), (["-s"], "/dev/null"), (["-s", "-l", "-", "-q"], "/dev/null")):
        yield f"standard input {' '.join(args)} {os.path.basename(path)}", lambda a=args, p=path: piped(tool, a, p)
    for path in (GZ, ELF, TAR):
        yield "graph of " + os.path.basename(path), lambda p=path: graph(tool, p)
    yield "graph as PNG", lambda: png(tool)
    for args in ([ZIP], ["-e", ZIP], ["-e", PNG]):
        yield "log of " + " ".join(os.path.basename(x) for x in args), lambda a=args: same_log(tool, a)
    for args in (["-e", GZ], ["-ce", GZ], ["-eM", TAR]):
        yield "twice: " + args[0], lambda a=args: same_twice(tool, a)
    for args in (["-L"], [GZ], ["nonexistent"]):
        yield "full disk: " + os.path.basename(args[0]), lambda a=args: full(tool, a)
    spaces = "".join(map(chr, [9, 10, 11, 12, 13, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200E), 0x2028, 0x2029, 0x202E, 0x202F, 0x205F, 0x3000, 0xFEFF]))
    wind = ("xxWIND version " + "".join(f"{i}{c}" for i, c in enumerate(spaces)) + "\x1b[31m\"\\\x7f end").encode() + bytes(64)
    yield "Unicode whitespace and control characters", lambda: text_sample(tool, wind)
    yield "closed pipe", lambda: closed_pipe(tool)
    yield "very many hits", lambda: many_hits(tool)
    yield "progress of an interrupted run", lambda: progress(tool)
    yield "recursive log is valid JSON", lambda: recursive_log(tool)
    yield "names that are not UTF-8", lambda: unreadable(tool)
    for name, compress in (("gzip", gzip.compress), ("bzip2", bz2.compress), ("lzma", lambda b: lzma.compress(b, lzma.FORMAT_ALONE)), ("xz", lzma.compress), ("zlib", zlib.compress)):
        yield f"no room to extract {name}", lambda c=compress: no_room(tool, c, b"")
        yield f"no room to extract {name}, more behind it", lambda c=compress: no_room(tool, c, b"Copyright 2020 Somebody")
    yield "bzip2 data that expands a lot", lambda: dense_bzip2(tool)
    yield "missing tool", lambda: missing_tool(tool)
    if os.path.isdir(FIRMWARE):
        yield "any number of threads", lambda: threads(tool)
