#!/usr/bin/env python3
"""Keep a test run from taking the machine down with it.

    tests/limits.py COMMAND [ARGUMENT...]     run anything under the same limits

A damaged input can make a program under test ask for all the memory there is.
confine() makes such a process fail instead, and bounds the whole run as well.
"""
import os, resource, subprocess, sys, tempfile

GB = 1 << 30
# Larger files are not compared (HUGE in harness.py), so nothing needs to write them.
MAX_FILE = GB + (1 << 20)


def meminfo(field):
    with open("/proc/meminfo") as f:
        return next(int(l.split()[1]) * 1024 for l in f if l.startswith(field + ":"))


def cgroup_limit():
    """The memory limit that already applies to this process, or None."""
    limits = []
    try:
        with open("/proc/self/cgroup") as f:
            path = next(l[3:].strip() for l in f if l.startswith("0::"))
        while path != "/":
            with open(f"/sys/fs/cgroup{path}/memory.max") as f:
                if (text := f.read().strip()) != "max":
                    limits.append(int(text))
            path = os.path.dirname(path)
    except (OSError, StopIteration):
        pass
    return min(limits, default=None)


def confine():
    """Call first: may start this program again, inside a memory-limited scope."""
    total = max(2 * GB, min(meminfo("MemTotal") // 4, meminfo("MemAvailable") // 2))
    limit = cgroup_limit()
    if "BW_CONFINED" not in os.environ and (limit is None or limit > total):
        # Without swap, or the machine would crawl long before the limit.
        # The default name derives from the process, which may be in such a scope already.
        name = "bloodwalk-tests-" + os.urandom(6).hex()
        scope = ["systemd-run", "--user", "--scope", "--quiet", "--collect", "-p", f"MemoryMax={total}",
                 "-p", "MemorySwapMax=0", "-p", "OOMPolicy=continue"]
        try:
            works = subprocess.run([*scope, f"--unit={name}-probe", "--", "true"], capture_output=True, timeout=10).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            works = False
        if works:
            os.environ["BW_CONFINED"] = "1"
            sys.stdout.flush()
            os.execvp(scope[0], [*scope, f"--unit={name}", "--", sys.executable, *sys.argv])
        print("warning: only each process's memory is limited, not their total (needs systemd-run --user)", file=sys.stderr)
    os.environ.pop("BW_CONFINED", None)
    total = min(total, limit or total)

    # Every process started from here on inherits this. It counts memory a
    # process allocates, not files it maps. The largest honest one is the compiler, at 0.9 GB.
    most = min(2 * GB, total // 2)
    _, hard = resource.getrlimit(resource.RLIMIT_DATA)
    if hard != resource.RLIM_INFINITY:
        most = min(most, hard)
    resource.setrlimit(resource.RLIMIT_DATA, (most, most))

    # On some damaged images dmg2img writes for as long as it is allowed to.
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    # Tools crash on damaged input all the time. Where a program collects core dumps, 0
    # would only make it discard them; 1 is what tells Linux not to start it (core(5)).
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))

    # Extracted trees are large, and /tmp is often memory.
    if "TMPDIR" not in os.environ:
        tempfile.tempdir = os.path.expanduser("~/.cache/bloodwalk-tests/tmp")
        os.makedirs(tempfile.tempdir, exist_ok=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    confine()
    try:
        os.execvp(sys.argv[1], sys.argv[1:])
    except OSError as e:
        sys.exit(f"{sys.argv[1]}: {e.strerror}")
