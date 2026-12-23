"""Run a command; print its user-mode instructions and peak RSS in KiB.

A separate small program because a new process starts with the peak RSS of the
one that forked it: measured from the test runner, everything looks huge.
"""
import ctypes, os, struct, sys

r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w)
    os.read(r, 1)  # wait until the counter is attached
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    os.execvp(sys.argv[1], sys.argv[1:])

# struct perf_event_attr: PERF_TYPE_HARDWARE, 0x70 bytes, INSTRUCTIONS; flags
# disabled | inherit | exclude_kernel | exclude_hv | enable_on_exec
flags = 1 | 2 | 1 << 5 | 1 << 6 | 1 << 12
attr = struct.pack("IIQQQQQ", 0, 0x70, 1, 0, 0, 0, flags).ljust(0x70, b"\0")
libc = ctypes.CDLL(None, use_errno=True)
counter = libc.syscall(298, attr, pid, -1, -1, 0)
error = os.strerror(ctypes.get_errno())
os.write(w, b"g")
_, status, usage = os.wait4(pid, 0)
if counter < 0:
    print(f"cannot count instructions: {error} (kernel.perf_event_paranoid must be <= 2)", file=sys.stderr)
    sys.exit(2)
if status:
    sys.exit(1)
print(struct.unpack("Q", os.read(counter, 8))[0], usage.ru_maxrss)
