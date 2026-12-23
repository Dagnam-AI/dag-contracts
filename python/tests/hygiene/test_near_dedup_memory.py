"""The compiled path of `compute_near_duplicates` holds no more memory than the Python path.

The figure is the peak resident set of a whole process, which is what a caller pays, so each
backend runs in a process of its own (a peak cannot be reset). The child asserts which backend
it is on before it measures: this package runs its Python without a message when the core is
missing or speaks another binding contract, and two Python peaks would pass while comparing
nothing.
"""

from __future__ import annotations

import os
import subprocess
import sys

_PROBE = """
import sys

from dagnam_contracts.hygiene import backend, compute_near_duplicates

assert backend() == sys.argv[1], f"backend() is {backend()!r}, not {sys.argv[1]!r}"


def peak():
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t)
                for name in (
                    "PeakWorkingSetSize",
                    "WorkingSetSize",
                    "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage",
                    "QuotaNonPagedPoolUsage",
                    "PagefileUsage",
                    "PeakPagefileUsage",
                )
            ]

        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD
        ]
        counters = Counters(cb=ctypes.sizeof(Counters))
        assert kernel32.K32GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        )
        return counters.PeakWorkingSetSize
    if sys.platform == "linux":
        # Not `ru_maxrss`: Linux keeps it across exec, so a child would start at the peak of
        # the test process that spawned it, and both figures could be that one.
        with open("/proc/self/status") as status:
            return next(int(line.split()[1]) * 1024 for line in status if line.startswith("VmHWM:"))
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # bytes on macOS


result = compute_near_duplicates([{"t": "a b c d"}] * 3000)
assert len(result.pairs) == 4_498_500
print(peak())
"""


def _peak(backend: str, pure: str) -> int:
    done = subprocess.run(
        [sys.executable, "-c", _PROBE, backend],
        env={**os.environ, "DAGNAM_CONTRACTS_PURE": pure},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return int(done.stdout)


def test_the_compiled_path_peaks_no_higher_than_the_python_path() -> None:
    compiled = _peak("rust", "0")
    reference = _peak("python", "1")

    assert compiled <= reference * 1.02, (
        f"compiled {compiled / 2**20:.0f} MiB against Python {reference / 2**20:.0f} MiB"
    )
