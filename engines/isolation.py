"""Namespace isolation shared by the Android analysis workers."""

import functools
import os
import shutil
import subprocess


def _system_tool(name):
    return shutil.which(name, path=os.defpath)


def _sandbox_prefix():
    return [
        _system_tool("unshare"), "-Urn", _system_tool("bwrap"),
        "--unshare-user", "--disable-userns", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev",
        "--size", str(128 * 1024 * 1024), "--tmpfs", "/tmp",
        "--clearenv", "--setenv", "LANG", "C.UTF-8",
    ]


@functools.lru_cache(maxsize=1)
def _probe_isolation():
    missing = [name for name in ("unshare", "bwrap", "prlimit") if not _system_tool(name)]
    if missing:
        return f"Required worker isolation commands not found: {', '.join(missing)}."
    try:
        result = subprocess.run([*_sandbox_prefix(), "--", "/usr/bin/true"], capture_output=True,
                                text=True, timeout=5, stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"Could not probe offline worker isolation: {error}"
    if result.returncode:
        return f"Offline worker isolation probe failed: {result.stderr.strip() or result.returncode}"
    return None
