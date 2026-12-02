"""Offline Android code recovery using the same pinned JADX distribution as REA."""

import hashlib
import io
import json
import os
import zipfile
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

from engines.ghidra_engine import _probe_isolation, _sandbox_prefix, _system_tool
from engines.process import ProcessError, run_tool

ROOT = Path(__file__).resolve().parents[1]
JADX_VERSION = "0.7.1"
JADX_FILE = f"jadx-headless-mcp-{JADX_VERSION}-all.jar"
JADX_SHA256 = "6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75"
MAX_DEX_BYTES = 48 * 1024 * 1024


@lru_cache(maxsize=4)
def _verified_jar(path, size, mtime):
    with path.open("rb") as archive:
        return hashlib.file_digest(archive, "sha256").hexdigest() == JADX_SHA256


def jadx_runtime():
    java = Path(os.environ.get("JAVA_HOME") or ROOT / ".tools/jdk-25").resolve()
    jar = Path(os.environ.get("REA_JADX_MCP_JAR") or ROOT / ".tools/downloads" / JADX_FILE).resolve()
    if not os.access(java / "bin/javac", os.X_OK):
        raise ProcessError("Android code recovery requires a full JDK. Set JAVA_HOME or run ./setup.sh.")
    try:
        stat = jar.stat()
        if not jar.is_file() or not _verified_jar(jar, stat.st_size, stat.st_mtime_ns):
            raise ProcessError("The Android decompiler JAR does not match REA's pinned SHA-256.")
    except OSError as exc:
        raise ProcessError("Android code recovery requires the pinned JADX engine. Run ./setup.sh --android.") from exc
    if failure := _probe_isolation():
        raise ProcessError(failure)
    return java, jar


def jadx_status():
    try:
        jadx_runtime()
    except ProcessError as exc:
        return {"available": False, "detail": str(exc)}
    return {"available": True, "detail": f"Offline Android code recovery with REA-pinned JADX {JADX_VERSION}."}


def decompile_apk(raw, dex_entries, package, components=(), *, cancel=None):
    java, jar = jadx_runtime()
    source = Path(__file__).with_name("ExportAndroidSource.java")
    with TemporaryDirectory(prefix="octetvellum-dex-") as directory:
        work = Path(directory)
        files = []
        remaining = MAX_DEX_BYTES
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for name in dex_entries:
                info = archive.getinfo(name)
                if not 0 < info.file_size <= remaining or len(files) >= 16:
                    raise ProcessError("APK exceeds the DEX recovery limit of 16 files and 48 MiB expanded.")
                with archive.open(info) as stream:
                    data = stream.read(info.file_size + 1)
                if len(data) != info.file_size or data[:4] != b"dex\n":
                    raise ProcessError("The APK contains an empty or unsupported DEX entry.")
                (work / name).write_bytes(data)
                files.append(f"/input/{name}")
                remaining -= len(data)
        if not files:
            raise ProcessError("The APK has no standard DEX entries.")
        argv = [
            *_sandbox_prefix(), "--ro-bind", str(java), "/opt/jdk", "--ro-bind", str(jar), "/opt/jadx.jar",
            "--ro-bind", str(source), "/opt/ExportAndroidSource.java", "--ro-bind", str(work), "/input",
            "--chdir", "/tmp", "--setenv", "HOME", "/tmp", "--", _system_tool("prlimit"),
            "--as=4294967296", "--cpu=100:110", "--fsize=8388608", "--nofile=256", "--core=0", "--",
            "/opt/jdk/bin/java", "-Xmx896m", "-XX:ActiveProcessorCount=2", "-XX:TieredStopAtLevel=1",
            "-Duser.home=/tmp", "-cp", "/opt/jadx.jar", "/opt/ExportAndroidSource.java", package[:256].replace("\x00", ""),
            "\n".join(sorted({name for name in components if 0 < len(name) <= 256 and "\x00" not in name and "\n" not in name})[:200]), *files,
        ]
        code, output, _ = run_tool(argv, cwd=work, env={}, timeout=125, cancel=cancel, output_limit=16 * 1024 * 1024)
        if code:
            raise ProcessError(f"JADX worker exited with status {code}.")
    records = [json.loads(line.removeprefix("OCTETVELLUM ")) for line in output.split("\n") if line.startswith("OCTETVELLUM ")]
    if not records or set(records[-1]) != {"total", "omitted", "errors"}:
        raise ProcessError("JADX did not return a structured coverage summary.")
    return records[:-1], records[-1]
