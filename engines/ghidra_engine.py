"""Run Ghidra Headless inside a networkless, filesystem-restricted worker."""

import functools
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from engines.binary import inspect_binary_data, read_binary

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = Path("/tmp")
WORKER_TIMEOUT_SECONDS = 190
MAX_EVIDENCE_BYTES = 32 * 1024 * 1024
MAX_LOG_END_BYTES = 12 * 1024


class GhidraError(RuntimeError):
    """Headless analysis could not be completed in the restricted worker."""


class GhidraCancelled(GhidraError):
    """The caller cancelled analysis and the worker was stopped."""


def _runtime():
    configured_home = os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME")
    candidates = [Path(configured_home).expanduser() / "support/analyzeHeadless"] if configured_home else []
    if not configured_home:
        candidates.append(ROOT / ".tools/ghidra_12.2_PUBLIC/support/analyzeHeadless")
        candidates.extend(sorted(ROOT.glob(".tools/ghidra_*_PUBLIC/support/analyzeHeadless"), reverse=True))
        candidates.extend(sorted(ROOT.glob("third_party/ghidra_*_PUBLIC/support/analyzeHeadless"), reverse=True))
        candidates.append(ROOT / ".tools/ghidra/support/analyzeHeadless")
        on_path = shutil.which("analyzeHeadless")
        if on_path:
            candidates.append(Path(on_path))
    runner = next((candidate.resolve() for candidate in candidates
                   if candidate.is_file() and os.access(candidate, os.X_OK)), None)
    if runner is None:
        requested = f" The configured path is {candidates[0]}." if configured_home else ""
        return None, None, None, f"Ghidra Headless Analyzer was not found.{requested} Run ./setup.sh."

    properties_path = runner.parents[1] / "Ghidra/application.properties"
    try:
        properties = dict(line.split("=", 1) for line in properties_path.read_text(encoding="utf-8").splitlines()
                          if line.startswith("application.") and "=" in line)
        version = properties["application.version"].strip()
        minimum_java = int(properties["application.java.min"])
        maximum = properties.get("application.java.max", "").strip()
        maximum_java = int(maximum) if maximum else None
    except (OSError, ValueError, KeyError) as error:
        return runner, None, None, f"Could not read Ghidra installation metadata at {properties_path}: {error}"

    java_home = _find_java(minimum_java, maximum_java)
    if java_home is None:
        return runner, None, version, f"Ghidra {version} requires a compatible JDK starting at Java {minimum_java}."
    isolation_problem = _probe_isolation()
    if isolation_problem:
        return runner, java_home, version, isolation_problem
    return runner, java_home, version, None


def _find_java(minimum, maximum):
    java_homes = []
    configured = os.environ.get("JAVA_HOME")
    if configured:
        java_homes.append(Path(configured).expanduser())
    java_homes.extend(sorted(ROOT.glob(".tools/jdk*"), reverse=True))
    java_homes.extend(sorted(Path("/usr/lib/jvm").glob("java-*"), reverse=True))
    system_javac = shutil.which("javac")
    if system_javac:
        java_homes.append(Path(system_javac).resolve().parents[1])
    for home in java_homes:
        home = home.resolve()
        if not (home / "bin/java").is_file() or not (home / "bin/javac").is_file():
            continue
        version = _jdk_major(home)
        if version and minimum <= version and (maximum is None or version <= maximum):
            return home
    return None


def _jdk_major(home):
    try:
        release = (home / "release").read_text(encoding="utf-8")
    except OSError:
        return None
    version = re.search(r'^JAVA_VERSION="(?:1\.)?(\d+)', release, re.M)
    return int(version.group(1)) if version else None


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


def ghidra_status():
    runner, java_home, version, problem = _runtime()
    return {"available": not problem, "path": str(runner) if runner else None, "version": version,
            "java_home": str(java_home) if java_home else None,
            "detail": problem or f"Ghidra {version}, Java {_jdk_major(java_home)}, offline worker available"}


def _command(runner, java, input_path, result_dir):
    options = [
        *_sandbox_prefix(),
        "--ro-bind", str(runner.parents[1]), "/opt/octetvellum/ghidra",
        "--ro-bind", str(java), "/opt/octetvellum/jdk",
        "--ro-bind", str(ROOT / "ghidra_scripts"), "/opt/octetvellum/scripts",
        "--ro-bind", str(input_path), f"/input/{input_path.name}",
        "--bind", str(result_dir), "/results",
        "--size", str(512 * 1024 * 1024), "--tmpfs", "/work",
        "--dir", "/work/home", "--dir", "/work/project",
        "--chdir", "/work",
        "--setenv", "HOME", "/work/home",
        "--setenv", "PATH", "/opt/octetvellum/jdk/bin:/usr/bin:/bin",
        "--setenv", "JAVA_HOME", "/opt/octetvellum/jdk",
        "--setenv", "GHIDRA_MAXMEM", "1280M", "--setenv", "GHIDRA_HEADLESS_MAXMEM", "1280M",
        # Limit JIT warmup costs for one-shot workers under the existing CPU cap.
        "--setenv", "JDK_JAVA_OPTIONS", "-XX:ActiveProcessorCount=2 -XX:TieredStopAtLevel=1 "
        "-XX:CompressedClassSpaceSize=128m -XX:ReservedCodeCacheSize=96m -XX:MaxMetaspaceSize=384m "
        "-Duser.home=/work/home -Duser.name=octetvellum",
    ]
    system_java_config = Path(f"/etc/java-{_jdk_major(java)}-openjdk")
    if system_java_config.is_dir():
        options.extend(["--ro-bind", str(system_java_config), str(system_java_config)])
    return [
        *options, "--", _system_tool("prlimit"), "--as=4294967296", "--cpu=140:150",
        "--fsize=33554432", "--nofile=512", "--core=0", "--",
        "/opt/octetvellum/ghidra/support/analyzeHeadless", "/work/project", "OctetVellum",
        "-import", f"/input/{input_path.name}", "-readOnly", "-deleteProject", "-max-cpu", "2",
        "-analysisTimeoutPerFile", "75", "-scriptPath", "/opt/octetvellum/scripts",
        "-postScript", "ExportOctetVellumEvidence.java", "/results/evidence.json",
    ]


def _kill_worker(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=3)


def _check_cancel(cancel):
    if cancel is not None and cancel.is_set():
        raise GhidraCancelled("Ghidra analysis was cancelled")


def _stream_stages(log, notify, seen):
    stages = {
        b"OCTETVELLUM_STAGE extraction_started": "Ghidra export started (disassembly, decompilation, and references)",
        b"OCTETVELLUM_STAGE extraction_finished": "Ghidra evidence export finished",
    }
    for _ in range(1000):
        position = log.tell()
        line = log.readline(4096)
        if not line or (len(line) < 4096 and not line.endswith(b"\n")):
            log.seek(position)
            return
        for marker, stage in stages.items():
            if marker not in seen and marker in line and b"INFO" in line[:10]:
                seen.add(marker)
                notify(stage)


def _safe_failure(log_path):
    # Analyzer output may contain program-controlled text. Keep details narrowly scoped to
    # known runtime/build errors and report other failures through our own status codes.
    common = {
        b"Could not reserve enough space": "the JVM could not reserve its configured memory",
        b"Error occurred during initialization of VM": "the Java virtual machine failed to initialize",
        b"UnsupportedClassVersionError": "the Java runtime cannot load this Ghidra build",
        b"Java compilation failed": "the Ghidra evidence script failed Java compilation",
        b"Ghidra Headless Analyzer Usage": "Ghidra rejected the headless arguments",
        b"No space left on device": "the worker storage limit was reached",
        b"Operation not permitted": "a required worker operation was denied by the OS",
    }
    with log_path.open("rb") as log:
        log.seek(max(0, log_path.stat().st_size - MAX_LOG_END_BYTES))
        tail = log.read(MAX_LOG_END_BYTES)
    return next((reason for marker, reason in common.items() if marker in tail), "no valid evidence export was produced")


def _load_export(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        snapshot = os.fstat(stream.fileno())
        if not stat.S_ISREG(snapshot.st_mode) or not 0 < snapshot.st_size <= MAX_EVIDENCE_BYTES:
            raise ValueError("invalid evidence file type or size")
        data = json.loads(stream.read(MAX_EVIDENCE_BYTES + 1))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("unknown Ghidra evidence schema")
    if not all(isinstance(data.get(key), bool) for key in ("analysis_timed_out", "decompiler_available")):
        raise ValueError("missing Ghidra auto-analysis or decompiler status")
    functions = _bounded_list(data, "functions", 180)
    strings = _bounded_list(data, "strings", 1500)
    limitations = _bounded_list(data, "limitations", 64)
    if not all(isinstance(item, str) for item in limitations):
        raise ValueError("invalid evidence limitations")
    for function in functions:
        _text_fields(function, ("name", "entry"), ("pseudocode",))
        for key, limit, required, optional in (
            ("instructions", 1600, ("address", "text"), ()),
            ("references", 200, ("from", "to", "type"), ()),
            ("incoming_references", 200, ("from", "to", "type"), ()),
            ("calls", 200, ("site", "target", "kind"), ("name",)),
        ):
            for entry in _bounded_list(function, key, limit):
                _text_fields(entry, required, optional)
        for block in _bounded_list(function, "blocks", 140):
            _text_fields(block, ("start", "end"))
            if not all(isinstance(address, str) for address in _bounded_list(block, "successors", 40)):
                raise ValueError("invalid control-flow edges")
    for string in strings:
        _text_fields(string, ("address", "text", "origin"))
        for reference in _bounded_list(string, "references", 200):
            _text_fields(reference, ("from",), ("function", "entry"))
    return data


def _bounded_list(row, key, limit):
    value = row.get(key)
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"invalid structured evidence collection {key}")
    return value


def _text_fields(row, required, optional=()):
    if not isinstance(row, dict) or not all(isinstance(row.get(key), str) for key in required):
        raise ValueError("invalid structured evidence row")
    if any(row.get(key) is not None and not isinstance(row.get(key), str) for key in optional):
        raise ValueError("invalid optional evidence field")


def analyze_binary(path, *, on_log=None, cancel=None):
    """Extract structured evidence. Input is static, read-only and isolated from the host network."""
    runner, java, version, problem = _runtime()
    if problem:
        raise GhidraError(problem)
    _check_cancel(cancel)
    binary = read_binary(path)
    metadata = inspect_binary_data(binary, Path(path).name)
    suffix = ".dll" if metadata["kind"] == "DLL" else ".exe" if metadata["format"] == "PE" else ".elf"
    notify = on_log if on_log is not None else lambda message: None

    with tempfile.TemporaryDirectory(prefix="octetvellum-ghidra-", dir=SCRATCH) as temporary:
        workdir = Path(temporary)
        input_path = workdir / f"sample{suffix}"
        input_path.write_bytes(binary)
        input_path.chmod(0o400)
        results = workdir / "results"
        results.mkdir(mode=0o700)
        log_path = workdir / "worker.log"
        notify(f"Starting Ghidra {version} offline worker")
        with log_path.open("wb") as log_out, log_path.open("rb") as log_in:
            try:
                process = subprocess.Popen(_command(runner, java, input_path, results), cwd=workdir,
                                           stdin=subprocess.DEVNULL, stdout=log_out, stderr=subprocess.STDOUT,
                                           start_new_session=True)
            except OSError as error:
                raise GhidraError(f"Could not launch Ghidra worker: {error.strerror}") from error
            deadline = time.monotonic() + WORKER_TIMEOUT_SECONDS
            seen = set()
            try:
                while process.poll() is None:
                    _check_cancel(cancel)
                    _stream_stages(log_in, notify, seen)
                    if time.monotonic() >= deadline:
                        raise GhidraError(f"Ghidra worker exceeded {WORKER_TIMEOUT_SECONDS} seconds")
                    time.sleep(0.2)
                _stream_stages(log_in, notify, seen)
            finally:
                if process.poll() is None:
                    _kill_worker(process)

        if process.returncode != 0:
            raise GhidraError(f"Ghidra worker exited with code {process.returncode}: {_safe_failure(log_path)}")
        try:
            evidence = _load_export(results / "evidence.json")
        except OSError as error:
            raise GhidraError(f"Ghidra evidence unavailable after worker exit: {_safe_failure(log_path)}") from error
        except (ValueError, RecursionError) as error:
            raise GhidraError(f"Ghidra evidence export failed structural validation ({type(error).__name__})") from error
        return {**evidence, "tool_version": version}
