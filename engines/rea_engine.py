"""A read-only REA MCP bridge for a single staged classroom binary."""

from __future__ import annotations

import hashlib
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


PROJECT = Path(__file__).resolve().parents[1]
TOOLS = PROJECT / ".tools"
REA_TOOL_NAME = "sample_static_inventory"
PROTOCOL_VERSION = "2025-06-18"
REA_MARKER = "rea-inventory.json"
REA_ERROR_MARKER = "rea-error.txt"
MAX_FRAME = 8_000_000
MAX_ADDRESSES = 80
MAX_SAMPLE = 25 * 1024 * 1024
HEX_ADDRESS = re.compile(r"0x[0-9a-fA-F]{1,16}\Z")


class ReaError(RuntimeError):
    """The REA runtime could not supply a verified static inventory."""


def _existing_path(*candidates: str | Path | None) -> Path | None:
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate).resolve()
    return None


def _runtime() -> tuple[Path, Path, Path, Path, Path, Path]:
    node = _existing_path(
        os.environ.get("REA_NODE"), TOOLS / "node/bin/node",
        os.environ.get("CODEX_PRIMARY_RUNTIME_NODE"),
        "/usr/lib/chatgpt/resources/cua_node/bin/node", shutil.which("node"),
    )
    entry = _existing_path(
        os.environ.get("REA_ENTRY"), TOOLS / "node_modules/rea-agents/scripts/rea.mjs",
        shutil.which("rea"),
    )
    ghidra_home = Path(os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME")
                       or TOOLS / "ghidra_12.2_PUBLIC").resolve()
    java_home = Path(os.environ.get("JAVA_HOME") or TOOLS / "jdk-25").resolve()
    if not (java_home / "bin/javac").is_file() and not os.environ.get("JAVA_HOME"):
        java_home = Path("/usr/lib/jvm/java-25-openjdk-amd64").resolve()
    bwrap = _existing_path(shutil.which("bwrap", path=os.defpath))
    unshare = _existing_path(shutil.which("unshare", path=os.defpath))
    if not node:
        raise ReaError("A Node.js runtime compatible with REA 6.10.1 is missing.")
    if not entry or entry.suffix != ".mjs":
        raise ReaError("REA package entry point missing. Run ./setup.sh.")
    if not os.access(ghidra_home / "support/analyzeHeadless", os.X_OK):
        raise ReaError("Ghidra Headless Analyzer missing. Run ./setup.sh or set GHIDRA_INSTALL_DIR.")
    if not os.access(java_home / "bin/javac", os.X_OK):
        raise ReaError("Ghidra JDK missing. Run ./setup.sh or set JAVA_HOME.")
    if not bwrap or not unshare:
        raise ReaError("Bubblewrap and unshare are required to isolate the REA worker.")
    return node, entry, ghidra_home, java_home, bwrap, unshare


def _jail_base(bwrap: Path, unshare: Path) -> list[str]:
    return [
        str(unshare), "-Urn", str(bwrap),
        "--unshare-user", "--disable-userns", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--cap-drop", "ALL", "--die-with-parent", "--new-session",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc", "--dev", "/dev", "--size", str(128 * 1024 * 1024), "--tmpfs", "/tmp", "--clearenv",
    ]


def rea_available() -> tuple[bool, str]:
    """Check local prerequisites and worker isolation without accessing a sample."""
    try:
        node, _, _, _, bwrap, unshare = _runtime()
        version = subprocess.run([node, "--version"], capture_output=True, text=True,
                                 timeout=5, check=True).stdout.strip().removeprefix("v")
        major, minor, patch = (int(part) for part in version.split("."))
        minimum = {22: (23, 4), 24: (22, 1), 26: (12, 1)}
        if major <= 26 and (major not in minimum or (minor, patch) < minimum[major]):
            return False, f"Node.js {version} is incompatible with REA 6.10.1."
        # Ghidra's POSIX bridge uses a private Unix socket, which does not need an active loopback interface.
        smoke = """
import socket
try:
    with socket.socket(socket.AF_UNIX) as bridge:
        bridge.bind('/tmp/octetvellum-rea-check.sock')
        bridge.listen(1)
except OSError as error:
    raise SystemExit(f'REA Ghidra Unix socket probe failed: {error}')
"""
        probe = subprocess.run([*_jail_base(bwrap, unshare), "--", "/usr/bin/python3", "-c", smoke],
                               capture_output=True, text=True, timeout=5, check=False)
        if probe.returncode:
            return False, probe.stderr.strip() or f"Bubblewrap self-check exited {probe.returncode}."
        return True, "REA package, Ghidra, JDK and worker isolation are present."
    except (OSError, ReaError, ValueError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def rea_android_available() -> tuple[bool, str]:
    try:
        _runtime()
    except ReaError as exc:
        return False, str(exc)
    return True, "Standalone REA is present. Its Android inventory is verified during the classroom review."


def _checked_sample(path: Path, job_root: Path) -> tuple[Path, Path]:
    if job_root.is_symlink() or path.is_symlink():
        raise ReaError("Analysis inputs must be ordinary files in a private job directory.")
    path = path.resolve(strict=True)
    job_root = job_root.resolve(strict=True)
    metadata = path.stat()
    if path.parent != job_root or not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ReaError("The staged classroom file must be a direct child of the analysis job.")
    if metadata.st_mode & 0o222 or job_root.stat().st_mode & 0o077:
        raise ReaError("The classroom file must be read-only and its analysis job directory private.")
    if not 0 < metadata.st_size <= MAX_SAMPLE:
        raise ReaError("The staged classroom file is outside the analysis size limit.")
    return path, job_root


def mcp_server_command(path: Path, job_root: Path) -> list[str]:
    """Return the Codex stdio server argv for a fixed, previously authorized lab sample."""
    path, job_root = _checked_sample(path, job_root)
    return [sys.executable, str(Path(__file__).resolve()), "--mcp", str(path), str(job_root)]


def rea_tool_used(job_root: Path, *, android=False) -> bool:
    """Confirm that a successful real REA inventory was returned by this job's broker."""
    try:
        evidence = json.loads((job_root / REA_MARKER).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    provider, counter = ("JADX", "class_count") if android else ("Ghidra", "procedure_address_count")
    return (isinstance(evidence, dict) and evidence.get("provider") == provider
            and type(evidence.get(counter)) is int and evidence[counter] > 0)


def rea_failure(job_root: Path) -> str | None:
    """Return the local broker's bounded diagnostic without upstream sample content."""
    try:
        with (job_root / REA_ERROR_MARKER).open(encoding="utf-8") as stream:
            return stream.read(512)
    except OSError:
        return None


class _ReaSession:
    def __init__(self, sample: Path, job_root: Path, cancel=None):
        node, entry, ghidra_home, java_home, bwrap, unshare = _runtime()
        with sample.open("rb") as binary:
            self.sample_sha256 = hashlib.file_digest(binary, "sha256").hexdigest()
        runtime = job_root / "rea-runtime"
        runtime.mkdir(mode=0o700, exist_ok=True)
        self.android = sample.suffix == ".apk"
        self.sample_path = "/analysis/sample.apk" if self.android else "/analysis/sample.bin"
        mount_paths = {java_home, entry.parents[2], node.parent}
        command = _jail_base(bwrap, unshare)
        if self.android:
            jar = Path(os.environ.get("REA_JADX_MCP_JAR") or TOOLS / "downloads/jadx-headless-mcp-0.7.1-all.jar").resolve()
            if not jar.is_file():
                raise ReaError("Pinned JADX engine missing. Run ./setup.sh --android.")
            command.extend(("--ro-bind", str(jar), "/opt/jadx.jar", "--setenv", "REA_JADX_MCP_JAR", "/opt/jadx.jar"))
        else:
            mount_paths.add(ghidra_home)
        for path in sorted(mount_paths):
            if not path.is_relative_to("/usr"):
                command.extend(("--ro-bind", str(path), str(path)))
        command.extend((
            "--bind", str(runtime), "/analysis", "--ro-bind", str(sample), self.sample_path,
            "--chdir", "/analysis", "--setenv", "HOME", "/analysis",
            "--setenv", "PATH", f"{java_home / 'bin'}:{node.parent}:/usr/bin",
            "--setenv", "TMPDIR", "/analysis", "--setenv", "LANG", "C.UTF-8",
            "--setenv", "GHIDRA_INSTALL_DIR", str(ghidra_home), "--setenv", "JAVA_HOME", str(java_home),
            "--setenv", "REA_ANALYSIS_PROVIDER", "ghidra",
            "--setenv", "REA_GHIDRA_STARTUP_TIMEOUT_MS", "150000",
            "--setenv", "GHIDRA_HEADLESS_MAXMEM", "1152M",
            "--setenv", "JAVA_TOOL_OPTIONS", "-XX:ActiveProcessorCount=2",
            str(node), "--max-old-space-size=512", str(entry), "mcp",
        ))
        prlimit = shutil.which("prlimit")
        if prlimit:
            # Ghidra's Java compiler keeps its application and bridge classpath jars open.
            command = [prlimit, "--cpu=175", "--fsize=134217728", "--nofile=1024", "--", *command]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)
        self.buffer = b""
        self.next_id = 0
        self.cancel = cancel

    def __enter__(self) -> _ReaSession:
        return self

    def __exit__(self, *_: object) -> None:
        if self.process.stdin:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)
        if self.process.stdout:
            self.process.stdout.close()

    def _send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")

    def _receive(self, deadline: float) -> dict[str, Any]:
        assert self.process.stdout
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if self.cancel is not None and self.cancel.is_set():
                raise ReaError("Analysis cancelled.")
            if remaining <= 0:
                raise ReaError("REA MCP timed out.")
            if not select.select([self.process.stdout], [], [], min(remaining, 0.25))[0]:
                continue
            chunk = os.read(self.process.stdout.fileno(), 65536)
            if not chunk:
                raise ReaError("REA MCP exited before sending a result.")
            self.buffer += chunk
            if len(self.buffer) > MAX_FRAME:
                raise ReaError("REA MCP exceeded the analysis output limit.")
        line, self.buffer = self.buffer.split(b"\n", maxsplit=1)
        message = json.loads(line)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ReaError("REA MCP returned an invalid JSON-RPC frame.")
        return message

    def request(self, method: str, params: dict[str, Any], timeout: float = 15) -> dict[str, Any]:
        self.next_id += 1
        self._send({"id": self.next_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            reply = self._receive(deadline)
            if reply.get("id") != self.next_id:
                continue
            result = reply.get("result")
            if not isinstance(result, dict) or result.get("isError"):
                error = None
                if isinstance(result, dict):
                    try:
                        error = json.loads(result["content"][0]["text"])["error"]
                    except (KeyError, ValueError, TypeError, IndexError):
                        pass
                operation = params.get("name", method)
                diagnostic = f"REA MCP did not complete {operation}."
                error_code = error.get("code") if isinstance(error, dict) else None
                if isinstance(error_code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code):
                    diagnostic += f" REA code {error_code}."
                detail = _provider_failure_detail(error)
                if detail:
                    diagnostic += f" {detail}"
                raise ReaError(diagnostic)
            return result
        raise ReaError("REA MCP timed out.")

    def inventory(self) -> dict[str, Any]:
        result = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                             "clientInfo": {"name": "OctetVellum", "version": "1.0"}})
        if not isinstance(result.get("protocolVersion"), str):
            raise ReaError("REA MCP did not negotiate a protocol version.")
        self._send({"method": "notifications/initialized"})
        if self.android:
            result = self.request("tools/call", {"name": "inspect_android_package", "arguments": {
                "path": self.sample_path, "detail": "complete",
            }}, timeout=165)
            payload = result.get("structuredContent")
            if payload is None:
                payload = json.loads(result["content"][0]["text"])
            return _android_inventory(payload, self.sample_sha256)
        self.request("tools/call", {"name": "open_binary", "arguments": {
            "path": self.sample_path, "provider_id": "ghidra",
        }})
        result = self.request("tools/call", {"name": "list_procedures",
                                              "arguments": {"detail": "complete"}}, timeout=165)
        payload = result.get("structuredContent")
        if payload is None:
            payload = json.loads(result["content"][0]["text"])
        return _inventory_evidence(payload, self.sample_sha256)


def _provider_failure_detail(error: Any) -> str | None:
    """Report known launcher failures without forwarding untrusted analyzer output."""
    details = error.get("details") if isinstance(error, dict) else None
    diagnostics = details.get("diagnostics") if isinstance(details, dict) else None
    if not isinstance(diagnostics, dict):
        return None
    streams = (diagnostics.get("stdout"), diagnostics.get("stderr"))
    output = "\n".join(str(stream.get("text", "")) for stream in streams if isinstance(stream, dict))
    if "Too many open files" in output:
        return "Ghidra reported too many open files while loading the REA bridge."
    if "java.net.SocketException: Operation not permitted" in output:
        return "The environment denied the private socket used by REA's Ghidra bridge."
    if "java.lang.OutOfMemoryError" in output:
        return "Ghidra reported a Java out-of-memory error."
    return None


def _inventory_evidence(payload: Any, sample_sha256: str) -> dict[str, Any]:
    """Verify REA's evidence envelope and keep only default-space procedure addresses."""
    if not isinstance(payload, dict) or payload.get("operation") != "list_procedures":
        raise ReaError("REA MCP did not return a procedure inventory Evidence record.")
    provider = payload.get("provider")
    if not isinstance(provider, dict) or provider.get("id") != "ghidra":
        raise ReaError("REA did not return a procedure inventory from Ghidra.")
    subject = payload.get("subject")
    identity = subject.get("identity") if isinstance(subject, dict) else None
    if not isinstance(identity, dict) or identity.get("sha256") != sample_sha256:
        raise ReaError("REA procedure inventory hash does not match the classroom sample.")
    rows = payload.get("normalized_result")
    if not isinstance(rows, list):
        raise ReaError("REA MCP did not return normalized procedure rows.")
    addresses = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("value"), str):
            raise ReaError("REA MCP did not return normalized procedure rows.")
        address = row.get("address")
        if not isinstance(address, str):
            raise ReaError("REA procedure row has no address.")
        if HEX_ADDRESS.fullmatch(address):
            addresses.add(hex(int(address, 16)))
    if not addresses:
        raise ReaError("REA returned no default-address-space procedure addresses.")
    sorted_addresses = sorted(addresses, key=lambda address: int(address, 16))
    return {"provider": "Ghidra", "address_space": "default", "procedure_address_count": len(sorted_addresses),
            "procedure_addresses": sorted_addresses[:MAX_ADDRESSES], "truncated": len(sorted_addresses) > MAX_ADDRESSES}


def _android_inventory(payload, sample_sha256):
    if not isinstance(payload, dict) or payload.get("operation") != "inspect_android_package":
        raise ReaError("REA MCP did not return an Android package Evidence record.")
    provider = payload.get("provider")
    if not isinstance(provider, dict) or provider.get("id") != "jadx":
        raise ReaError("REA Android inventory did not identify the JADX provider.")
    subject = payload.get("subject")
    identity = subject.get("identity") if isinstance(subject, dict) else None
    if not isinstance(identity, dict) or identity.get("sha256") != sample_sha256:
        raise ReaError("REA Android inventory hash does not match the staged sample.")
    data = payload.get("normalized_result")
    if not isinstance(data, dict) or type(data.get("class_count")) is not int or data["class_count"] <= 0:
        raise ReaError("REA returned no Android classes for the staged sample.")
    return {"provider": "JADX", "class_count": data["class_count"]}


def static_inventory(sample: Path, job_root: Path, *, cancel=None) -> dict:
    sample, job_root = _checked_sample(sample, job_root)
    try:
        with _ReaSession(sample, job_root, cancel) as session:
            return session.inventory()
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        raise ReaError(f"REA static inventory failed ({type(exc).__name__}).") from exc


def _tool_schema(android=False) -> dict[str, Any]:
    description = "Read the REA Android class count for the fixed course sample." if android else "Read the Ghidra procedure addresses for the fixed course sample."
    return {"name": REA_TOOL_NAME, "description": description,
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}}


def _serve(sample: Path, job_root: Path) -> None:
    sample, job_root = _checked_sample(sample, job_root)
    cached: dict[str, Any] | None = None
    failed = False
    while raw := sys.stdin.buffer.readline(MAX_FRAME + 1):
        if len(raw) > MAX_FRAME:
            break
        try:
            request = json.loads(raw)
        except (ValueError, UnicodeError):
            continue
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or "id" not in request:
            continue
        method = request.get("method")
        reply: dict[str, Any] = {"id": request["id"], "jsonrpc": "2.0"}
        params = request.get("params", {})
        if method == "initialize" and isinstance(params, dict):
            requested = params.get("protocolVersion")
            version = requested if requested in ("2025-11-25", PROTOCOL_VERSION, "2025-03-26", "2024-11-05") else PROTOCOL_VERSION
            reply["result"] = {"protocolVersion": version, "capabilities": {"tools": {}},
                               "serverInfo": {"name": "octetvellum-static-rea", "version": "1.0"}}
        elif method == "tools/list":
            reply["result"] = {"tools": [_tool_schema(sample.suffix == ".apk")]}
        elif method == "ping":
            reply["result"] = {}
        elif method == "tools/call" and isinstance(params, dict):
            arguments = params.get("arguments", {})
            if params.get("name") != REA_TOOL_NAME or arguments != {}:
                reply["error"] = {"code": -32602, "message": "Only the fixed static inventory with no arguments is available."}
            else:
                try:
                    if cached is None and not failed:
                        with _ReaSession(sample, job_root) as session:
                            inventory = session.inventory()
                        marker = job_root / REA_MARKER
                        with marker.open("x", encoding="utf-8") as stream:
                            json.dump(inventory, stream)
                        cached = inventory
                except (ReaError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
                    failed = True
                    diagnostic = str(exc) if isinstance(exc, ReaError) else type(exc).__name__
                    try:
                        with (job_root / REA_ERROR_MARKER).open("x", encoding="utf-8") as stream:
                            stream.write(diagnostic)
                    except OSError:
                        pass
                if failed:
                    reply["result"] = {"isError": True, "content": [
                        {"type": "text", "text": "The local REA inventory did not complete."},
                    ]}
                else:
                    reply["result"] = {"content": [{"type": "text", "text": json.dumps(cached)}],
                                       "structuredContent": cached}
        else:
            reply["error"] = {"code": -32601, "message": "Method not supported."}
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--mcp":
        raise SystemExit("Usage: rea_engine.py --mcp STAGED_FILE JOB_DIRECTORY")
    _serve(Path(sys.argv[2]), Path(sys.argv[3]))
