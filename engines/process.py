"""Bounded, cancellable subprocess output for analysis integrations."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from threading import Event


class ProcessError(RuntimeError):
    """An analysis subprocess could not be started or completed."""


class ProcessCancelled(ProcessError):
    """The user cancelled an active analysis."""


def _stop(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        pass
    # Children may keep running after their direct parent exits.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run_tool(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
    stdin: bytes = b"",
    cancel: Event | None = None,
    on_stdout: Callable[[str], None] | None = None,
    output_limit: int = 8 * 1024 * 1024,
) -> tuple[int, str, str]:
    """Read both streams while enforcing wall time, output limits and cancellation."""
    if cancel is not None and cancel.is_set():
        raise ProcessCancelled("Analysis cancelled.")
    with tempfile.TemporaryFile() as input_file, selectors.DefaultSelector() as selector:
        input_file.write(stdin)
        input_file.seek(0)
        try:
            process = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=input_file,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as exc:
            raise ProcessError(f"Could not start {Path(argv[0]).name}: {exc}") from exc
        output = {"stdout": bytearray(), "stderr": bytearray()}
        pending = bytearray()
        deadline = time.monotonic() + timeout
        total = 0
        with process.stdout, process.stderr:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            try:
                while selector.get_map() or process.poll() is None:
                    if cancel is not None and cancel.is_set():
                        raise ProcessCancelled("Analysis cancelled.")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ProcessError(f"{Path(argv[0]).name} exceeded its {timeout:g}s timeout.")
                    for key, _ in selector.select(min(remaining, 0.15)):
                        chunk = os.read(key.fd, 16384)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        total += len(chunk)
                        if total > output_limit:
                            raise ProcessError(f"{Path(argv[0]).name} exceeded its output limit.")
                        output[key.data].extend(chunk)
                        if key.data == "stdout" and on_stdout is not None:
                            lines = (bytes(pending) + chunk).split(b"\n")
                            pending = bytearray(lines.pop())
                            for line in lines:
                                on_stdout(line.decode("utf-8", errors="replace"))
                if pending and on_stdout is not None:
                    on_stdout(pending.decode("utf-8", errors="replace"))
            finally:
                _stop(process)
        return (
            process.returncode,
            output["stdout"].decode("utf-8", errors="replace"),
            output["stderr"].decode("utf-8", errors="replace"),
        )
