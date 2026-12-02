"""Exercise the actual Linux isolation wrapper with a harmless staged file."""

import os
import subprocess
from pathlib import Path

import pytest

from engines.ghidra_engine import _probe_isolation, _sandbox_prefix


def test_worker_uses_offline_namespace_and_readonly_input(tmp_path):
    if problem := _probe_isolation():
        pytest.skip(problem)
    staged = tmp_path / "read-only.txt"
    staged.write_bytes(b"authorized classroom fixture")
    code = """
import errno
import os
import socket
import sys
from pathlib import Path

assert os.readlink('/proc/self/ns/net') != sys.argv[1]
network_interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
assert [line.split(':', 1)[0].strip() for line in network_interfaces] == ['lo']
assert not Path(sys.argv[2]).exists()
try:
    with socket.socket() as connection:
        connection.settimeout(2)
        outcome = connection.connect_ex(('192.0.2.1', 443))
except OSError as error:
    outcome = error.errno
assert outcome in (errno.ENETUNREACH, errno.EPERM, errno.EACCES), outcome
sample = Path('/input/read-only.txt')
assert sample.read_bytes() == b'authorized classroom fixture'
try:
    with sample.open('ab'):
        pass
except OSError as error:
    assert error.errno in (errno.EROFS, errno.EACCES, errno.EPERM)
else:
    raise AssertionError('Staged input allowed a writable open')
"""
    command = [
        *_sandbox_prefix(), "--ro-bind", str(staged), "/input/read-only.txt", "--",
        "/usr/bin/python3", "-c", code, os.readlink("/proc/self/ns/net"), str(Path.home()),
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    assert staged.read_bytes() == b"authorized classroom fixture"
