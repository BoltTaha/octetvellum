"""Local storage for analysis metadata and evidence used by the dashboard."""

import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from project_identity import APP_SLUG, project_setting

ROOT = Path(__file__).resolve().parent

_CREATE_RUNS = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    format TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mode TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    elapsed REAL NOT NULL,
    status TEXT NOT NULL,
    error TEXT NOT NULL,
    findings INTEGER,
    recovered INTEGER,
    permissions INTEGER,
    result_json TEXT
)
"""

_FIELDS = (
    "id", "filename", "format", "sha256", "size", "mode", "finished_at", "elapsed", "status",
    "error", "findings", "recovered", "permissions",
)


@contextmanager
def _connect():
    directory = _history_directory()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / "history.sqlite3"
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    with closing(sqlite3.connect(path)) as database:
        database.row_factory = sqlite3.Row
        with database:
            database.execute(_CREATE_RUNS)
            yield database


def _history_directory() -> Path:
    if configured := project_setting("HISTORY_DIR"):
        return Path(configured)
    current = ROOT / f".{APP_SLUG}"
    legacy = ROOT / ".reversai"
    if not (current / "history.sqlite3").exists() and (legacy / "history.sqlite3").exists():
        return legacy
    return current


def save_run(run: dict, result: dict | None) -> None:
    """Commit the terminal run and its evidence in a single transaction."""
    payload = json.dumps(result, ensure_ascii=True, allow_nan=False) if result is not None else None
    with _connect() as database:
        database.execute(
            """
            INSERT INTO runs (id, filename, format, sha256, size, mode, finished_at, elapsed,
                              status, error, findings, recovered, permissions, result_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (*[run[field] for field in _FIELDS], payload),
        )


def list_runs() -> list[dict]:
    """Load summaries only, in reverse chronological order."""
    fields = ", ".join(_FIELDS)
    with _connect() as database:
        return [dict(row) for row in database.execute(
            f"SELECT {fields}, result_json IS NOT NULL AS has_result FROM runs ORDER BY finished_at DESC, id DESC"
        )]


def load_result(run_id: str) -> dict | None:
    with _connect() as database:
        row = database.execute("SELECT result_json FROM runs WHERE id = ?", (run_id,)).fetchone()
    return json.loads(row["result_json"]) if row and row["result_json"] is not None else None
