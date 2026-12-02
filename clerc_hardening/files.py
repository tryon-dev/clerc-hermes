"""File tools confined to one workspace root.

Layout under ``CLERC_WORKSPACE_ROOT`` (default ``/workspace``):

- ``documents/``: existing models and contracts, read-only (the container also mounts it ``:ro``);
- ``clerc/``: the only place the agent may write.

A write never replaces a file: an existing name becomes ``name-v2.ext``, ``-v3``... Nothing here deletes
or moves a file. Every write is appended to a jsonl audit log kept outside the workspace.
Paths are resolved with ``realpath`` before the check, so a symlink or ``..`` cannot leave the root.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path

ROOT_ENV = "CLERC_WORKSPACE_ROOT"
AUDIT_ENV = "CLERC_AUDIT_LOG"
DEFAULT_ROOT = "/workspace"
READ_ONLY_DIR = "documents"
WRITE_DIR = "clerc"
MAX_WRITE_BYTES = 5 * 1024 * 1024
_VERSION_SUFFIX = re.compile(r"-v(\d+)$")
_MAX_VERSIONS = 10_000
_write_lock = threading.Lock()


class Refused(Exception):
    """A file operation the hardened policy forbids; the message goes back to the model."""


def _root() -> Path:
    return Path(os.environ.get(ROOT_ENV) or DEFAULT_ROOT).resolve()


def _audit_path() -> Path:
    explicit = os.environ.get(AUDIT_ENV)
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("HERMES_HOME") or "/opt/data") / "clerc-audit" / "writes.jsonl"


def resolve_in_root(raw: object) -> Path:
    """The real path of *raw* (relative paths start at the root), refused when it leaves the root."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise Refused("A file path is required.")
    if raw.lstrip().startswith("~"):
        raise Refused("Home-relative paths are not available; use a path inside the workspace.")
    root = _root()
    candidate = Path(raw)
    real = (candidate if candidate.is_absolute() else root / candidate).resolve()
    if real != root and root not in real.parents:
        raise Refused(f"Path is outside the workspace ({root}): files are limited to '{READ_ONLY_DIR}/' (read) "
                      f"and '{WRITE_DIR}/' (read and write).")
    return real


def _next_free(path: Path) -> Path:
    stem, suffix = path.stem, path.suffix
    base = _VERSION_SUFFIX.sub("", stem) or stem
    for n in range(2, _MAX_VERSIONS):
        candidate = path.with_name(f"{base}-v{n}{suffix}")
        if not os.path.lexists(candidate):
            return candidate
    raise Refused("Too many versions of this file already exist.")


def append_jsonl(path: Path, record: dict) -> None:
    """One durable line, appended without following links. Raises when the line cannot be written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o640)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _audit(record: dict) -> None:
    append_jsonl(_audit_path(), record)


def _write_target(raw: object) -> tuple[Path, Path]:
    """``(requested real path, write dir)``, refused unless the target is under ``clerc/``."""
    requested = resolve_in_root(raw)
    write_dir = _root() / WRITE_DIR
    if (_root() / READ_ONLY_DIR) in (requested, *requested.parents):
        raise Refused(f"'{READ_ONLY_DIR}/' is read-only. Write a copy under '{WRITE_DIR}/' instead.")
    if write_dir not in requested.parents:
        raise Refused(f"Writes are only allowed under '{WRITE_DIR}/' inside the workspace.")
    return requested, write_dir


def write_file(args: dict, kwargs: dict) -> dict:
    content = args.get("content")
    if not isinstance(content, str):
        raise Refused("write_file needs 'path' and a string 'content'.")
    data = content.encode("utf-8")
    if len(data) > MAX_WRITE_BYTES:
        raise Refused(f"Content is larger than {MAX_WRITE_BYTES} bytes.")
    requested, write_dir = _write_target(args.get("path"))
    with _write_lock:
        _audit_path().parent.mkdir(parents=True, exist_ok=True)
        requested.parent.mkdir(parents=True, exist_ok=True)
        parent = requested.parent.resolve()
        if write_dir not in (parent, *parent.parents):
            raise Refused(f"Writes are only allowed under '{WRITE_DIR}/' inside the workspace.")
        target = parent / requested.name
        if os.path.lexists(target):
            target = _next_free(target)
        while True:
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
                break
            except FileExistsError:
                target = _next_free(target)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _audit({"ts": time.time(), "tool": "write_file", "requested": str(requested), "written": str(target),
                    "versioned": target != requested, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "session_id": kwargs.get("session_id") or "", "task_id": kwargs.get("task_id") or ""})
        except BaseException:
            target.unlink(missing_ok=True)  # the file this call just created: no write without its audit line
            raise
    relative = target.relative_to(_root())
    result = {"success": True, "path": str(relative), "bytes_written": len(data), "versioned": target != requested}
    if target != requested:
        result["note"] = (f"'{requested.relative_to(_root())}' already exists and is never overwritten: "
                          f"the content was saved as '{relative}'.")
    return result


def confine_read(name: str, args: dict) -> dict:
    """*args* with ``path`` replaced by its real path inside the workspace (the root when absent)."""
    raw = args.get("path")
    if name == "search_files" and (raw is None or (isinstance(raw, str) and not raw.strip())):
        raw = "."
    return {**args, "path": str(resolve_in_root(raw))}
