"""Deterministic filesystem discovery and JSON parsing.

Baysöz Labs <baysozlabs@proton.me>

The loader never guesses at asset semantics; it only turns files into
:class:`Document` objects. Classification happens later in ``inventory``.
"""

from __future__ import annotations

import json
from pathlib import Path

from .model import Document


def _display(path: Path) -> str:
    return path.as_posix()


def discover(path: Path) -> list[Path]:
    """Return the sorted JSON files addressed by ``path``.

    A file is returned as-is. A directory is walked recursively for ``*.json``
    files in a stable, byte-ordered sequence so output is reproducible.
    """
    if path.is_file():
        return [path]
    if path.is_dir():
        return sorted(
            (p for p in path.rglob("*.json") if p.is_file()),
            key=lambda p: p.as_posix(),
        )
    raise FileNotFoundError(f"input path does not exist: {path}")


def _parse_one(path: Path) -> Document:
    display = _display(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return Document(path=display, error=f"cannot read file: {exc.strerror or exc}")
    except UnicodeDecodeError:
        return Document(path=display, error="cannot decode file as UTF-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return Document(
            path=display,
            error=f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}",
        )
    except RecursionError:
        return Document(path=display, error="invalid JSON: document nesting too deep")
    return Document(path=display, data=data)


def load_path(path_str: str) -> list[Document]:
    """Load every JSON document addressed by ``path_str``.

    Raises :class:`FileNotFoundError` when the path does not exist. Parse
    failures are captured on the returned documents rather than raised so the
    engine can report them as deterministic findings.
    """
    root = Path(path_str)
    files = discover(root)
    return [_parse_one(path) for path in files]


def load_text(name: str, text: str) -> Document:
    """Parse an in-memory document (used by tests and library consumers)."""
    try:
        return Document(path=name, data=json.loads(text))
    except json.JSONDecodeError as exc:
        return Document(
            path=name,
            error=f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}",
        )
    except RecursionError:
        return Document(path=name, error="invalid JSON: document nesting too deep")
