"""Canonical version and attribution metadata for baysoz-grafanadrift."""

from __future__ import annotations

__version__ = "1.0.0"

TOOL_NAME = "baysoz-grafanadrift"
PROJECT_URL = "https://github.com/yazilimbaysoz-svg/baysoz-grafanadrift"
ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"


def version_line() -> str:
    """Return the canonical one-line provenance banner used by ``--version``."""
    return f"{TOOL_NAME} {__version__} — {ATTRIBUTION}"
