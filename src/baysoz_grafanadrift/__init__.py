"""baysoz-grafanadrift — offline Grafana observability-asset drift oracle.

Public entry points are re-exported here so the package is usable both as a
library and through the ``baysoz-grafanadrift`` console script.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .engine import analyze_documents, analyze_path
from .model import Finding, Report, Severity
from .version import ATTRIBUTION, TOOL_NAME, __version__, version_line

__all__ = [
    "ATTRIBUTION",
    "TOOL_NAME",
    "Finding",
    "Report",
    "Severity",
    "__version__",
    "analyze_documents",
    "analyze_path",
    "version_line",
]
