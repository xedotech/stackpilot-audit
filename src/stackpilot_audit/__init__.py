"""StackPilot Audit — zero-dependency DevSecOps scanner and launch-readiness scorer."""

from __future__ import annotations

__version__ = "0.2.0"

from stackpilot_audit.reporter import format_json, format_markdown, format_report, format_text
from stackpilot_audit.rules import Category, Finding, Severity, redact_secret
from stackpilot_audit.scanner import AuditResult, scan_path, scan_repo
from stackpilot_audit.scorer import HygieneCheck, LaunchScore, LaunchStatus, score_audit

__all__ = [
    "AuditResult",
    "Category",
    "Finding",
    "HygieneCheck",
    "LaunchScore",
    "LaunchStatus",
    "Severity",
    "__version__",
    "format_json",
    "format_markdown",
    "format_report",
    "format_text",
    "redact_secret",
    "scan_path",
    "scan_repo",
    "score_audit",
]
