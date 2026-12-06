"""Report formatters (text, JSON, Markdown) for StackPilot Audit."""

from __future__ import annotations

import json
from typing import Literal

from stackpilot_audit import __version__
from stackpilot_audit.scanner import AuditResult

ReportFormat = Literal["text", "json", "markdown"]


def format_text(result: AuditResult) -> str:
    """Render an ASCII-safe terminal report summarizing score, hygiene, and findings."""
    score = result.launch_score
    counts = score.severity_counts
    lines: list[str] = [
        f"StackPilot Audit v{__version__}",
        "=" * 64,
        f"Target:        {result.target}",
        f"Files Scanned: {result.files_scanned}",
        f"Score:         {score.score}/100  |  Status: {score.status.value}",
        (
            f"Findings:      P0={counts['P0']}  HIGH={counts['HIGH']}  "
            f"MEDIUM={counts['MEDIUM']}  LOW={counts['LOW']}"
        ),
        "",
    ]

    if score.go_no_go_blockers:
        lines.append("P0 Go/No-Go Blockers:")
        lines.append("-" * 64)
        for blocker in score.go_no_go_blockers:
            lines.append(f"  ! {blocker}")
        lines.append("")

    lines.append(f"Launch Hygiene ({score.hygiene_score}/{score.hygiene_max}):")
    lines.append("-" * 64)
    for check in score.hygiene_checks:
        marker = "[PASS]" if check.passed else "[FAIL]"
        lines.append(
            f"  {marker} {check.name:<14} ({check.weight}/{check.max_weight})  {check.detail}"
        )
    lines.append("")

    lines.append(f"Findings ({len(result.findings)}):")
    lines.append("-" * 64)
    if not result.findings:
        lines.append("  No secrets, vulnerabilities, or tracked bloat detected.")
    else:
        for finding in result.findings:
            loc = f"{finding.file}:{finding.line}" if finding.line is not None else finding.file
            lines.append(
                f"  [{finding.severity.value}] {finding.rule_id} ({loc})"
            )
            lines.append(f"    Detail:      {finding.message}")
            if finding.snippet:
                lines.append(f"    Snippet:     {finding.snippet}")
            lines.append(f"    Remediation: {finding.remediation}")
    lines.append("")
    return "\n".join(lines)


def format_json(result: AuditResult) -> str:
    """Render the audit result as pretty-printed JSON."""
    payload = result.to_dict()
    payload["version"] = __version__
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(result: AuditResult) -> str:
    """Render the audit result as GitHub-Flavored Markdown."""
    score = result.launch_score
    counts = score.severity_counts
    lines: list[str] = [
        "# StackPilot Audit Report",
        "",
        f"- **Version:** `{__version__}`",
        f"- **Target:** `{result.target}`",
        f"- **Files Scanned:** {result.files_scanned}",
        f"- **Launch Readiness Score:** **{score.score}/100** (`{score.status.value}`)",
        (
            f"- **Findings:** P0={counts['P0']}, HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}"
        ),
        "",
    ]

    lines.append("## P0 Go/No-Go Blockers")
    lines.append("")
    if score.go_no_go_blockers:
        for blocker in score.go_no_go_blockers:
            lines.append(f"- {blocker}")
    else:
        lines.append("- None")
    lines.append("")

    lines.append(f"## Launch Hygiene ({score.hygiene_score}/{score.hygiene_max})")
    lines.append("")
    lines.append("| Check | Status | Points | Details |")
    lines.append("| --- | --- | --- | --- |")
    for check in score.hygiene_checks:
        status_label = "PASS" if check.passed else "FAIL"
        lines.append(
            f"| `{check.name}` | {status_label} | "
            f"{check.weight}/{check.max_weight} | {check.detail} |"
        )
    lines.append("")

    lines.append(f"## Findings ({len(result.findings)})")
    lines.append("")
    if not result.findings:
        lines.append("No secrets, security anti-patterns, or tracked bloat detected.")
    else:
        lines.append("| Severity | Rule | Location | Message | Match (Redacted) |")
        lines.append("| --- | --- | --- | --- | --- |")
        for finding in result.findings:
            loc = f"{finding.file}:{finding.line}" if finding.line is not None else finding.file
            msg = finding.message.replace("|", "\\|")
            redacted = finding.match_redacted.replace("|", "\\|")
            lines.append(
                f"| `{finding.severity.value}` | `{finding.rule_id}` | "
                f"`{loc}` | {msg} | `{redacted}` |"
            )
    lines.append("")
    return "\n".join(lines)


def format_report(result: AuditResult, fmt: ReportFormat | str = "text") -> str:
    """Format an AuditResult as text, json, or markdown."""
    normalized = fmt.lower()
    if normalized == "text":
        return format_text(result)
    if normalized == "json":
        return format_json(result)
    if normalized == "markdown":
        return format_markdown(result)
    raise ValueError(f"Unsupported report format: {fmt}")
