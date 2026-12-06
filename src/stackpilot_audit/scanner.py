"""Directory and Git repository scanner for StackPilot Audit."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackpilot_audit.rules import (
    Category,
    Finding,
    Severity,
    check_file_hygiene,
    is_ignored_file,
    scan_lines,
)
from stackpilot_audit.scorer import LaunchScore, score_audit

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".next",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        ".eggs",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".wasm",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mov",
        ".map",
    }
)

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class AuditResult:
    """Complete result of auditing a target directory or file."""

    target: str
    files_scanned: int
    git_detected: bool
    findings: tuple[Finding, ...]
    launch_score: LaunchScore

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        """Return True if any finding has severity >= threshold."""
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full audit result to a JSON-compatible dictionary."""
        score_dict = self.launch_score.to_dict()
        return {
            "tool": "stackpilot-audit",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "git_detected": self.git_detected,
            "score": score_dict["score"],
            "status": score_dict["status"],
            "hygiene": score_dict["hygiene"],
            "summary": score_dict["summary"],
            "go_no_go_blockers": score_dict["go_no_go_blockers"],
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _git_ls_files(root: Path, *extra_args: str) -> list[str] | None:
    """Run git ls-files -z and return POSIX relative paths, or None if unavailable."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "-z", *extra_args],
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", errors="replace")
    return [entry for entry in raw.split("\0") if entry]


def _detect_tracked_bloat(tracked_paths: list[str]) -> tuple[list[Finding], set[str]]:
    """Detect committed dependency/build directories in git index and mark them to skip."""
    bloat_rules = (
        (
            "node_modules",
            "COMMITTED_NODE_MODULES",
            Severity.P0,
            "node_modules/ directory is tracked in git.",
            "Remove node_modules/ from git index "
            "(`git rm -r --cached node_modules`) and ignore it.",
        ),
        (
            ".venv",
            "COMMITTED_VENV",
            Severity.HIGH,
            "Python virtual environment (.venv/) is tracked in git.",
            "Remove .venv/ from git tracking and add .venv/ to .gitignore.",
        ),
        (
            "venv",
            "COMMITTED_VENV",
            Severity.HIGH,
            "Python virtual environment (venv/) is tracked in git.",
            "Remove venv/ from git tracking and add venv/ to .gitignore.",
        ),
        (
            "dist",
            "COMMITTED_BUILD_ARTIFACTS",
            Severity.MEDIUM,
            "Build output directory (dist/) is tracked in git.",
            "Remove dist/ from git tracking and publish build artifacts via releases/CI.",
        ),
        (
            "build",
            "COMMITTED_BUILD_ARTIFACTS",
            Severity.MEDIUM,
            "Build output directory (build/) is tracked in git.",
            "Remove build/ from git tracking and add build/ to .gitignore.",
        ),
    )

    counts: dict[str, int] = {dir_name: 0 for dir_name, *_ in bloat_rules}
    skip_tracked: set[str] = set()

    for rel in tracked_paths:
        parts = rel.split("/")
        for dir_name in counts:
            if dir_name in parts[:-1]:
                counts[dir_name] += 1
                skip_tracked.add(rel)

    findings: list[Finding] = []
    seen_rule_dirs: set[tuple[str, str]] = set()
    for dir_name, rule_id, severity, msg, remediation in bloat_rules:
        file_count = counts[dir_name]
        if file_count == 0:
            continue
        key = (rule_id, dir_name)
        if key in seen_rule_dirs:
            continue
        seen_rule_dirs.add(key)
        findings.append(
            Finding(
                rule_id=rule_id,
                category=Category.HYGIENE,
                severity=severity,
                file=f"{dir_name}/",
                line=None,
                message=f"{msg} ({file_count} tracked file(s))",
                match_redacted=f"{dir_name}/",
                snippet="",
                remediation=remediation,
            )
        )

    return findings, skip_tracked


def _walk_directory(root: Path) -> list[str]:
    """Walk directory skipping untracked vendor, virtualenv, build, and VCS dirs."""
    rel_paths: list[str] = []
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        cur_path = Path(current)
        for filename in sorted(filenames):
            file_path = cur_path / filename
            rel_paths.append(file_path.relative_to(root).as_posix())
    return rel_paths


def _has_skip_dir_component(rel_path: str) -> bool:
    """Return True if any directory segment in rel_path is in SKIP_DIRS."""
    parts = rel_path.split("/")
    return any(part in SKIP_DIRS for part in parts[:-1])


def _is_binary_or_too_large(path: Path) -> bool:
    """Return True if file looks binary or exceeds the safe text scanning size limit."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    if path.name.lower().endswith(".min.js") or path.name.lower().endswith(".min.css"):
        return True
    try:
        size = path.stat().st_size
    except OSError:
        return True
    if size == 0 or size > MAX_TEXT_FILE_BYTES:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def _collect_repo_files(root: Path) -> tuple[bool, list[str], list[Finding]]:
    """Gather candidate files and tracked bloat findings for a directory target."""
    git_marker = root / ".git"
    if not git_marker.exists():
        return False, _walk_directory(root), []

    tracked = _git_ls_files(root)
    untracked = _git_ls_files(root, "--others", "--exclude-standard")
    if tracked is None or untracked is None:
        return True, _walk_directory(root), []

    bloat_findings, skip_tracked = _detect_tracked_bloat(tracked)

    candidate_set: set[str] = set()
    for rel in tracked:
        if rel not in skip_tracked and (root / rel).is_file():
            candidate_set.add(rel)

    for rel in untracked:
        if not _has_skip_dir_component(rel) and (root / rel).is_file():
            candidate_set.add(rel)

    return True, sorted(candidate_set), bloat_findings


def _scan_single_file(rel_path: str, file_path: Path) -> list[Finding]:
    """Run file hygiene and content line checks for one file."""
    if is_ignored_file(file_path):
        return []

    findings: list[Finding] = []
    hygiene_finding = check_file_hygiene(rel_path, file_path)
    if hygiene_finding is not None:
        findings.append(hygiene_finding)

    if _is_binary_or_too_large(file_path):
        return findings

    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    findings.extend(scan_lines(rel_path, text.splitlines(), file_path.suffix))
    return findings


def scan_path(target: str | Path) -> AuditResult:
    """Scan a repository directory or single file and return findings plus launch score."""
    resolved = Path(target).resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    if resolved.is_file():
        findings = _scan_single_file(resolved.name, resolved)
        findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line or 0, f.rule_id))
        launch_score = score_audit(resolved, findings)
        return AuditResult(
            target=str(resolved),
            files_scanned=1,
            git_detected=(resolved.parent / ".git").exists(),
            findings=tuple(findings),
            launch_score=launch_score,
        )

    git_detected, rel_files, findings = _collect_repo_files(resolved)
    for rel in rel_files:
        findings.extend(_scan_single_file(rel, resolved / rel))

    findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line or 0, f.rule_id))
    launch_score = score_audit(resolved, findings)
    return AuditResult(
        target=str(resolved),
        files_scanned=len(rel_files),
        git_detected=git_detected,
        findings=tuple(findings),
        launch_score=launch_score,
    )


def scan_repo(target: str | Path = ".") -> AuditResult:
    """Alias for scan_path(target) focused on repository scanning."""
    return scan_path(target)
