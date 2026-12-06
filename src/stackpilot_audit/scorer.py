"""Launch readiness scoring and Go/No-Go blocker evaluation."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from stackpilot_audit.rules import Finding, Severity


class LaunchStatus(StrEnum):
    """Overall launch readiness classification."""

    READY = "READY"
    NEEDS_HARDENING = "NEEDS_HARDENING"
    BLOCKED = "BLOCKED"


SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.P0: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
}


@dataclass(frozen=True, slots=True)
class HygieneCheck:
    """Single launch hygiene artifact check."""

    name: str
    passed: bool
    weight: int
    max_weight: int
    detail: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize hygiene check to a dictionary."""
        return {
            "name": self.name,
            "passed": self.passed,
            "weight": self.weight,
            "max_weight": self.max_weight,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


@dataclass(frozen=True, slots=True)
class LaunchScore:
    """Composite 0-100 launch readiness score and Go/No-Go verdict."""

    score: int
    status: LaunchStatus
    hygiene_score: int
    hygiene_max: int
    hygiene_checks: tuple[HygieneCheck, ...]
    severity_counts: dict[str, int]
    penalty_points: int
    go_no_go_blockers: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize launch score breakdown to a dictionary."""
        return {
            "score": self.score,
            "status": self.status.value,
            "hygiene": {
                "score": self.hygiene_score,
                "max_score": self.hygiene_max,
                "checks": [check.to_dict() for check in self.hygiene_checks],
            },
            "summary": {
                "total_findings": sum(self.severity_counts.values()),
                "by_severity": dict(self.severity_counts),
                "penalty_points": self.penalty_points,
            },
            "go_no_go_blockers": list(self.go_no_go_blockers),
        }


def _find_matching_file(root: Path, candidates: Sequence[str]) -> str | None:
    """Return the matched relative file name in root (case-insensitive) if present."""
    if not root.is_dir():
        return None
    root_files = {p.name.lower(): p.name for p in root.iterdir() if p.is_file()}
    for candidate in candidates:
        matched = root_files.get(candidate.lower())
        if matched is not None:
            return matched
    return None


def _has_ci_workflow(root: Path) -> str | None:
    """Check for GitHub Actions, GitLab CI, or CircleCI pipeline configuration."""
    if not root.is_dir():
        return None
    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for item in sorted(workflows_dir.iterdir()):
            if item.is_file() and item.suffix.lower() in {".yml", ".yaml"}:
                return f".github/workflows/{item.name}"
    for alt in (".gitlab-ci.yml", ".circleci/config.yml"):
        if (root / alt).is_file():
            return alt
    return None


def evaluate_hygiene(root: Path) -> tuple[HygieneCheck, ...]:
    """Evaluate baseline repository launch hygiene checks against root directory."""
    checks: list[HygieneCheck] = []

    readme = _find_matching_file(root, ("README.md", "README.rst", "README.txt", "README"))
    checks.append(
        HygieneCheck(
            name="README.md",
            passed=readme is not None,
            weight=5 if readme is not None else 0,
            max_weight=5,
            detail=f"Found {readme}" if readme else "Missing project README",
            recommendation="Add README.md covering setup, usage, and configuration.",
        )
    )

    license_file = _find_matching_file(
        root, ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")
    )
    checks.append(
        HygieneCheck(
            name="LICENSE",
            passed=license_file is not None,
            weight=4 if license_file is not None else 0,
            max_weight=4,
            detail=f"Found {license_file}" if license_file else "Missing LICENSE file",
            recommendation="Add a LICENSE file (e.g., MIT or Apache-2.0) before public release.",
        )
    )

    security_file = _find_matching_file(root, ("SECURITY.md",))
    if security_file is None and (root / ".github" / "SECURITY.md").is_file():
        security_file = ".github/SECURITY.md"
    checks.append(
        HygieneCheck(
            name="SECURITY.md",
            passed=security_file is not None,
            weight=4 if security_file is not None else 0,
            max_weight=4,
            detail=f"Found {security_file}" if security_file else "Missing SECURITY.md policy",
            recommendation="Add SECURITY.md with private vulnerability disclosure instructions.",
        )
    )

    gitignore = _find_matching_file(root, (".gitignore",))
    checks.append(
        HygieneCheck(
            name=".gitignore",
            passed=gitignore is not None,
            weight=5 if gitignore is not None else 0,
            max_weight=5,
            detail="Found .gitignore" if gitignore else "Missing .gitignore",
            recommendation=(
                "Add .gitignore excluding .env, virtualenvs, databases, and build caches."
            ),
        )
    )

    ci_file = _has_ci_workflow(root)
    checks.append(
        HygieneCheck(
            name="CI workflow",
            passed=ci_file is not None,
            weight=4 if ci_file is not None else 0,
            max_weight=4,
            detail=f"Found {ci_file}" if ci_file else "Missing CI workflow configuration",
            recommendation="Add .github/workflows/ci.yml running automated linting and tests.",
        )
    )

    env_example = _find_matching_file(
        root, (".env.example", ".env.template", ".env.sample")
    )
    checks.append(
        HygieneCheck(
            name=".env.example",
            passed=env_example is not None,
            weight=3 if env_example is not None else 0,
            max_weight=3,
            detail=f"Found {env_example}" if env_example else "Missing .env.example template",
            recommendation="Add .env.example documenting required environment variables safely.",
        )
    )

    return tuple(checks)


def score_audit(root: Path, findings: Sequence[Finding]) -> LaunchScore:
    """Compute the 0-100 launch readiness score, status, and P0 Go/No-Go blockers."""
    hygiene_root = root if root.is_dir() else root.parent
    hygiene_checks = evaluate_hygiene(hygiene_root)

    hygiene_score = sum(c.weight for c in hygiene_checks)
    hygiene_max = sum(c.max_weight for c in hygiene_checks)
    missing_hygiene_penalty = hygiene_max - hygiene_score

    severity_counts: dict[str, int] = {
        Severity.P0.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }
    blockers: list[str] = []
    finding_penalty = 0

    for finding in findings:
        severity_counts[finding.severity.value] += 1
        finding_penalty += SEVERITY_PENALTIES[finding.severity]
        if finding.severity is Severity.P0:
            loc = f"{finding.file}:{finding.line}" if finding.line is not None else finding.file
            blockers.append(f"[P0] {finding.rule_id} in {loc} - {finding.message}")

    raw_score = 100 - missing_hygiene_penalty - finding_penalty
    final_score = max(0, min(100, raw_score))

    p0_count = severity_counts[Severity.P0.value]
    high_count = severity_counts[Severity.HIGH.value]

    if p0_count > 0 or final_score < 50:
        status = LaunchStatus.BLOCKED
    elif high_count > 0 or final_score < 80:
        status = LaunchStatus.NEEDS_HARDENING
    else:
        status = LaunchStatus.READY

    return LaunchScore(
        score=final_score,
        status=status,
        hygiene_score=hygiene_score,
        hygiene_max=hygiene_max,
        hygiene_checks=hygiene_checks,
        severity_counts=severity_counts,
        penalty_points=finding_penalty,
        go_no_go_blockers=tuple(blockers),
    )
