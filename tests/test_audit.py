"""Comprehensive unit and integration tests for StackPilot Audit."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from stackpilot_audit import (
    LaunchStatus,
    Severity,
    __version__,
    format_json,
    format_markdown,
    format_text,
    redact_secret,
    scan_path,
)
from stackpilot_audit.cli import main
from stackpilot_audit.rules import SECRET_RULES


def _create_full_hygiene(root: Path) -> None:
    """Populate all 6 launch hygiene baseline artifacts in a temporary repo."""
    (root / "README.md").write_text("# Sample Project\n", encoding="utf-8")
    (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (root / "SECURITY.md").write_text("# Security Policy\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\nnode_modules/\n.venv/\ndist/\n*.db\n", encoding="utf-8")
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True, exist_ok=True)
    (workflows / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (root / ".env.example").write_text("API_KEY=your-key-here\n", encoding="utf-8")


def test_version_and_rule_coverage() -> None:
    assert __version__ == "0.2.0"
    assert len(SECRET_RULES) >= 15


def test_redact_secret_masks_tokens_and_db_passwords() -> None:
    openai_fake = "sk-" + "proj-" + "AbCdEf1234567890GhIjKlMnOp"
    redacted = redact_secret(openai_fake)
    assert openai_fake not in redacted
    assert "***" in redacted

    db_pass = "SuperSecretDbPass99"
    db_url = f"postgres://appuser:{db_pass}@db.internal:5432/prod"
    redacted_url = redact_secret(db_url)
    assert db_pass not in redacted_url
    assert redacted_url == "postgres://appuser:***@db.internal:5432/prod"


def test_detects_ai_and_cloud_secrets_with_redaction(tmp_path: Path) -> None:
    openai_key = "sk-" + "proj-" + "XyZ9876543210AbCdEfGhIjKlMn"
    anthropic_key = "sk-" + "ant-api03-" + "QwErTyUiOpAsDfGhJkLzXcVbNm12"
    aws_key_id = "AKIA" + "IOSFODNN7EXAMPLE"
    aws_secret = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
    xai_key = "xai-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"
    google_key = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn" + "r3077276870"

    secrets = [openai_key, anthropic_key, aws_key_id, aws_secret, xai_key, google_key]
    payload = "\n".join(
        [
            f'OPENAI = "{openai_key}"',
            f'ANTHROPIC = "{anthropic_key}"',
            f'AWS_ID = "{aws_key_id}"',
            f'aws_secret_access_key = "{aws_secret}"',
            f'XAI = "{xai_key}"',
            f'GOOGLE = "{google_key}"',
        ]
    )
    (tmp_path / "secrets.py").write_text(payload, encoding="utf-8")

    result = scan_path(tmp_path)
    rule_ids = {f.rule_id for f in result.findings}
    assert {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "XAI_API_KEY",
        "GOOGLE_API_KEY",
    }.issubset(rule_ids)

    rendered_json = format_json(result)
    for secret in secrets:
        assert secret not in rendered_json


def test_detects_saas_tokens_and_redacts(tmp_path: Path) -> None:
    gh_pat = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    stripe_sk = "sk_" + "live_" + "51H8xY2eZvKYlo2C12345678"
    stripe_pk = "pk_" + "live_" + "51H8xY2eZvKYlo2Cabcdefgh"
    polar_tok = "polar_" + "oat_" + "1234567890abcdef1234"
    supa_tok = "sbp_" + "0123456789abcdef" * 2
    resend_tok = "re_" + "12345678_" + "AbCdEfGhIjKlMnOpQrStUvWx"
    slack_tok = "xoxb-" + "123456789012-" + "1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
    npm_tok = "npm_" + "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"

    all_tokens = [
        gh_pat,
        stripe_sk,
        stripe_pk,
        polar_tok,
        supa_tok,
        resend_tok,
        slack_tok,
        npm_tok,
    ]
    (tmp_path / "tokens.ts").write_text(
        "\n".join(f'export const t{i} = "{tok}";' for i, tok in enumerate(all_tokens)),
        encoding="utf-8",
    )

    result = scan_path(tmp_path)
    rule_ids = {f.rule_id for f in result.findings}
    assert {
        "GITHUB_TOKEN",
        "STRIPE_SECRET_KEY",
        "STRIPE_PUBLISHABLE_KEY",
        "POLAR_ACCESS_TOKEN",
        "SUPABASE_TOKEN",
        "RESEND_API_KEY",
        "SLACK_TOKEN",
        "NPM_TOKEN",
    }.issubset(rule_ids)

    rendered = format_text(result)
    for tok in all_tokens:
        assert tok not in rendered


def test_detects_pem_jwt_db_and_hardcoded_secret_literals(tmp_path: Path) -> None:
    pem_line = ("-" * 5) + "BEGIN RSA " + "PRIVATE KEY" + ("-" * 5)
    jwt_val = (
        "eyJ"
        + "hbGciOiJIUzI1NiJ9."
        + "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    db_pass = "VerySecretProdPass88"
    db_conn = f"postgresql://svc:{db_pass}@pg.prod.internal:5432/core"
    nextauth_val = "ultra-secret-nextauth-signing-key-99"
    wallet_val = "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe6E3AgLr"

    (tmp_path / "config.py").write_text(
        "\n".join(
            [
                f'KEY_PEM = "{pem_line}"',
                f'TOKEN = "{jwt_val}"',
                f'DATABASE_URL = "{db_conn}"',
                f'NEXTAUTH_SECRET = "{nextauth_val}"',
                f'WALLET_PRIVATE_KEY = "{wallet_val}"',
            ]
        ),
        encoding="utf-8",
    )

    result = scan_path(tmp_path)
    rule_ids = {f.rule_id for f in result.findings}
    assert {
        "PRIVATE_KEY_PEM",
        "JWT_TOKEN",
        "DATABASE_URL_WITH_PASSWORD",
        "HARDCODED_SECRET_LITERAL",
        "WALLET_PRIVATE_KEY",
    }.issubset(rule_ids)

    report_md = format_markdown(result)
    for secret in (jwt_val, db_pass, nextauth_val, wallet_val):
        assert secret not in report_md


def test_ignores_env_examples_templates_and_lockfiles(tmp_path: Path) -> None:
    fake_openai = "sk-" + "proj-" + "ExampleTemplateValue1234567890"
    (tmp_path / ".env.example").write_text(f"OPENAI_API_KEY={fake_openai}\n", encoding="utf-8")
    (tmp_path / ".env.template").write_text(
        "DATABASE_URL=postgres://user:" + "pass1234@localhost:5432/app\n", encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"integrity": "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 16}),
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(f'note = "{fake_openai}"\n', encoding="utf-8")

    result = scan_path(tmp_path)
    assert result.findings == ()


def test_ignores_placeholder_assignments(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                'SECRET_KEY = "${APP_SECRET_KEY}"',
                'NEXTAUTH_SECRET = "changeme"',
                'JWT_SECRET = "your-secret-here"',
                'DB_URL = "postgres://dev:password@localhost:5432/dev"',
                "SECRET_KEY=settings.SECRET_KEY",
            ]
        ),
        encoding="utf-8",
    )

    result = scan_path(tmp_path)
    assert result.findings == ()


def test_antipattern_wildcard_cors(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        'app.use(cors({ ori' + 'gin: "*" }));\n', encoding="utf-8"
    )
    (tmp_path / "api.py").write_text(
        'app.add_middleware(allow_ori' + 'gins=["*"])\n', encoding="utf-8"
    )

    result = scan_path(tmp_path)
    cors_findings = [f for f in result.findings if f.rule_id == "WILDCARD_CORS"]
    assert len(cors_findings) == 2
    assert all(f.severity == Severity.MEDIUM for f in cors_findings)


def test_antipattern_weak_secret_fallback(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        'const secret = process.env.JWT_SECRET |' + '| "dev-secret";\n', encoding="utf-8"
    )
    (tmp_path / "settings.py").write_text(
        'SECRET_KEY = os.get' + 'env("SECRET_KEY", "dev-fallback-key")\n', encoding="utf-8"
    )

    result = scan_path(tmp_path)
    weak = [f for f in result.findings if f.rule_id == "WEAK_SECRET_FALLBACK"]
    assert len(weak) == 2
    assert all(f.severity == Severity.HIGH for f in weak)


def test_antipattern_tls_verification_disabled(tmp_path: Path) -> None:
    (tmp_path / "client.py").write_text(
        'resp = requests.get("https://api.example.com", ' + "verify" + "=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "env.sh").write_text(
        "export NODE_TLS_REJECT_" + "UNAUTHORIZED=0\n", encoding="utf-8"
    )

    result = scan_path(tmp_path)
    tls_findings = [f for f in result.findings if f.rule_id == "TLS_VERIFICATION_DISABLED"]
    assert len(tls_findings) == 2
    assert all(f.severity == Severity.HIGH for f in tls_findings)


def test_antipattern_eval_and_new_function_without_false_positive(tmp_path: Path) -> None:
    (tmp_path / "unsafe.js").write_text(
        "\n".join(
            [
                "const a = " + "ev" + "al(rawInput);",
                "const fn = " + "new " + "Function('x', 'return x');",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "ml.py").write_text("model.eval()\n", encoding="utf-8")

    result = scan_path(tmp_path)
    eval_findings = [f for f in result.findings if f.rule_id == "UNSAFE_DYNAMIC_EVAL"]
    assert len(eval_findings) == 2
    assert all(f.file == "unsafe.js" for f in eval_findings)


def test_antipattern_sql_template_interpolation(tmp_path: Path) -> None:
    js_sql = (
        "const q = `SELECT * "
        + "FROM users WHERE id = ${userId}`;\n"
    )
    (tmp_path / "db.ts").write_text(js_sql, encoding="utf-8")
    (tmp_path / "repo.py").write_text(
        'cursor.execute(f"DELETE ' + 'FROM sessions WHERE user_id = {uid}")\n', encoding="utf-8"
    )

    result = scan_path(tmp_path)
    sql_findings = [f for f in result.findings if f.rule_id == "SQL_TEMPLATE_INTERPOLATION"]
    assert len(sql_findings) == 2
    assert all(f.severity == Severity.HIGH for f in sql_findings)


def test_antipattern_subprocess_shell_and_inner_html(tmp_path: Path) -> None:
    (tmp_path / "runner.py").write_text(
        "subprocess.run(cmd, " + "shell" + "=True)\n", encoding="utf-8"
    )
    (tmp_path / "view.tsx").write_text(
        "el." + "inner" + "HTML = userHtml;\n", encoding="utf-8"
    )

    result = scan_path(tmp_path)
    ids = {f.rule_id for f in result.findings}
    assert "SUBPROCESS_SHELL_TRUE" in ids
    assert "UNSAFE_HTML_INJECTION" in ids


def test_committed_env_and_db_files_are_p0_blockers(tmp_path: Path) -> None:
    _create_full_hygiene(tmp_path)
    (tmp_path / ".env").write_text("PORT=8000\n", encoding="utf-8")
    (tmp_path / "local.sqlite").write_bytes(b"SQLite format 3\x00dummy")

    result = scan_path(tmp_path)
    ids = {f.rule_id for f in result.findings}
    assert "COMMITTED_ENV_FILE" in ids
    assert "COMMITTED_DATABASE_FILE" in ids
    assert result.launch_score.status == LaunchStatus.BLOCKED
    assert len(result.launch_score.go_no_go_blockers) >= 2


def test_scanner_skips_untracked_vendor_and_build_dirs(tmp_path: Path) -> None:
    _create_full_hygiene(tmp_path)
    secret = "sk-" + "proj-" + "HiddenInsideNodeModules123456"
    for folder in ("node_modules/pkg", ".venv/lib", "dist", ".git/objects"):
        target = tmp_path / folder
        target.mkdir(parents=True, exist_ok=True)
        (target / "leak.js").write_text(f'const k = "{secret}";\n', encoding="utf-8")

    # Replace .git/objects with a minimal non-git folder or test plain dir without .git:
    import shutil

    shutil.rmtree(tmp_path / ".git")
    result = scan_path(tmp_path)
    assert result.findings == ()
    assert result.launch_score.score == 100
    assert result.launch_score.status == LaunchStatus.READY


def test_scanner_detects_tracked_bloat_and_respects_gitignore(tmp_path: Path) -> None:
    _create_full_hygiene(tmp_path)
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Tester"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    # Create gitignored local .env & untracked dist/ that should be skipped
    secret = "sk-" + "proj-" + "LocalIgnoredEnvSecret12345678"
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={secret}\n", encoding="utf-8")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "app.js").write_text("console.log('built');\n", encoding="utf-8")

    # Force-track node_modules/ and .venv/ to simulate committed bloat
    (tmp_path / "node_modules" / "demo").mkdir(parents=True)
    (tmp_path / "node_modules" / "demo" / "index.js").write_text("module.exports = 1;\n")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")

    subprocess.run(
        ["git", "add", "README.md", ".gitignore"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "add", "-f", "node_modules/demo/index.js", ".venv/pyvenv.cfg"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    result = scan_path(tmp_path)
    ids = {f.rule_id for f in result.findings}
    assert "COMMITTED_NODE_MODULES" in ids
    assert "COMMITTED_VENV" in ids
    assert "COMMITTED_ENV_FILE" not in ids
    assert "COMMITTED_BUILD_ARTIFACTS" not in ids
    assert result.launch_score.status == LaunchStatus.BLOCKED


def test_launch_hygiene_scoring_statuses(tmp_path: Path) -> None:
    # Empty directory -> missing all 6 hygiene checks (25 pts) => 75 => NEEDS_HARDENING
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    empty_result = scan_path(empty_dir)
    assert empty_result.launch_score.hygiene_score == 0
    assert empty_result.launch_score.score == 75
    assert empty_result.launch_score.status == LaunchStatus.NEEDS_HARDENING

    # Full hygiene + 1 HIGH anti-pattern => 85 => NEEDS_HARDENING
    hardening_dir = tmp_path / "harden"
    hardening_dir.mkdir()
    _create_full_hygiene(hardening_dir)
    (hardening_dir / "app.py").write_text(
        'requests.get("https://example.com", ' + "verify" + "=False)\n", encoding="utf-8"
    )
    harden_result = scan_path(hardening_dir)
    assert harden_result.launch_score.score == 85
    assert harden_result.launch_score.status == LaunchStatus.NEEDS_HARDENING

    # Full hygiene + 1 P0 secret => 70 => BLOCKED with blocker listed
    blocked_dir = tmp_path / "blocked"
    blocked_dir.mkdir()
    _create_full_hygiene(blocked_dir)
    fake_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    (blocked_dir / "leak.py").write_text(f'TOKEN = "{fake_tok}"\n', encoding="utf-8")
    blocked_result = scan_path(blocked_dir)
    assert blocked_result.launch_score.score == 70
    assert blocked_result.launch_score.status == LaunchStatus.BLOCKED
    assert len(blocked_result.launch_score.go_no_go_blockers) == 1


def test_reporters_json_markdown_text_schema(tmp_path: Path) -> None:
    _create_full_hygiene(tmp_path)
    (tmp_path / "api.ts").write_text(
        'app.use(cors({ ori' + 'gin: "*" }));\n', encoding="utf-8"
    )
    result = scan_path(tmp_path)

    parsed = json.loads(format_json(result))
    assert parsed["tool"] == "stackpilot-audit"
    assert parsed["version"] == __version__
    assert parsed["score"] == 93
    assert parsed["status"] == "READY"
    assert parsed["summary"]["by_severity"]["MEDIUM"] == 1
    assert len(parsed["findings"]) == 1

    md = format_markdown(result)
    assert "# StackPilot Audit Report" in md
    assert "## Launch Hygiene" in md
    assert "WILDCARD_CORS" in md

    txt = format_text(result)
    assert "StackPilot Audit v0.2.0" in txt
    assert "WILDCARD_CORS" in txt


def test_cli_version_and_missing_path(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "0.2.0" in captured.out

    rc = main(["scan", "does-not-exist-xyz-123"])
    assert rc == 2


def test_cli_exit_codes_and_fail_on_thresholds(tmp_path: Path) -> None:
    _create_full_hygiene(tmp_path)
    (tmp_path / "cors.ts").write_text(
        'app.use(cors({ ori' + 'gin: "*" }));\n', encoding="utf-8"
    )

    # Only MEDIUM finding exists
    assert main(["scan", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "P0"]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "HIGH"]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "MEDIUM"]) == 1

    # Add P0 finding
    fake_xai = "xai-" + "AbCdEfGhIjKlMnOpQrStUvWxYz999999"
    (tmp_path / "leak.py").write_text(f'XAI_KEY = "{fake_xai}"\n', encoding="utf-8")
    assert main(["scan", str(tmp_path), "--fail-on", "P0"]) == 1
    assert main(["scan", str(tmp_path)]) == 0


def test_cli_writes_out_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _create_full_hygiene(repo)

    json_out = tmp_path / "reports" / "audit.json"
    md_out = tmp_path / "reports" / "audit.md"

    assert main(["scan", str(repo), "--format", "json", "--out", str(json_out)]) == 0
    assert main(["scan", str(repo), "--format", "markdown", "--out", str(md_out)]) == 0

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["score"] == 100
    assert data["status"] == "READY"
    assert "# StackPilot Audit Report" in md_out.read_text(encoding="utf-8")


def test_self_audit_repository_is_ready() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    result = scan_path(repo_root)
    assert result.files_scanned > 0
    assert result.findings == ()
    assert result.launch_score.status == LaunchStatus.READY
    assert result.launch_score.score >= 95
