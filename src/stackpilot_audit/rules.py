"""Detection rules, severity taxonomy, and secret redaction for StackPilot Audit."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class Severity(StrEnum):
    """Finding severity ordered from release blocker to informational."""

    P0 = "P0"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Numeric rank used for sorting and --fail-on threshold checks."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.P0: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


class Category(StrEnum):
    """High-level category for audit findings."""

    SECRET = "secret"
    SECURITY = "security"
    HYGIENE = "hygiene"


@dataclass(frozen=True, slots=True)
class Finding:
    """Single security, secret, or repository hygiene finding."""

    rule_id: str
    category: Category
    severity: Severity
    file: str
    line: int | None
    message: str
    match_redacted: str
    snippet: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-safe dictionary with redacted content."""
        return {
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "match_redacted": self.match_redacted,
            "snippet": self.snippet,
            "remediation": self.remediation,
        }


@dataclass(frozen=True, slots=True)
class SecretRule:
    """Regex-based rule for identifying hardcoded secrets and credentials."""

    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str
    capture_group: int = 0
    ignore_placeholders: bool = False


@dataclass(frozen=True, slots=True)
class AntiPatternRule:
    """Regex-based rule for security anti-patterns in source or config files."""

    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str
    extensions: frozenset[str] | None = None
    skip_comment_lines: bool = True


IGNORED_LOCKFILES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "uv.lock",
        "cargo.lock",
        "gemfile.lock",
        "composer.lock",
        "pipfile.lock",
        "go.sum",
        "flake.lock",
        "npm-shrinkwrap.json",
    }
)

IGNORED_ENV_TEMPLATES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.template",
        ".env.sample",
        ".env.dist",
        ".env.defaults",
        ".env.schema",
    }
)

CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".rb",
        ".php",
        ".go",
        ".java",
        ".cs",
        ".sh",
        ".bash",
        ".zsh",
    }
)

CONFIG_AND_CODE_EXTENSIONS: frozenset[str] = CODE_EXTENSIONS | frozenset(
    {
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
    }
)

JS_TS_EXTENSIONS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
PYTHON_EXTENSIONS: frozenset[str] = frozenset({".py"})

DATABASE_FILE_EXTENSIONS: frozenset[str] = frozenset({".db", ".sqlite", ".sqlite3"})
PRIVATE_KEY_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
)

_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\{\{[^}]+\}\}$"),
    re.compile(r"^<[^<>]+>$"),
    re.compile(r"^[*xX._-]{4,}$"),
    re.compile(
        r"^(?:changeme|change[-_]?me|replace[-_]?me|your[-_].*|example[-_]?.*|"
        r"placeholder|redacted|dummy[-_]?.*|test[-_]?only|todo|none|null|undefined)$",
        re.IGNORECASE,
    ),
)

_DB_PLACEHOLDER_PASSWORDS: frozenset[str] = frozenset(
    {
        "password",
        "pass",
        "changeme",
        "your_password",
        "password_here",
        "placeholder",
        "redacted",
        "***",
        "example",
    }
)


def is_ignored_file(path: Path) -> bool:
    """Return True for template env files and dependency lockfiles that should be skipped."""
    name_lower = path.name.lower()
    return name_lower in IGNORED_LOCKFILES or name_lower in IGNORED_ENV_TEMPLATES


def is_env_secret_file(path: Path) -> bool:
    """Return True if path is a concrete .env file rather than an example/template."""
    name_lower = path.name.lower()
    if name_lower in IGNORED_ENV_TEMPLATES:
        return False
    return name_lower == ".env" or name_lower.startswith(".env.")


def is_placeholder_value(value: str) -> bool:
    """Return True when a captured literal is clearly a template placeholder or var reference."""
    cleaned = value.strip()
    if not cleaned:
        return True
    if cleaned.startswith(("${", "{{", "<", "$")):
        return True
    if cleaned.startswith("{") and cleaned.endswith("}"):
        return True
    if cleaned.lower().startswith(("settings.", "config.", "env.", "os.", "process.")):
        return True
    if len(set(cleaned)) == 1:
        return True
    return any(pat.match(cleaned) for pat in _PLACEHOLDER_PATTERNS)


def redact_secret(secret: str) -> str:
    """Redact a matched secret so raw credentials never appear in reports."""
    cleaned = secret.strip()
    if not cleaned:
        return "***"

    # Mask passwords embedded in connection strings while keeping scheme/host context.
    if "://" in cleaned and "@" in cleaned:
        try:
            parsed = urlsplit(cleaned)
            if parsed.password is not None:
                user = parsed.username or ""
                host = parsed.hostname or ""
                port = f":{parsed.port}" if parsed.port else ""
                netloc = f"{user}:***@{host}{port}" if user else f"***@{host}{port}"
                path = parsed.path or ""
                return f"{parsed.scheme}://{netloc}{path}"
        except ValueError:
            pass

    if len(cleaned) <= 6:
        return "*" * len(cleaned)
    if len(cleaned) <= 14:
        return f"{cleaned[:2]}***{cleaned[-2:]}"
    return f"{cleaned[:4]}***{cleaned[-4:]}"


def redact_line_snippet(line: str, start: int, end: int, secret_text: str) -> str:
    """Replace the secret span in a source line with its redacted form and trim length."""
    redacted = redact_secret(secret_text)
    masked_line = f"{line[:start]}{redacted}{line[end:]}".strip()
    if len(masked_line) <= 160:
        return masked_line

    # Keep context centered around the redacted marker for minified/long lines.
    marker_pos = masked_line.find(redacted)
    if marker_pos == -1:
        return f"{masked_line[:157]}..."
    left = max(0, marker_pos - 60)
    right = min(len(masked_line), marker_pos + len(redacted) + 60)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(masked_line) else ""
    return f"{prefix}{masked_line[left:right]}{suffix}"


def _build_secret_rules() -> tuple[SecretRule, ...]:
    """Construct the built-in secret detection rules (15+ patterns)."""
    pem_prefix = "-" * 5
    return (
        SecretRule(
            rule_id="OPENAI_API_KEY",
            severity=Severity.P0,
            pattern=re.compile(
                r"\b(?:"
                r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}"
                r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"
                r"|sk-[A-Za-z0-9]{40,}"
                r")\b"
            ),
            message="Hardcoded OpenAI API key detected.",
            remediation="Revoke the key in OpenAI settings and load it via environment variables.",
        ),
        SecretRule(
            rule_id="ANTHROPIC_API_KEY",
            severity=Severity.P0,
            pattern=re.compile(r"\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{20,}\b"),
            message="Hardcoded Anthropic API key detected.",
            remediation="Rotate the key in Anthropic Console and inject it at runtime.",
        ),
        SecretRule(
            rule_id="AWS_ACCESS_KEY_ID",
            severity=Severity.P0,
            pattern=re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
            message="AWS access key ID detected.",
            remediation="Deactivate the IAM access key and use IAM roles or OIDC federation.",
        ),
        SecretRule(
            rule_id="AWS_SECRET_ACCESS_KEY",
            severity=Severity.P0,
            pattern=re.compile(
                r"""(?i)\baws_secret_access_key\b\s*(?::\s*["']([A-Za-z0-9/+=]{40})["']|=\s*["']?([A-Za-z0-9/+=]{40})["']?)"""
            ),
            capture_group=0,
            ignore_placeholders=True,
            message="Hardcoded AWS secret access key detected.",
            remediation="Rotate the IAM secret key and store credentials in AWS Secrets Manager.",
        ),
        SecretRule(
            rule_id="GITHUB_TOKEN",
            severity=Severity.P0,
            pattern=re.compile(
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
            ),
            message="GitHub personal access or OAuth token detected.",
            remediation="Revoke the token in GitHub Developer Settings and use short-lived tokens.",
        ),
        SecretRule(
            rule_id="STRIPE_SECRET_KEY",
            severity=Severity.P0,
            pattern=re.compile(r"\b(?:(?:sk|rk)_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{24,})\b"),
            message="Stripe live secret, restricted, or webhook signing key detected.",
            remediation="Roll the key in the Stripe Dashboard and move it to server secrets.",
        ),
        SecretRule(
            rule_id="STRIPE_PUBLISHABLE_KEY",
            severity=Severity.MEDIUM,
            pattern=re.compile(r"\bpk_live_[0-9A-Za-z]{16,}\b"),
            message="Hardcoded Stripe live publishable key detected.",
            remediation="Inject pk_live keys from deployment config rather than committing them.",
        ),
        SecretRule(
            rule_id="PRIVATE_KEY_PEM",
            severity=Severity.P0,
            pattern=re.compile(
                rf"{pem_prefix}BEGIN "
                rf"(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY{pem_prefix}"
            ),
            message="PEM-encoded private key header detected.",
            remediation="Remove private keys from source control and mount them from a KMS/vault.",
        ),
        SecretRule(
            rule_id="JWT_TOKEN",
            severity=Severity.HIGH,
            pattern=re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
            ),
            message="Hardcoded JSON Web Token (JWT) detected.",
            remediation="Avoid committing bearer JWTs; mint tokens dynamically during execution.",
        ),
        SecretRule(
            rule_id="DATABASE_URL_WITH_PASSWORD",
            severity=Severity.P0,
            pattern=re.compile(
                r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|amqp)"
                r"""://[^/\s:@"'`]+:([^@\s"'`]+)@[^/\s"'`]+"""
            ),
            capture_group=0,
            ignore_placeholders=True,
            message="Database connection string with embedded password detected.",
            remediation="Rotate DB credentials and reference DATABASE_URL from a secret store.",
        ),
        SecretRule(
            rule_id="POLAR_ACCESS_TOKEN",
            severity=Severity.P0,
            pattern=re.compile(r"\bpolar_(?:oat|at|sk)_[A-Za-z0-9_-]{16,}\b"),
            message="Polar API/organization access token detected.",
            remediation=(
                "Revoke the Polar token and inject it through server environment variables."
            ),
        ),
        SecretRule(
            rule_id="SUPABASE_TOKEN",
            severity=Severity.P0,
            pattern=re.compile(
                r"\bsbp_[0-9a-fA-F]{32,}\b|\bsb_secret_[A-Za-z0-9_-]{20,}\b"
            ),
            message="Supabase personal or service secret token detected.",
            remediation="Rotate the Supabase token and store it only in server-side secrets.",
        ),
        SecretRule(
            rule_id="RESEND_API_KEY",
            severity=Severity.P0,
            pattern=re.compile(
                r"\bre_[A-Za-z0-9]{6,}_[A-Za-z0-9]{16,}\b|\bre_[A-Za-z0-9]{24,}\b"
            ),
            message="Resend email API key detected.",
            remediation="Revoke the Resend API key and move it to runtime environment config.",
        ),
        SecretRule(
            rule_id="XAI_API_KEY",
            severity=Severity.P0,
            pattern=re.compile(r"\bxai-[A-Za-z0-9_-]{24,}\b"),
            message="xAI API key detected.",
            remediation="Revoke the xAI key and configure it via deployment secrets.",
        ),
        SecretRule(
            rule_id="HARDCODED_SECRET_LITERAL",
            severity=Severity.P0,
            pattern=re.compile(
                r"""(?i)\b(?:SECRET_KEY|NEXTAUTH_SECRET|AUTH_SECRET|JWT_SECRET|"""
                r"""SESSION_SECRET|SIGNING_SECRET|APP_SECRET|ENCRYPTION_KEY)\b"""
                r"""(?:"""
                r"""\s*[:=]\s*["']([A-Za-z0-9+/=._!@#$%^&*-]{10,})["']"""
                r"""|=([A-Za-z0-9+/=._!@#$%^&*-]{10,})(?:\s|$)"""
                r""")"""
            ),
            capture_group=0,
            ignore_placeholders=True,
            message="Hardcoded application secret literal detected.",
            remediation="Generate a cryptographically random secret and supply it via env vars.",
        ),
        SecretRule(
            rule_id="WALLET_PRIVATE_KEY",
            severity=Severity.P0,
            pattern=re.compile(
                r"""(?i)\b(?:WALLET_PRIVATE_KEY|SOLANA_PRIVATE_KEY|ETH_PRIVATE_KEY|"""
                r"""DEPLOYER_PRIVATE_KEY|SIGNER_PRIVATE_KEY|MNEMONIC|SEED_PHRASE)\b"""
                r"""(?:"""
                r"""\s*[:=]\s*["']([^"'\s]{16,}|(?:\w+\s+){11,23}\w+)["']"""
                r"""|=([^\s"'#]{16,})(?:\s|$)"""
                r""")"""
            ),
            capture_group=0,
            ignore_placeholders=True,
            message="Hardcoded blockchain wallet private key or seed phrase detected.",
            remediation=(
                "Rotate keys immediately, drain compromised wallets, "
                "and use a hardware/KMS signer."
            ),
        ),
        SecretRule(
            rule_id="SLACK_TOKEN",
            severity=Severity.P0,
            pattern=re.compile(r"\bxox[bpars]-[0-9]{10,}-[0-9A-Za-z-]{16,}\b"),
            message="Slack bot/app/user token detected.",
            remediation="Revoke the Slack token in Slack App configuration and store it securely.",
        ),
        SecretRule(
            rule_id="GOOGLE_API_KEY",
            severity=Severity.HIGH,
            pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
            message="Google Cloud / Firebase API key detected.",
            remediation="Restrict the API key by domain/IP/API scope or move it to runtime config.",
        ),
        SecretRule(
            rule_id="NPM_TOKEN",
            severity=Severity.P0,
            pattern=re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
            message="npm registry automation/access token detected.",
            remediation="Revoke the npm token and use GitHub Actions OIDC trusted publishing.",
        ),
        SecretRule(
            rule_id="PYPI_TOKEN",
            severity=Severity.P0,
            pattern=re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b"),
            message="PyPI API token detected.",
            remediation="Revoke the PyPI token and switch to Trusted Publishers (OIDC).",
        ),
        SecretRule(
            rule_id="DISCORD_WEBHOOK",
            severity=Severity.HIGH,
            pattern=re.compile(
                r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{16,20}/[A-Za-z0-9_-]{40,}"
            ),
            message="Hardcoded Discord webhook URL detected.",
            remediation="Rotate the webhook URL and pass it via environment configuration.",
        ),
        SecretRule(
            rule_id="SLACK_WEBHOOK",
            severity=Severity.HIGH,
            pattern=re.compile(
                r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
            ),
            message="Hardcoded Slack incoming webhook URL detected.",
            remediation="Regenerate the Slack webhook URL and inject it via environment variables.",
        ),
        SecretRule(
            rule_id="TELEGRAM_BOT_TOKEN",
            severity=Severity.HIGH,
            pattern=re.compile(r"\b\d{8,11}:AA[A-Za-z0-9_-]{33}\b"),
            message="Telegram bot API token detected.",
            remediation="Revoke the token via @BotFather and load it from environment secrets.",
        ),
    )


def _build_antipattern_rules() -> tuple[AntiPatternRule, ...]:
    """Construct security and code hygiene anti-pattern rules."""
    return (
        AntiPatternRule(
            rule_id="WILDCARD_CORS",
            severity=Severity.MEDIUM,
            extensions=CONFIG_AND_CODE_EXTENSIONS,
            pattern=re.compile(
                r"""(?i)(?:"""
                r"""\borigin\s*:\s*["']\*["']"""
                r"""|\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]"""
                r"""|\bALLOWED_ORIGINS\s*[:=]\s*\[\s*["']\*["']\s*\]"""
                r"""|\bAccess-Control-Allow-Origin["']?\s*[:,=]\s*["']\*["']"""
                r"""|\bCORS_ORIGIN\s*[:=]\s*["']?\*["']?(?:\s|$)"""
                r""")"""
            ),
            message="Wildcard CORS origin ('*') allows arbitrary third-party origins.",
            remediation="Restrict CORS origins to explicit trusted production domains.",
        ),
        AntiPatternRule(
            rule_id="WEAK_SECRET_FALLBACK",
            severity=Severity.HIGH,
            extensions=CODE_EXTENSIONS,
            pattern=re.compile(
                r"""(?i)(?:"""
                r"""\b(?:SECRET|TOKEN|KEY|PASSWORD|SALT|JWT|AUTH)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*["'][^"']+["']"""
                r"""|(?:\|\||\?\?|\bor)\s+["'](?:dev[-_]?secret|secret|changeme|default[-_]?secret|fallback[-_]?secret|insecure[-_]?secret|test[-_]?secret|local[-_]?secret)["']"""
                r"""|\bos\.(?:getenv|environ\.get)\(\s*["'][A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD|JWT|AUTH)[A-Z0-9_]*["']\s*,\s*["'][^"']+["']\s*\)"""
                r""")"""
            ),
            message="Hardcoded fallback value for secret or credential environment variable.",
            remediation=(
                "Fail fast on missing secrets in production instead of falling back to defaults."
            ),
        ),
        AntiPatternRule(
            rule_id="TLS_VERIFICATION_DISABLED",
            severity=Severity.HIGH,
            extensions=CONFIG_AND_CODE_EXTENSIONS,
            skip_comment_lines=False,
            pattern=re.compile(
                r"(?:"
                r"""NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?"""
                r"""|\brejectUnauthorized\s*:\s*false\b"""
                r"""|\bverify\s*=\s*False\b"""
                r"""|\bssl\._create_unverified_context\b"""
                r"""|\bInsecureSkipVerify\s*:\s*true\b"""
                r")"
            ),
            message=(
                "TLS certificate verification is disabled, exposing connections to MITM attacks."
            ),
            remediation="Remove TLS verification overrides and configure proper CA certificates.",
        ),
        AntiPatternRule(
            rule_id="UNSAFE_DYNAMIC_EVAL",
            severity=Severity.HIGH,
            extensions=CODE_EXTENSIONS,
            pattern=re.compile(r"(?<![.\w])eval\s*\(|\bnew\s+Function\s*\("),
            message="Dynamic code evaluation (eval / new Function) increases injection risk.",
            remediation=(
                "Replace dynamic evaluation with safe parsers "
                "(e.g., json.loads / ast.literal_eval)."
            ),
        ),
        AntiPatternRule(
            rule_id="SQL_TEMPLATE_INTERPOLATION",
            severity=Severity.HIGH,
            extensions=CODE_EXTENSIONS,
            pattern=re.compile(
                r"""(?i)(?:"""
                r"""`(?=[^`\n]*\$\{[^}\n]+\})[^`\n]*\b(?:SELECT\b[^`\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`\n]*`"""
                r"""|\bf["'](?=[^"'\n]*\{[^}\n]+\})[^"'\n]*\b(?:SELECT\b[^"'\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"'\n]*["']"""
                r"""|["'][^"'\n]*\b(?:SELECT\b[^"'\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"'\n]*(?:%s|\{\})[^"'\n]*["']\s*(?:%|\.format\s*\()"""
                r""")"""
            ),
            message=(
                "SQL statement appears to use string interpolation "
                "instead of parameterized bindings."
            ),
            remediation="Use prepared statements or parameterized query placeholders.",
        ),
        AntiPatternRule(
            rule_id="SUBPROCESS_SHELL_TRUE",
            severity=Severity.MEDIUM,
            extensions=PYTHON_EXTENSIONS,
            pattern=re.compile(
                r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\([^\n]*\bshell\s*=\s*True\b"
            ),
            message="subprocess invocation uses shell=True, risking command injection.",
            remediation="Pass an argument list with shell=False.",
        ),
        AntiPatternRule(
            rule_id="UNSAFE_HTML_INJECTION",
            severity=Severity.MEDIUM,
            extensions=JS_TS_EXTENSIONS,
            pattern=re.compile(r"\.innerHTML\s*=|\bdangerouslySetInnerHTML\b"),
            message="Direct HTML injection sink (innerHTML / dangerouslySetInnerHTML) detected.",
            remediation=(
                "Use textContent or sanitize HTML strictly with DOMPurify before rendering."
            ),
        ),
    )


SECRET_RULES: tuple[SecretRule, ...] = _build_secret_rules()
ANTIPATTERN_RULES: tuple[AntiPatternRule, ...] = _build_antipattern_rules()


def _should_skip_db_placeholder(full_match: str) -> bool:
    """Skip DB URL matches whose password component is clearly an example placeholder."""
    if "://" not in full_match or "@" not in full_match:
        return False
    try:
        parsed = urlsplit(full_match)
    except ValueError:
        return False
    password = parsed.password
    if password is None:
        return True
    if is_placeholder_value(password):
        return True
    return password.lower() in _DB_PLACEHOLDER_PASSWORDS


def scan_lines(
    rel_path: str,
    lines: Iterable[str],
    extension: str,
) -> list[Finding]:
    """Scan lines of a single text file against all secret and anti-pattern rules."""
    findings: list[Finding] = []
    ext = extension.lower()

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        if not line or len(line) > 8000:
            continue

        stripped = line.lstrip()
        is_comment = stripped.startswith(("#", "//", "/*", "*"))

        for rule in SECRET_RULES:
            for match in rule.pattern.finditer(line):
                secret_text = ""
                span_start, span_end = match.span(0)
                if (
                    rule.capture_group > 0
                    and match.lastindex
                    and rule.capture_group <= match.lastindex
                ):
                    secret_text = match.group(rule.capture_group) or ""
                    span_start, span_end = match.span(rule.capture_group)
                elif match.lastindex:
                    # Prefer the first non-empty captured group across alternations.
                    for idx in range(1, match.lastindex + 1):
                        grp = match.group(idx)
                        if grp:
                            secret_text = grp
                            span_start, span_end = match.span(idx)
                            break
                if not secret_text:
                    secret_text = match.group(0)
                    span_start, span_end = match.span(0)

                if not secret_text:
                    continue

                if rule.rule_id == "DATABASE_URL_WITH_PASSWORD":
                    secret_text = match.group(0)
                    span_start, span_end = match.span(0)
                    if _should_skip_db_placeholder(secret_text):
                        continue
                if rule.ignore_placeholders and is_placeholder_value(secret_text):
                    continue

                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=Category.SECRET,
                        severity=rule.severity,
                        file=rel_path,
                        line=line_no,
                        message=rule.message,
                        match_redacted=redact_secret(secret_text),
                        snippet=redact_line_snippet(line, span_start, span_end, secret_text),
                        remediation=rule.remediation,
                    )
                )

        for ap_rule in ANTIPATTERN_RULES:
            if ap_rule.extensions is not None and ext not in ap_rule.extensions:
                continue
            if ap_rule.skip_comment_lines and is_comment:
                continue

            match = ap_rule.pattern.search(line)
            if match is None:
                continue

            # Ensure any embedded literal in weak fallback rules isn't echoed raw if long.
            snippet = line.strip()
            if len(snippet) > 160:
                snippet = f"{snippet[:157]}..."

            findings.append(
                Finding(
                    rule_id=ap_rule.rule_id,
                    category=Category.SECURITY,
                    severity=ap_rule.severity,
                    file=rel_path,
                    line=line_no,
                    message=ap_rule.message,
                    match_redacted=ap_rule.rule_id,
                    snippet=snippet,
                    remediation=ap_rule.remediation,
                )
            )

    return findings


def check_file_hygiene(rel_path: str, path: Path) -> Finding | None:
    """Inspect file name/extension for sensitive or dangerous committed artifacts."""
    if is_env_secret_file(path):
        return Finding(
            rule_id="COMMITTED_ENV_FILE",
            category=Category.HYGIENE,
            severity=Severity.P0,
            file=rel_path,
            line=None,
            message=f"Sensitive environment file '{path.name}' should not be committed.",
            match_redacted=path.name,
            snippet="",
            remediation=(
                "Add .env* (except .env.example/.env.template) to .gitignore and untrack it."
            ),
        )

    suffix = path.suffix.lower()
    if suffix in DATABASE_FILE_EXTENSIONS:
        return Finding(
            rule_id="COMMITTED_DATABASE_FILE",
            category=Category.HYGIENE,
            severity=Severity.P0,
            file=rel_path,
            line=None,
            message=f"Local database file '{path.name}' is exposed in repository.",
            match_redacted=path.name,
            snippet="",
            remediation=(
                "Add *.db/*.sqlite/*.sqlite3 to .gitignore and remove it from git tracking."
            ),
        )

    if suffix in PRIVATE_KEY_FILE_EXTENSIONS:
        return Finding(
            rule_id="COMMITTED_PRIVATE_KEY_FILE",
            category=Category.HYGIENE,
            severity=Severity.P0,
            file=rel_path,
            line=None,
            message=f"Key/certificate artifact '{path.name}' found in repository.",
            match_redacted=path.name,
            snippet="",
            remediation=(
                "Remove key files from source control and provision certificates via secrets."
            ),
        )

    return None
