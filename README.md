# StackPilot Audit

**Zero-dependency repository secret scanner, security anti-pattern detector, and launch-readiness scorer for Python 3.11+.**

StackPilot Audit helps engineering teams catch leaked credentials, insecure defaults, and repository hygiene gaps locally or in CI before shipping to production or making a repository public.

## Features

- **Zero Runtime Dependencies**: Runs purely on the Python 3.11+ standard library.
- **20+ Secret Detection Rules (with Automatic Redaction)**:
  - AI & LLM providers: OpenAI (`sk-proj-*`, `sk-*`), Anthropic (`sk-ant-*`), xAI (`xai-*`)
  - Cloud & DevTools: AWS Access Key ID & Secret Key, GitHub PAT/OAuth, Google API keys, npm & PyPI tokens
  - Payments & SaaS: Stripe live/restricted/publishable/webhook keys, Polar, Supabase, Resend, Slack, Discord/Slack webhooks, Telegram bots
  - Infrastructure & Crypto: PEM private keys, JWTs, database URLs with embedded passwords, hardcoded `SECRET_KEY` / `NEXTAUTH_SECRET` / `WALLET_PRIVATE_KEY` literals
  - Sensitive matches are always redacted in CLI, JSON, and Markdown outputs.
- **Security & Repo Hygiene Anti-Patterns**:
  - Wildcard CORS (`*`)
  - Weak secret fallbacks (`|| "dev-secret"`, `os.getenv(..., "secret")`)
  - Disabled TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `rejectUnauthorized: false`)
  - Dynamic evaluation (`eval(...)`, `new Function(...)`)
  - SQL template interpolation (`SELECT ... ${...}`, `f"DELETE FROM ... {var}"`)
  - `subprocess(..., shell=True)` and unsafe HTML sinks (`innerHTML`, `dangerouslySetInnerHTML`)
  - Committed `.env*` files, `.db`/`.sqlite` databases, private key files, and Git-tracked `node_modules/` / `.venv/` / `dist/` bloat (while safely ignoring `.env.example`, `.env.template`, lockfiles, and untracked vendor directories).
- **0–100 Launch Readiness Score**:
  - Evaluates baseline launch hygiene (`README.md`, `LICENSE`, `SECURITY.md`, `.gitignore`, CI workflow, `.env.example`) minus severity penalties.
  - Produces `READY`, `NEEDS_HARDENING`, or `BLOCKED` status plus explicit **P0 Go/No-Go Blockers**.
- **Flexible Outputs & CI Gating**:
  - Terminal text, JSON, and Markdown formats (`--format text|json|markdown`), optional `--out FILE`, and severity exit gating (`--fail-on P0|HIGH|MEDIUM|LOW`).

## Installation

```bash
pip install stackpilot-audit
```

Or run directly in development with `uv`:

```bash
uv run stackpilot-audit scan .
```

## Quick Start

Scan the current repository:

```bash
stackpilot-audit scan .
```

Fail CI on `P0` blockers or `HIGH` severity findings:

```bash
stackpilot-audit scan . --fail-on P0
stackpilot-audit scan . --fail-on HIGH
```

Export reports to JSON or Markdown:

```bash
stackpilot-audit scan . --format json --out audit-report.json
stackpilot-audit scan . --format markdown --out AUDIT.md
```

Check version:

```bash
stackpilot-audit --version
```

## Library Usage

```python
from stackpilot_audit import format_json, scan_path

result = scan_path(".")
print(result.launch_score.score, result.launch_score.status)
print(format_json(result))
```

## Scoring Model

| Component | Impact |
| --- | --- |
| Baseline Hygiene (25 pts) | `README.md` (5), `.gitignore` (5), `LICENSE` (4), `SECURITY.md` (4), CI workflow (4), `.env.example` (3) |
| Severity Penalties | `P0` (-30), `HIGH` (-15), `MEDIUM` (-7), `LOW` (-2) |
| Status Thresholds | `BLOCKED` (any `P0` or score < 50), `NEEDS_HARDENING` (any `HIGH` or score < 80), `READY` (score >= 80 and no `P0`/`HIGH`) |

## Development

```bash
uv run --with pytest --with ruff ruff check src tests
uv run --with pytest --with ruff pytest -v
```

## License

[MIT](LICENSE)
