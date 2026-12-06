"""Allow running StackPilot Audit via `python -m stackpilot_audit`."""

from __future__ import annotations

from stackpilot_audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
