"""Folder locations, so that no module depends on the current directory."""

from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
REPO_ROOT = APP_DIR.parents[1]

RULES_DIR = APP_DIR / "rules"
FRONTEND_DIR = REPO_ROOT / "frontend"
FIXTURES_DIR = REPO_ROOT / "fixtures"
