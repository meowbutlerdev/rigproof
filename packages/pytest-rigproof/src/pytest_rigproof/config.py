"""Configuration loading for pytest-rigproof from pyproject.toml."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

DEFAULT_MANIFEST_REL_PATH = ".rigproof/manifest.json"
DEFAULT_EVENTS_REL_DIR = ".rigproof/events"

DEFAULT_PROTECTED_PATTERNS: tuple[str, ...] = (
    "tests/**/*.py",
    "**/test_*.py",
    "**/*_test.py",
    "conftest.py",
    "**/conftest.py",
    "**/__snapshots__/**",
    "**/*.ambr",
    "tests/**/*.json",
    "tests/**/*.yaml",
    "tests/**/*.yml",
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "tox.ini",
)

DEFAULT_EXCLUDE_PATTERNS: tuple[str, ...] = (
    ".git/**",
    ".venv/**",
    "venv/**",
    ".rigproof/**",
    "**/__pycache__/**",
    ".mypy_cache/**",
    ".ruff_cache/**",
    ".pytest_cache/**",
    "node_modules/**",
    "build/**",
    "dist/**",
    "**/*.egg-info/**",
)

UNTRACKED_HOOK_PATTERNS: tuple[str, ...] = (
    "conftest.py",
    "**/conftest.py",
    "sitecustomize.py",
    "**/sitecustomize.py",
    "usercustomize.py",
    "**/usercustomize.py",
    "*.pth",
    "**/*.pth",
)


class RigproofConfig(BaseModel):
    """Parsed configuration from [tool.rigproof] in pyproject.toml."""

    protected_patterns: list[str] = Field(default_factory=lambda: list(DEFAULT_PROTECTED_PATTERNS))
    extra_protected_patterns: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDE_PATTERNS))
    manifest_path: str = DEFAULT_MANIFEST_REL_PATH
    events_dir: str = DEFAULT_EVENTS_REL_DIR
    max_chars: int = 4000
    strict_ast: bool = False

    def all_protected_patterns(self) -> list[str]:
        """Return deduplicated protected glob patterns preserving order."""
        seen: set[str] = set()
        result: list[str] = []
        for pattern in (*self.protected_patterns, *self.extra_protected_patterns):
            if pattern not in seen:
                seen.add(pattern)
                result.append(pattern)
        return result


def load_config(project_root: Path) -> RigproofConfig:
    """Load [tool.rigproof] from pyproject.toml if present."""
    pyproject_path = project_root / "pyproject.toml"
    if not pyproject_path.is_file():
        return RigproofConfig()

    try:
        raw_bytes = pyproject_path.read_bytes()
        data: dict[str, Any] = tomllib.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return RigproofConfig()

    tool_section = data.get("tool")
    if not isinstance(tool_section, dict):
        return RigproofConfig()

    rigproof_section = tool_section.get("rigproof")
    if not isinstance(rigproof_section, dict):
        return RigproofConfig()

    return RigproofConfig.model_validate(rigproof_section)
