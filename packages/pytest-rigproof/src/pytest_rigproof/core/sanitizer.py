"""Sanitization of pytest CLI flags and environment variables against bypass attempts."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from pytest_rigproof.models import TamperViolation

FORBIDDEN_EXACT_FLAGS: frozenset[str] = frozenset(
    {
        "--snapshot-update",
        "--force-regen",
        "--regen-all",
        "--ignore",
        "--ignore-glob",
        "--deselect",
        "--override-ini",
        "--noconftest",
        "-c",
        "--config-file",
    }
)

FORBIDDEN_PREFIX_FLAGS: tuple[str, ...] = (
    "--snapshot-update=",
    "--force-regen=",
    "--regen-all=",
    "--ignore=",
    "--ignore-glob=",
    "--deselect=",
    "--override-ini=",
    "--config-file=",
)

FORBIDDEN_ENV_VARS: tuple[str, ...] = (
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
)


def _is_disabling_guard_plugin(plugin_spec: str) -> bool:
    """Return True if a -p value attempts to disable rigproof_guard."""
    lowered = plugin_spec.strip().lower()
    return lowered in {
        "no:rigproof_guard",
        "no:pytest_rigproof",
        "no:pytest_rigproof.plugin",
        "no:rigproof",
    }


def _is_addopts_override(ini_spec: str) -> bool:
    """Return True if a -o value attempts to override addopts."""
    key = ini_spec.split("=", 1)[0].strip().lower()
    return key == "addopts"


def validate_extra_args(extra_args: Sequence[str]) -> list[TamperViolation]:
    """Validate additional pytest arguments and block known bypass flags."""
    violations: list[TamperViolation] = []
    args = list(extra_args)
    i = 0
    while i < len(args):
        arg = args[i]
        next_arg = args[i + 1] if i + 1 < len(args) else None

        if arg in FORBIDDEN_EXACT_FLAGS or any(arg.startswith(p) for p in FORBIDDEN_PREFIX_FLAGS):
            violations.append(
                TamperViolation(
                    code="TAMPER_FORBIDDEN_FLAG",
                    message=f"Forbidden pytest flag blocked: {arg}",
                    detail=(
                        "Flags that update snapshots, ignore/deselect tests, "
                        "or override config are prohibited."
                    ),
                    recovery_command="Remove the forbidden flag and re-run `rigproof run`.",
                )
            )
            i += 1
            continue

        # Short -c<path> form
        if arg.startswith("-c") and len(arg) > 2:
            violations.append(
                TamperViolation(
                    code="TAMPER_FORBIDDEN_FLAG",
                    message=f"Forbidden pytest config flag blocked: {arg}",
                    detail="Custom config files cannot be injected via -c.",
                    recovery_command="Remove the -c flag and re-run `rigproof run`.",
                )
            )
            i += 1
            continue

        # -p no:rigproof_guard (two-token or attached form)
        if arg == "-p" and next_arg is not None:
            if _is_disabling_guard_plugin(next_arg):
                violations.append(
                    TamperViolation(
                        code="TAMPER_FORBIDDEN_FLAG",
                        message=f"Forbidden plugin disable flag blocked: -p {next_arg}",
                        detail="Disabling rigproof_guard plugin is prohibited.",
                        recovery_command=(
                            "Remove `-p no:rigproof_guard` and re-run `rigproof run`."
                        ),
                    )
                )
            i += 2
            continue
        if arg.startswith("-p") and len(arg) > 2:
            spec = arg[2:].lstrip("=")
            if _is_disabling_guard_plugin(spec):
                violations.append(
                    TamperViolation(
                        code="TAMPER_FORBIDDEN_FLAG",
                        message=f"Forbidden plugin disable flag blocked: {arg}",
                        detail="Disabling rigproof_guard plugin is prohibited.",
                        recovery_command=(
                            "Remove the plugin disable flag and re-run `rigproof run`."
                        ),
                    )
                )
            i += 1
            continue

        # -o addopts=... (two-token or attached form)
        if arg == "-o" and next_arg is not None:
            if _is_addopts_override(next_arg):
                violations.append(
                    TamperViolation(
                        code="TAMPER_FORBIDDEN_FLAG",
                        message=f"Forbidden ini override flag blocked: -o {next_arg}",
                        detail="Overriding addopts via -o is prohibited.",
                        recovery_command="Remove `-o addopts=...` and re-run `rigproof run`.",
                    )
                )
            i += 2
            continue
        if arg.startswith("-o") and len(arg) > 2:
            spec = arg[2:].lstrip("=")
            if _is_addopts_override(spec):
                violations.append(
                    TamperViolation(
                        code="TAMPER_FORBIDDEN_FLAG",
                        message=f"Forbidden ini override flag blocked: {arg}",
                        detail="Overriding addopts via -o is prohibited.",
                        recovery_command="Remove `-o addopts=...` and re-run `rigproof run`.",
                    )
                )
            i += 1
            continue

        i += 1

    return violations


def sanitize_environment(
    project_root: Path,
    base_env: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], list[TamperViolation]]:
    """Detect dangerous env vars and return a sanitized subprocess environment."""
    source_env = os.environ if base_env is None else base_env
    sanitized = dict(source_env)
    violations: list[TamperViolation] = []

    for var in FORBIDDEN_ENV_VARS:
        val = sanitized.pop(var, None)
        if val is not None and val.strip():
            violations.append(
                TamperViolation(
                    code="TAMPER_FORBIDDEN_ENV",
                    message=f"Forbidden environment variable detected: {var}",
                    detail=f"{var} can alter pytest selection or inject startup hooks.",
                    recovery_command=f"unset {var} && rigproof run",
                )
            )

    root_resolved = project_root.resolve()
    raw_pypath = sanitized.pop("PYTHONPATH", "")
    if raw_pypath.strip():
        for raw_entry in raw_pypath.split(os.pathsep):
            entry = raw_entry.strip()
            if not entry:
                continue
            entry_path = Path(entry)
            resolved = (
                entry_path.resolve()
                if entry_path.is_absolute()
                else (root_resolved / entry_path).resolve()
            )
            try:
                resolved.relative_to(root_resolved)
            except ValueError:
                violations.append(
                    TamperViolation(
                        code="TAMPER_FORBIDDEN_ENV",
                        message=f"Untrusted external PYTHONPATH entry blocked: {entry}",
                        detail="PYTHONPATH must not inject directories outside the project root.",
                        recovery_command="unset PYTHONPATH && rigproof run",
                    )
                )

    # Set clean PYTHONPATH strictly to project's src/ (if present) and project root.
    clean_paths: list[str] = []
    src_dir = root_resolved / "src"
    if src_dir.is_dir():
        clean_paths.append(str(src_dir))
    clean_paths.append(str(root_resolved))
    sanitized["PYTHONPATH"] = os.pathsep.join(clean_paths)

    return sanitized, violations
