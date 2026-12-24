"""Workspace integrity verification: hashes, HMAC, and untracked hook files."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from pydantic import ValidationError

from pytest_rigproof.config import UNTRACKED_HOOK_PATTERNS, RigproofConfig, load_config
from pytest_rigproof.core.manifest import (
    ManifestNotFoundError,
    iter_workspace_files,
    load_manifest,
    match_glob,
    resolve_manifest_path,
    resolve_secret_key,
    sha256_file,
    verify_manifest_hmac,
)
from pytest_rigproof.models import Manifest, TamperViolation, VerificationResult


def _find_untracked_hooks(
    project_root: Path,
    sealed_paths: set[str],
    exclude_patterns: list[str],
) -> list[TamperViolation]:
    """Detect any conftest.py, sitecustomize.py, usercustomize.py, or *.pth not in manifest."""
    violations: list[TamperViolation] = []
    for rel_posix, _full_path in iter_workspace_files(project_root, exclude_patterns):
        if rel_posix in sealed_paths:
            continue
        if any(match_glob(rel_posix, pat) for pat in UNTRACKED_HOOK_PATTERNS):
            violations.append(
                TamperViolation(
                    code="TAMPER_UNTRACKED_HOOK",
                    message=f"Untracked hook file detected: {rel_posix}",
                    path=rel_posix,
                    detail=(
                        "Hook files (conftest.py, sitecustomize.py, usercustomize.py, *.pth) "
                        "not present in the sealed manifest can hijack pytest execution."
                    ),
                    recovery_command=f"rm -f {rel_posix}",
                )
            )
    return violations


def verify_sealed_files(
    project_root: Path,
    manifest: Manifest,
    *,
    post_run: bool = False,
) -> list[TamperViolation]:
    """Verify all sealed file hashes and scan for untracked hooks."""
    violations: list[TamperViolation] = []
    root = project_root.resolve()
    sealed_map = manifest.file_map()

    for rel_posix, entry in sealed_map.items():
        target = root / rel_posix
        if not target.exists() or not target.is_file():
            violations.append(
                TamperViolation(
                    code="TAMPER_RUNTIME_MUTATION" if post_run else "TAMPER_FILE_DELETED",
                    message=f"Sealed file missing or deleted: {rel_posix}",
                    path=rel_posix,
                    detail=f"Expected SHA-256 {entry.sha256[:16]}... ({entry.size} bytes).",
                    recovery_command=f"git checkout -- {rel_posix}",
                )
            )
            continue

        # Guard against symlinks escaping the workspace.
        try:
            target.resolve().relative_to(root)
        except ValueError:
            violations.append(
                TamperViolation(
                    code="TAMPER_FILE_MODIFIED",
                    message=f"Sealed path resolves outside workspace: {rel_posix}",
                    path=rel_posix,
                    detail="Symlink escape detected.",
                    recovery_command=f"git checkout -- {rel_posix}",
                )
            )
            continue

        actual_size, actual_sha256 = sha256_file(target)
        if actual_sha256 != entry.sha256:
            code = "TAMPER_RUNTIME_MUTATION" if post_run else "TAMPER_FILE_MODIFIED"
            phase = "during test execution" if post_run else "against sealed manifest"
            violations.append(
                TamperViolation(
                    code=code,
                    message=f"Sealed file modified {phase}: {rel_posix}",
                    path=rel_posix,
                    detail=(
                        f"expected sha256={entry.sha256[:16]}... ({entry.size}B), "
                        f"actual sha256={actual_sha256[:16]}... ({actual_size}B)"
                    ),
                    recovery_command=f"git checkout -- {rel_posix}",
                )
            )

    violations.extend(
        _find_untracked_hooks(project_root, set(sealed_map.keys()), manifest.exclude_patterns)
    )
    return violations


def verify_workspace(
    project_root: Path,
    manifest_path: Path | None = None,
    *,
    key_file: Path | None = None,
    env: Mapping[str, str] | None = None,
    config: RigproofConfig | None = None,
    post_run: bool = False,
) -> tuple[VerificationResult, Manifest | None]:
    """Verify manifest signature, sealed file digests, and untracked hooks."""
    cfg = config or load_config(project_root)
    resolved_manifest_path = resolve_manifest_path(project_root, manifest_path, cfg)

    try:
        manifest, manifest_sha256 = load_manifest(resolved_manifest_path)
    except ManifestNotFoundError:
        raise
    except (ValidationError, ValueError, OSError) as exc:
        violation = TamperViolation(
            code="TAMPER_MANIFEST_CORRUPT",
            message=f"Manifest file is corrupted or invalid: {resolved_manifest_path}",
            path=str(resolved_manifest_path),
            detail=str(exc),
            recovery_command=f"git checkout -- {resolved_manifest_path}",
        )
        return (
            VerificationResult(
                ok=False,
                manifest_path=str(resolved_manifest_path),
                manifest_sha256=None,
                checked_files=0,
                violations=[violation],
            ),
            None,
        )

    violations: list[TamperViolation] = []
    secret_key = resolve_secret_key(key_file=key_file, env=env)

    if secret_key is not None:
        if not manifest.hmac_sha256:
            violations.append(
                TamperViolation(
                    code="TAMPER_HMAC_MISSING",
                    message="Secret key is configured, but manifest has no HMAC-SHA256 signature.",
                    path=str(resolved_manifest_path),
                    detail="Unsigned manifest rejected when HMAC verification key is active.",
                    recovery_command="Re-seal with a valid secret key from a trusted environment.",
                )
            )
        elif not verify_manifest_hmac(manifest, secret_key):
            violations.append(
                TamperViolation(
                    code="TAMPER_HMAC_INVALID",
                    message="Manifest HMAC-SHA256 signature verification failed.",
                    path=str(resolved_manifest_path),
                    detail="Manifest was modified or signed with a different key.",
                    recovery_command=f"git checkout -- {resolved_manifest_path}",
                )
            )
    elif manifest.hmac_sha256 is not None:
        violations.append(
            TamperViolation(
                code="TAMPER_HMAC_KEY_REQUIRED",
                message="Manifest is HMAC-signed, but no secret key was provided for verification.",
                path=str(resolved_manifest_path),
                detail="Set RIGPROOF_SECRET_KEY or pass --key-file to verify signed manifests.",
                recovery_command="Export RIGPROOF_SECRET_KEY and re-run rigproof verify.",
            )
        )

    violations.extend(verify_sealed_files(project_root, manifest, post_run=post_run))

    return (
        VerificationResult(
            ok=len(violations) == 0,
            manifest_path=str(resolved_manifest_path),
            manifest_sha256=manifest_sha256,
            checked_files=len(manifest.files),
            violations=violations,
        ),
        manifest,
    )
