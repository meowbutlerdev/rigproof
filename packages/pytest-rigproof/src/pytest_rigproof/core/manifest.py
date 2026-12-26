"""SHA-256 manifest creation, HMAC-SHA256 signing, and re-seal lock policy."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from pytest_rigproof.config import RigproofConfig, load_config
from pytest_rigproof.models import Manifest, SealedFileEntry, TamperViolation

SECRET_KEY_ENV = "RIGPROOF_SECRET_KEY"
AGENT_MODE_ENV = "RIGPROOF_AGENT_MODE"
COLLECT_OUTPUT_ENV = "_RIGPROOF_COLLECT_OUTPUT"

_PRUNED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        ".rigproof",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "node_modules",
        "build",
        "dist",
    }
)


class RigproofError(Exception):
    """Base error for manifest and sealing operations."""


class ManifestNotFoundError(RigproofError):
    """Raised when a required manifest file does not exist."""


class ResealForbiddenError(RigproofError):
    """Raised when re-sealing is blocked by policy (exit code 10)."""

    def __init__(self, violation: TamperViolation) -> None:
        super().__init__(violation.message)
        self.violation = violation


class CollectionError(RigproofError):
    """Raised when pytest test collection fails during seal."""


@lru_cache(maxsize=256)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting ** into a full-match regex."""
    norm = pattern.replace("\\", "/").lstrip("./")
    i = 0
    n = len(norm)
    parts: list[str] = ["^"]
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 1 < n and norm[i + 1] == "*":
                if i + 2 < n and norm[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                    continue
                parts.append(".*")
                i += 2
                continue
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def match_glob(rel_posix: str, pattern: str) -> bool:
    """Return True if a normalized POSIX relative path matches a glob pattern."""
    norm_path = rel_posix.replace("\\", "/").lstrip("./")
    return _compile_glob(pattern).match(norm_path) is not None


def is_excluded(rel_posix: str, exclude_patterns: list[str]) -> bool:
    """Return True if a relative path matches any exclude pattern."""
    return any(match_glob(rel_posix, pat) for pat in exclude_patterns)


def iter_workspace_files(
    project_root: Path,
    exclude_patterns: list[str],
) -> list[tuple[str, Path]]:
    """Walk project_root and return sorted (rel_posix, full_path) for non-excluded files."""
    root = project_root.resolve()
    collected: list[tuple[str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(root)

        # Prune ignored directories in-place for speed and safety.
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in _PRUNED_DIR_NAMES or dname.endswith(".egg-info"):
                continue
            rel_child = (rel_dir / dname).as_posix()
            if is_excluded(rel_child, exclude_patterns) or is_excluded(
                f"{rel_child}/x", exclude_patterns
            ):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_path = current_dir / fname
            if not full_path.is_file():
                continue
            rel_posix = full_path.relative_to(root).as_posix()
            if is_excluded(rel_posix, exclude_patterns):
                continue
            collected.append((rel_posix, full_path))

    collected.sort(key=lambda item: item[0])
    return collected


def discover_protected_files(
    project_root: Path,
    config: RigproofConfig | None = None,
) -> list[tuple[str, Path]]:
    """Return sorted (rel_posix, full_path) of all files matching protected patterns."""
    cfg = config or load_config(project_root)
    protected_patterns = cfg.all_protected_patterns()
    results: list[tuple[str, Path]] = []
    for rel_posix, full_path in iter_workspace_files(project_root, cfg.exclude_patterns):
        if any(match_glob(rel_posix, pat) for pat in protected_patterns):
            results.append((rel_posix, full_path))
    return results


def sha256_file(path: Path) -> tuple[int, str]:
    """Return (byte_size, sha256_hex) for a file."""
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            total += len(chunk)
            hasher.update(chunk)
    return total, hasher.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Return SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_manifest_payload(manifest: Manifest) -> bytes:
    """Serialize manifest without hmac_sha256 into deterministic canonical JSON bytes."""
    payload = manifest.model_dump(exclude={"hmac_sha256"})
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_manifest_hmac(manifest: Manifest, secret_key: bytes) -> str:
    """Compute HMAC-SHA256 hex digest over the canonical manifest payload."""
    return hmac.new(secret_key, canonical_manifest_payload(manifest), hashlib.sha256).hexdigest()


def verify_manifest_hmac(manifest: Manifest, secret_key: bytes) -> bool:
    """Verify manifest HMAC-SHA256 using constant-time comparison."""
    if not manifest.hmac_sha256:
        return False
    expected = compute_manifest_hmac(manifest, secret_key)
    return hmac.compare_digest(manifest.hmac_sha256.encode("utf-8"), expected.encode("utf-8"))


def resolve_secret_key(
    key_file: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> bytes | None:
    """Resolve HMAC secret key from --key-file or RIGPROOF_SECRET_KEY."""
    if key_file is not None:
        raw = key_file.read_bytes().strip()
        if not raw:
            raise RigproofError(f"Key file is empty: {key_file}")
        return raw

    source_env = os.environ if env is None else env
    env_val = source_env.get(SECRET_KEY_ENV, "").strip()
    if env_val:
        return env_val.encode("utf-8")
    return None


def is_agent_mode(env: Mapping[str, str] | None = None) -> bool:
    """Return True if RIGPROOF_AGENT_MODE is set to a truthy value."""
    source_env = os.environ if env is None else env
    val = source_env.get(AGENT_MODE_ENV, "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def resolve_manifest_path(
    project_root: Path,
    manifest_path: Path | None = None,
    config: RigproofConfig | None = None,
) -> Path:
    """Resolve manifest path relative to project_root unless already absolute."""
    if manifest_path is not None:
        return manifest_path if manifest_path.is_absolute() else (project_root / manifest_path)
    cfg = config or load_config(project_root)
    return project_root / cfg.manifest_path


def check_reseal_allowed(
    project_root: Path,
    manifest_path: Path,
    env: Mapping[str, str] | None = None,
) -> None:
    """Block seal/re-seal when agent mode is active or manifest is external/read-only."""
    if is_agent_mode(env):
        raise ResealForbiddenError(
            TamperViolation(
                code="TAMPER_RESEAL_FORBIDDEN",
                message="Re-sealing is forbidden while RIGPROOF_AGENT_MODE is enabled.",
                path=str(manifest_path),
                detail="Coding agents must not regenerate or overwrite the seal manifest.",
                recovery_command="Fix implementation code instead of re-sealing tests.",
            )
        )

    root_resolved = project_root.resolve()
    manifest_resolved = manifest_path.resolve()
    try:
        manifest_resolved.relative_to(root_resolved)
    except ValueError:
        raise ResealForbiddenError(
            TamperViolation(
                code="TAMPER_RESEAL_FORBIDDEN",
                message=(
                    f"Re-sealing external manifest path outside workspace is forbidden: "
                    f"{manifest_path}"
                ),
                path=str(manifest_path),
                detail="External manifests are treated as read-only trust anchors.",
                recovery_command="Run rigproof verify or rigproof run against this manifest.",
            )
        ) from None

    if manifest_resolved.exists() and not os.access(manifest_resolved, os.W_OK):
        raise ResealForbiddenError(
            TamperViolation(
                code="TAMPER_RESEAL_FORBIDDEN",
                message=f"Re-sealing read-only manifest is forbidden: {manifest_path}",
                path=str(manifest_path),
                detail="Manifest file is read-only.",
                recovery_command="Do not attempt to overwrite a read-only seal manifest.",
            )
        )


def collect_expected_nodeids(
    project_root: Path,
    python_executable: str | None = None,
) -> tuple[list[str], list[str]]:
    """Collect expected test nodeids and baseline-skipped nodeids via pytest --collect-only."""
    py_exec = python_executable or sys.executable

    with tempfile.TemporaryDirectory(prefix="rigproof_collect_") as tmpdir:
        output_file = Path(tmpdir) / "collected.json"

        env = os.environ.copy()
        # Strip dangerous vars during collection as well.
        for var in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONSTARTUP", "PYTHONUSERBASE"):
            env.pop(var, None)
        env[COLLECT_OUTPUT_ENV] = str(output_file)

        # Ensure src/ and project_root are importable in target project.
        py_paths: list[str] = []
        src_dir = project_root / "src"
        if src_dir.is_dir():
            py_paths.append(str(src_dir))
        py_paths.append(str(project_root))
        env["PYTHONPATH"] = os.pathsep.join(py_paths)

        cmd = [
            py_exec,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(project_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

        # pytest exit code 5 means 0 tests collected (valid for empty test suite if no errors).
        if proc.returncode not in (0, 5):
            stderr_snippet = (proc.stderr or proc.stdout).strip()[:1000]
            raise CollectionError(
                f"pytest --collect-only failed (exit {proc.returncode}): {stderr_snippet}"
            )

        if output_file.is_file():
            data = json.loads(output_file.read_text(encoding="utf-8"))
            nodeids = sorted(set(data.get("nodeids", [])))
            baseline_skipped = sorted(set(data.get("baseline_skipped", [])))
            return nodeids, baseline_skipped

        # Fallback: parse `pytest --collect-only -q` stdout lines containing '::'.
        nodeids = sorted(
            {
                line.strip()
                for line in proc.stdout.splitlines()
                if "::" in line and not line.startswith(("=", "-", " "))
            }
        )
        return nodeids, []


def build_manifest(
    project_root: Path,
    config: RigproofConfig | None = None,
    secret_key: bytes | None = None,
    python_executable: str | None = None,
) -> Manifest:
    """Build a Manifest by hashing all protected files and collecting pytest nodeids."""
    cfg = config or load_config(project_root)
    protected = discover_protected_files(project_root, cfg)

    entries: list[SealedFileEntry] = []
    for rel_posix, full_path in protected:
        size, digest = sha256_file(full_path)
        entries.append(SealedFileEntry(path=rel_posix, size=size, sha256=digest))

    expected_nodeids, baseline_skipped = collect_expected_nodeids(
        project_root, python_executable=python_executable
    )

    manifest = Manifest(
        version="1.0",
        created_at_utc=datetime.now(UTC).isoformat(),
        protected_patterns=cfg.all_protected_patterns(),
        exclude_patterns=list(cfg.exclude_patterns),
        files=entries,
        expected_nodeids=expected_nodeids,
        expected_test_count=len(expected_nodeids),
        baseline_skipped_nodeids=baseline_skipped,
        hmac_sha256=None,
    )

    if secret_key is not None:
        manifest.hmac_sha256 = compute_manifest_hmac(manifest, secret_key)

    return manifest


def save_manifest(manifest: Manifest, manifest_path: Path) -> str:
    """Write manifest JSON atomically and return its file SHA-256 hex digest."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = manifest.model_dump_json(indent=2) + "\n"
    raw = serialized.encode("utf-8")
    tmp_path = manifest_path.with_suffix(".json.tmp")
    tmp_path.write_bytes(raw)
    tmp_path.replace(manifest_path)
    return sha256_bytes(raw)


def load_manifest(manifest_path: Path) -> tuple[Manifest, str]:
    """Load manifest from disk and return (Manifest, file_sha256)."""
    if not manifest_path.is_file():
        raise ManifestNotFoundError(f"Manifest not found: {manifest_path}")
    raw = manifest_path.read_bytes()
    manifest = Manifest.model_validate_json(raw)
    return manifest, sha256_bytes(raw)
