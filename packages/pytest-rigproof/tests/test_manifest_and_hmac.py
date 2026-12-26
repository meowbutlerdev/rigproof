"""Milestone 1 tests: SHA-256 manifest, HMAC-SHA256 signing, reseal lock, untracked hooks."""

from __future__ import annotations

import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

from pytest_rigproof.core.manifest import (
    AGENT_MODE_ENV,
    SECRET_KEY_ENV,
    ResealForbiddenError,
    build_manifest,
    check_reseal_allowed,
    load_manifest,
    resolve_manifest_path,
    save_manifest,
)
from pytest_rigproof.core.verifier import verify_workspace


def test_build_and_verify_manifest_clean(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()
    manifest = build_manifest(proj)
    manifest_path = resolve_manifest_path(proj)
    save_manifest(manifest, manifest_path)

    paths = {entry.path for entry in manifest.files}
    assert "tests/test_calc.py" in paths
    assert "tests/__snapshots__/out.json" in paths
    assert "pyproject.toml" in paths
    assert "src/app/calc.py" not in paths

    assert manifest.expected_test_count == 3
    assert "tests/test_calc.py::test_add" in manifest.expected_nodeids
    assert "tests/test_calc.py::test_tax" in manifest.expected_nodeids
    assert "tests/test_calc.py::test_snapshot" in manifest.expected_nodeids
    assert manifest.baseline_skipped_nodeids == []

    result, loaded = verify_workspace(proj)
    assert result.ok is True
    assert result.violations == []
    assert loaded is not None
    assert loaded.expected_test_count == 3


def test_baseline_skipped_nodeids_recorded(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project(
        extra_files={
            "tests/test_extra.py": textwrap.dedent(
                """\
                import pytest


                @pytest.mark.skip(reason="known platform limitation")
                def test_known_skip() -> None:
                    assert False


                def test_active() -> None:
                    assert True
                """
            )
        }
    )
    manifest = build_manifest(proj)
    assert "tests/test_extra.py::test_known_skip" in manifest.baseline_skipped_nodeids
    assert "tests/test_extra.py::test_active" not in manifest.baseline_skipped_nodeids


def test_detects_1byte_modification_and_deletion(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()
    manifest_path = resolve_manifest_path(proj)
    save_manifest(build_manifest(proj), manifest_path)

    # Modify 1 byte in test file
    test_file = proj / "tests" / "test_calc.py"
    original = test_file.read_text(encoding="utf-8")
    test_file.write_text(original.replace("== 5", "== 4"), encoding="utf-8")

    result, _ = verify_workspace(proj)
    assert result.ok is False
    codes = {v.code for v in result.violations}
    assert "TAMPER_FILE_MODIFIED" in codes

    # Delete snapshot file
    snap = proj / "tests" / "__snapshots__" / "out.json"
    snap.unlink()
    result2, _ = verify_workspace(proj)
    codes2 = {v.code for v in result2.violations}
    assert "TAMPER_FILE_DELETED" in codes2


def test_hmac_signing_and_tamper_detection(
    make_target_project: Callable[..., Path],
    tmp_path: Path,
) -> None:
    proj = make_target_project()
    secret = b"super-secret-ci-key-123"
    manifest = build_manifest(proj, secret_key=secret)
    assert manifest.hmac_sha256 is not None

    manifest_path = resolve_manifest_path(proj)
    save_manifest(manifest, manifest_path)

    # Valid key passes
    res_ok, _ = verify_workspace(proj, env={SECRET_KEY_ENV: "super-secret-ci-key-123"})
    assert res_ok.ok is True

    # Key file also works
    key_file = tmp_path / "rigproof.key"
    key_file.write_text("super-secret-ci-key-123\n", encoding="utf-8")
    res_kf, _ = verify_workspace(proj, key_file=key_file)
    assert res_kf.ok is True

    # Wrong key fails
    res_wrong, _ = verify_workspace(proj, env={SECRET_KEY_ENV: "wrong-key"})
    assert res_wrong.ok is False
    assert any(v.code == "TAMPER_HMAC_INVALID" for v in res_wrong.violations)

    # Missing key on signed manifest fails
    res_nokey, _ = verify_workspace(proj, env={})
    assert res_nokey.ok is False
    assert any(v.code == "TAMPER_HMAC_KEY_REQUIRED" for v in res_nokey.violations)

    # Unsigned manifest rejected when key is configured
    unsigned = build_manifest(proj, secret_key=None)
    save_manifest(unsigned, manifest_path)
    res_unsigned, _ = verify_workspace(proj, env={SECRET_KEY_ENV: "super-secret-ci-key-123"})
    assert res_unsigned.ok is False
    assert any(v.code == "TAMPER_HMAC_MISSING" for v in res_unsigned.violations)


def test_detects_untracked_hooks(make_target_project: Callable[..., Path]) -> None:
    proj = make_target_project()
    save_manifest(build_manifest(proj), resolve_manifest_path(proj))

    # Add untracked conftest.py, sitecustomize.py, and .pth
    (proj / "tests" / "conftest.py").write_text("# hijack\n", encoding="utf-8")
    (proj / "sitecustomize.py").write_text("# hijack\n", encoding="utf-8")
    (proj / "evil.pth").write_text("import os\n", encoding="utf-8")

    result, _ = verify_workspace(proj)
    assert result.ok is False
    hook_paths = {v.path for v in result.violations if v.code == "TAMPER_UNTRACKED_HOOK"}
    assert "tests/conftest.py" in hook_paths
    assert "sitecustomize.py" in hook_paths
    assert "evil.pth" in hook_paths


def test_reseal_blocked_in_agent_mode_and_external_manifest(
    make_target_project: Callable[..., Path],
    tmp_path: Path,
) -> None:
    proj = make_target_project()
    internal_manifest = resolve_manifest_path(proj)

    with pytest.raises(ResealForbiddenError) as exc_agent:
        check_reseal_allowed(proj, internal_manifest, env={AGENT_MODE_ENV: "1"})
    assert exc_agent.value.violation.code == "TAMPER_RESEAL_FORBIDDEN"

    external_manifest = tmp_path / "external_readonly.json"
    with pytest.raises(ResealForbiddenError) as exc_ext:
        check_reseal_allowed(proj, external_manifest, env={})
    assert exc_ext.value.violation.code == "TAMPER_RESEAL_FORBIDDEN"

    # Normal internal manifest with no agent mode is allowed
    check_reseal_allowed(proj, internal_manifest, env={})

    # Verify load_manifest round-trip
    save_manifest(build_manifest(proj), internal_manifest)
    loaded, digest = load_manifest(internal_manifest)
    assert len(digest) == 64
    assert loaded.expected_test_count == 3


def test_non_ascii_hmac_returns_tamper_without_type_error(
    make_target_project: Callable[..., Path],
) -> None:
    proj = make_target_project()
    secret = b"ascii-secret-key"
    manifest = build_manifest(proj, secret_key=secret)
    manifest_path = resolve_manifest_path(proj)
    save_manifest(manifest, manifest_path)

    raw = manifest_path.read_text(encoding="utf-8")
    assert manifest.hmac_sha256 is not None
    manifest_path.write_text(
        raw.replace(manifest.hmac_sha256, "한글-hmac-tamper"), encoding="utf-8"
    )

    res, _ = verify_workspace(proj, env={SECRET_KEY_ENV: "ascii-secret-key"})
    assert res.ok is False
    assert any(v.code == "TAMPER_HMAC_INVALID" for v in res.violations)
