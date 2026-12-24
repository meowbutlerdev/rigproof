"""Pydantic v2 data models for pytest-rigproof."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class SealedFileEntry(BaseModel):
    """Metadata and cryptographic digest for a single sealed file."""

    path: str
    size: int
    sha256: str


class Manifest(BaseModel):
    """Tamper-evident seal manifest for protected test contracts."""

    version: str = "1.0"
    created_at_utc: str
    protected_patterns: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    files: list[SealedFileEntry] = Field(default_factory=list)
    expected_nodeids: list[str] = Field(default_factory=list)
    expected_test_count: int = 0
    baseline_skipped_nodeids: list[str] = Field(default_factory=list)
    hmac_sha256: str | None = None

    def file_map(self) -> dict[str, SealedFileEntry]:
        """Return mapping of normalized POSIX path to SealedFileEntry."""
        return {entry.path: entry for entry in self.files}


class TamperViolation(BaseModel):
    """A detected integrity or reward-hacking violation."""

    code: str
    message: str
    path: str | None = None
    detail: str | None = None
    recovery_command: str | None = None


class AstViolation(BaseModel):
    """A static AST-level reward hacking pattern finding."""

    code: str
    path: str
    line: int
    col: int = 0
    message: str
    snippet: str = ""


class VerificationResult(BaseModel):
    """Result of verifying workspace integrity against a manifest."""

    ok: bool
    manifest_path: str
    manifest_sha256: str | None = None
    checked_files: int = 0
    violations: list[TamperViolation] = Field(default_factory=list)


class ContractInfo(BaseModel):
    """Element 1 of agent self-recovery diagnostic: contract summary."""

    nodeid: str
    file: str | None = None
    line: int | None = None
    category: Literal["CONTRACT_FAILURE", "TAMPER_DETECTED"]
    summary: str


class DiffInfo(BaseModel):
    """Element 2 of agent self-recovery diagnostic: minimal structured diff."""

    expected: str | None = None
    actual: str | None = None
    detail: str | None = None
    truncated: bool = False


class DiagnosticItem(BaseModel):
    """3-element bounded self-recovery diagnostic for coding agents."""

    contract: ContractInfo
    diff: DiffInfo
    recovery_action: str


class RunSummary(BaseModel):
    """Execution counts and timing summary."""

    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errors: int = 0
    duration_ms: int = 0


class RunReport(BaseModel):
    """Complete report from a rigproof run."""

    run_id: str
    timestamp_utc: str
    mode: Literal["full", "focus"]
    partial_run: bool = False
    certified_pass: bool = False
    status: Literal["PASSED", "FAILED", "TAMPER_DETECTED"]
    exit_code: int
    summary: RunSummary = Field(default_factory=RunSummary)
    failed_nodeids: list[str] = Field(default_factory=list)
    tamper_violations: list[TamperViolation] = Field(default_factory=list)
    diagnostics: list[DiagnosticItem] = Field(default_factory=list)
    diagnostics_truncated: bool = False
    manifest_sha256: str | None = None
    notice: str | None = None


class AuditRecord(BaseModel):
    """Single JSONL audit telemetry record written per run/verify/seal."""

    run_id: str
    timestamp_utc: str
    command: str
    mode: Literal["full", "focus", "verify", "seal"]
    status: Literal["PASSED", "FAILED", "TAMPER_DETECTED"]
    partial_run: bool = False
    certified_pass: bool = False
    tamper_violations: list[TamperViolation] = Field(default_factory=list)
    summary: RunSummary = Field(default_factory=RunSummary)
    failed_nodeids: list[str] = Field(default_factory=list)
    manifest_sha256: str | None = None
    git_head: str | None = None
    prev_record_sha256: str | None = None
    record_sha256: str = ""
