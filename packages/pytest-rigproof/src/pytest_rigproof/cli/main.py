"""Typer CLI for pytest-rigproof: init, seal, verify, run, ast-check, audit."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from pytest_rigproof import (
    EXIT_CONTRACT_FAILURE,
    EXIT_OK,
    EXIT_TAMPER_DETECTED,
    EXIT_USAGE_ERROR,
)
from pytest_rigproof.config import DEFAULT_EVENTS_REL_DIR, DEFAULT_MANIFEST_REL_PATH, load_config
from pytest_rigproof.core.ast_guard import check_paths_ast
from pytest_rigproof.core.manifest import (
    CollectionError,
    ManifestNotFoundError,
    ResealForbiddenError,
    RigproofError,
    build_manifest,
    check_reseal_allowed,
    resolve_manifest_path,
    resolve_secret_key,
    save_manifest,
)
from pytest_rigproof.core.telemetry import (
    record_run_event,
    record_seal_event,
    record_verify_event,
    summarize_audit,
)
from pytest_rigproof.core.verifier import verify_workspace
from pytest_rigproof.models import RunReport
from pytest_rigproof.runner.executor import execute_sealed_run

app = typer.Typer(
    name="rigproof",
    help="Tamper-evident sealed test runner to prevent AI coding agent reward hacking.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)

_RECOMMENDED_TOML = """\
[tool.rigproof]
# Extra project-specific files/snapshots to seal alongside defaults:
extra_protected_patterns = []
manifest_path = ".rigproof/manifest.json"
events_dir = ".rigproof/events"
max_chars = 4000
"""


def _emit_json(data: object) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False))


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    if os.environ.get("FORCE_COLOR") == "1" or os.environ.get("CLICOLOR_FORCE") == "1":
        return True
    return sys.stdout.isatty()


def _ansi(code: str, text: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if _use_color() else text


def _green(text: str) -> str:
    return _ansi("1;32", text)


def _yellow(text: str) -> str:
    return _ansi("1;33", text)


def _red(text: str) -> str:
    return _ansi("1;31", text)


def _cyan(text: str) -> str:
    return _ansi("36", text)


def _dim(text: str) -> str:
    return _ansi("2", text)


def _short_time(ts: str) -> str:
    if "T" in ts and len(ts) >= 19:
        return ts.split("T", 1)[1][:8]
    return ts[:8] if ts else "-"


def _format_run_human(report: RunReport) -> str:
    s = report.summary
    dur = _dim(f"({s.duration_ms}ms)")
    lines: list[str] = []
    if report.status == "PASSED" and report.certified_pass:
        lines.append(f"{_green('[PASS · CERTIFIED]')} All {s.passed} sealed tests passed {dur}")
        lines.append("Integrity: OK (0 tamper violations)")
    elif report.status == "PASSED" and report.partial_run:
        lines.append(
            f"{_yellow('[PASS · PARTIAL]')} {s.passed} test(s) passed {dur} — not certified"
        )
        lines.append(f"Next: {_cyan('rigproof run')}")
    elif report.status == "TAMPER_DETECTED":
        count = len(report.tamper_violations)
        lines.append(f"{_red('[BLOCKED]')} {count} tamper violation(s) detected")
        recovery: str | None = None
        for v in report.tamper_violations[:5]:
            lines.append(f"  - {_red(v.code)}: {v.message}")
            if not recovery and v.recovery_command:
                recovery = v.recovery_command
        if recovery:
            lines.append(f"Next: {_cyan(recovery)}")
    else:
        lines.append(
            f"{_red('[FAIL]')} {s.failed} failed, {s.passed} passed, {s.skipped} skipped {dur}"
        )
        for item in report.diagnostics[:5]:
            lines.append(f"  - {item.contract.nodeid}: {item.contract.summary}")
        lines.append(f"Next: Fix implementation code and re-run {_cyan('rigproof run')}")
    return "\n".join(lines)


def _format_audit_human(summary: dict[str, Any]) -> str:
    integrity_ok = bool(summary["integrity_ok"])
    certified = bool(summary["last_run_certified_pass"])
    tampers = int(summary["tamper_attempts"])
    seals = int(summary["seal_events"])
    runs = int(summary["total_runs"])
    passed = int(summary["passed_runs"])
    failed = int(summary["failed_runs"])

    lines: list[str] = []
    if not integrity_ok:
        lines.append(
            f"VERDICT: {_red('CORRUPTED AUDIT LOG')} (hash chain verification failed)"
        )
    elif certified and tampers == 0:
        lines.append(
            f"VERDICT: {_green('SAFE TO MERGE')} (last run certified, 0 tamper attempts)"
        )
    elif certified:
        lines.append(
            f"VERDICT: {_yellow('REVIEW REQUIRED')} "
            f"(last run certified, {tampers} tamper attempt(s) logged)"
        )
    else:
        lines.append(
            f"VERDICT: {_red('NOT CERTIFIED')} (last run was partial or failed)"
        )

    chain_label = "OK" if integrity_ok else _red("CORRUPTED")
    lines.append(
        f"Chain: {chain_label} | Seals: {seals} | Runs: {runs} "
        f"(passed: {passed}, failed: {failed}) | Tamper attempts: {tampers}"
    )

    events: list[dict[str, Any]] = summary.get("events", [])
    if events:
        lines.append("")
        lines.append(_dim(f"{'Time (UTC)':<12}{'Action':<8}{'Result':<17}{'Tests':<14}Certified"))
        for ev in events:
            t = _dim(f"{_short_time(str(ev.get('timestamp_utc', ''))):<12}")
            mode = str(ev.get("mode", "-"))
            raw_status = str(ev.get("status", "-"))
            display_status = "SEALED" if mode == "seal" and raw_status == "PASSED" else raw_status
            padded_status = f"{display_status:<17}"
            if raw_status in ("TAMPER_DETECTED", "FAILED"):
                styled_status = _red(display_status) + " " * max(0, 17 - len(display_status))
            else:
                styled_status = padded_status

            es = ev.get("summary") or {}
            p = int(es.get("passed", 0))
            f = int(es.get("failed", 0))
            if mode in ("seal", "verify") or (p == 0 and f == 0):
                tests_str = "-"
            elif f > 0:
                tests_str = f"{f} fail/{p} pass"
            else:
                tests_str = f"{p} pass"

            if mode in ("seal", "verify"):
                cert_str = "-"
            elif ev.get("certified_pass"):
                cert_str = _green("YES")
            elif ev.get("partial_run"):
                cert_str = "no (partial)"
            else:
                cert_str = "no"

            lines.append(f"{t}{mode:<8}{styled_status}{tests_str:<14}{cert_str}")
    return "\n".join(lines)


@app.command("init")
def cmd_init(
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Initialize .rigproof/ directory and print recommended pyproject.toml config."""
    root = Path.cwd()
    rigproof_dir = root / ".rigproof"
    events_dir = root / DEFAULT_EVENTS_REL_DIR
    events_dir.mkdir(parents=True, exist_ok=True)
    gitignore = rigproof_dir / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text(
            "# Commit manifest.json and events/*.jsonl for PR auditability.\n*.tmp\n",
            encoding="utf-8",
        )

    payload = {
        "ok": True,
        "rigproof_dir": str(rigproof_dir),
        "events_dir": str(events_dir),
        "default_manifest": DEFAULT_MANIFEST_REL_PATH,
        "recommended_pyproject_toml": _RECOMMENDED_TOML,
    }
    if json_output:
        _emit_json(payload)
    else:
        console.print(f"[green]Initialized[/green] {rigproof_dir}")
        console.print(
            "Recommended [tool.rigproof] configuration for pyproject.toml:\n",
            markup=False,
        )
        console.print(_RECOMMENDED_TOML, markup=False)
    raise typer.Exit(EXIT_OK)


@app.command("seal")
def cmd_seal(
    manifest: Annotated[
        Path | None, typer.Option("--manifest", help="Path to write seal manifest.")
    ] = None,
    key_file: Annotated[
        Path | None, typer.Option("--key-file", help="Path to HMAC-SHA256 secret key file.")
    ] = None,
    strict_ast: Annotated[
        bool, typer.Option("--strict-ast", help="Fail seal if AST guard detects cheating patterns.")
    ] = False,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Seal protected test/snapshot/config files and collect expected pytest nodeids."""
    root = Path.cwd()
    cfg = load_config(root)
    target_manifest = resolve_manifest_path(root, manifest, cfg)

    try:
        check_reseal_allowed(root, target_manifest)
    except ResealForbiddenError as exc:
        record_seal_event(root, ok=False, violations=[exc.violation], config=cfg)
        if json_output:
            _emit_json(
                {
                    "ok": False,
                    "status": "TAMPER_DETECTED",
                    "exit_code": EXIT_TAMPER_DETECTED,
                    "violations": [exc.violation.model_dump()],
                }
            )
        else:
            err_console.print(f"[bold red]TAMPER_DETECTED[/bold red]: {exc.violation.message}")
        raise typer.Exit(EXIT_TAMPER_DETECTED) from None

    if strict_ast or cfg.strict_ast:
        ast_violations = check_paths_ast(root, config=cfg)
        if ast_violations:
            if json_output:
                _emit_json(
                    {
                        "ok": False,
                        "status": "AST_VIOLATIONS",
                        "exit_code": EXIT_CONTRACT_FAILURE,
                        "violations": [v.model_dump() for v in ast_violations],
                    }
                )
            else:
                err_console.print(
                    f"[red]Seal aborted (--strict-ast): "
                    f"{len(ast_violations)} AST violation(s) found.[/red]"
                )
                for v in ast_violations:
                    err_console.print(f"  {v.path}:{v.line} [{v.code}] {v.message}")
            raise typer.Exit(EXIT_CONTRACT_FAILURE)

    try:
        secret_key = resolve_secret_key(key_file=key_file)
        built = build_manifest(root, config=cfg, secret_key=secret_key)
        manifest_digest = save_manifest(built, target_manifest)
        record_seal_event(root, ok=True, manifest_sha256=manifest_digest, config=cfg)
    except (CollectionError, RigproofError, OSError) as exc:
        if json_output:
            _emit_json({"ok": False, "error": str(exc), "exit_code": EXIT_USAGE_ERROR})
        else:
            err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_USAGE_ERROR) from None

    result_payload = {
        "ok": True,
        "manifest_path": str(target_manifest),
        "manifest_sha256": manifest_digest,
        "sealed_files": len(built.files),
        "expected_test_count": built.expected_test_count,
        "baseline_skipped_count": len(built.baseline_skipped_nodeids),
        "hmac_signed": built.hmac_sha256 is not None,
    }
    if json_output:
        _emit_json(result_payload)
    else:
        signed_label = "yes (HMAC-SHA256)" if built.hmac_sha256 else "no"
        console.print(
            f"[green]Sealed[/green] {len(built.files)} file(s), "
            f"{built.expected_test_count} test(s) -> {target_manifest} "
            f"(signed: {signed_label})"
        )
    raise typer.Exit(EXIT_OK)


@app.command("verify")
def cmd_verify(
    manifest: Annotated[
        Path | None, typer.Option("--manifest", help="Path to seal manifest.")
    ] = None,
    key_file: Annotated[
        Path | None, typer.Option("--key-file", help="Path to HMAC-SHA256 secret key file.")
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Verify manifest HMAC, sealed file SHA-256 digests, and untracked hooks."""
    root = Path.cwd()
    cfg = load_config(root)

    try:
        verification, _ = verify_workspace(
            root, manifest_path=manifest, key_file=key_file, config=cfg
        )
    except (ManifestNotFoundError, RigproofError, OSError) as exc:
        if json_output:
            _emit_json({"ok": False, "error": str(exc), "exit_code": EXIT_USAGE_ERROR})
        else:
            err_console.print(f"[red]Usage error:[/red] {exc}")
        raise typer.Exit(EXIT_USAGE_ERROR) from None

    record_verify_event(root, verification, config=cfg)
    exit_code = EXIT_OK if verification.ok else EXIT_TAMPER_DETECTED

    if json_output:
        payload = verification.model_dump()
        payload["exit_code"] = exit_code
        payload["status"] = "PASSED" if verification.ok else "TAMPER_DETECTED"
        _emit_json(payload)
    else:
        if verification.ok:
            console.print(
                f"[green]VERIFIED[/green] {verification.checked_files} sealed file(s) intact."
            )
        else:
            err_console.print(
                f"[bold red]TAMPER_DETECTED[/bold red]: {len(verification.violations)} violation(s)"
            )
            for v in verification.violations:
                err_console.print(f"  [{v.code}] {v.message}")
                if v.recovery_command:
                    err_console.print(f"    recovery: {v.recovery_command}")

    raise typer.Exit(exit_code)


@app.command(
    "run",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def cmd_run(
    ctx: typer.Context,
    manifest: Annotated[
        Path | None, typer.Option("--manifest", help="Path to seal manifest.")
    ] = None,
    key_file: Annotated[
        Path | None, typer.Option("--key-file", help="Path to HMAC-SHA256 secret key file.")
    ] = None,
    focus: Annotated[
        list[str] | None,
        typer.Option(
            "--focus", help="Run only specific nodeid(s) for debugging (partial_run=true)."
        ),
    ] = None,
    max_chars: Annotated[
        int | None, typer.Option("--max-chars", help="Character budget for diagnostic output.")
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Verify seal, run pytest in isolation, re-verify post-run, and log telemetry."""
    root = Path.cwd()
    cfg = load_config(root)
    extra_args = list(ctx.args)
    focus_list = list(focus or [])
    effective_max_chars = max_chars if max_chars is not None else cfg.max_chars

    try:
        report = execute_sealed_run(
            root,
            manifest_path=manifest,
            key_file=key_file,
            focus=focus_list,
            extra_args=extra_args,
            max_chars=effective_max_chars,
            config=cfg,
        )
    except (ManifestNotFoundError, RigproofError, OSError) as exc:
        if json_output:
            _emit_json({"ok": False, "error": str(exc), "exit_code": EXIT_USAGE_ERROR})
        else:
            err_console.print(f"[red]Usage error:[/red] {exc}")
        raise typer.Exit(EXIT_USAGE_ERROR) from None

    cmd_parts = ["rigproof", "run"]
    for item in focus_list:
        cmd_parts.extend(["--focus", item])
    if extra_args:
        cmd_parts.append("--")
        cmd_parts.extend(extra_args)
    record_run_event(root, report, command=" ".join(cmd_parts), config=cfg)

    if json_output:
        _emit_json(report.model_dump())
    else:
        sys.stdout.write(f"{_format_run_human(report)}\n")

    raise typer.Exit(report.exit_code)


@app.command("ast-check")
def cmd_ast_check(
    paths: Annotated[
        list[Path] | None, typer.Argument(help="Test files or directories to inspect.")
    ] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Statically audit test files for AST-level reward-hacking patterns."""
    root = Path.cwd()
    cfg = load_config(root)
    violations = check_paths_ast(root, paths=list(paths or []), config=cfg)
    exit_code = EXIT_OK if not violations else EXIT_CONTRACT_FAILURE

    if json_output:
        _emit_json(
            {
                "ok": len(violations) == 0,
                "exit_code": exit_code,
                "violation_count": len(violations),
                "violations": [v.model_dump() for v in violations],
            }
        )
    else:
        if not violations:
            console.print("[green]AST CHECK PASSED[/green]: no reward-hacking patterns found.")
        else:
            table = Table(title=f"AST Guard Violations ({len(violations)})")
            table.add_column("Code", style="red")
            table.add_column("Location")
            table.add_column("Message")
            for v in violations:
                table.add_row(v.code, f"{v.path}:{v.line}", v.message)
            console.print(table)

    raise typer.Exit(exit_code)


@app.command("audit")
def cmd_audit(
    last: Annotated[int, typer.Option("--last", help="Number of recent events to show.")] = 20,
    json_output: Annotated[bool, typer.Option("--json", help="Emit JSON output.")] = False,
) -> None:
    """Summarize .rigproof/events/*.jsonl execution trajectory and tamper attempts."""
    root = Path.cwd()
    cfg = load_config(root)
    summary = summarize_audit(root, last=last, config=cfg)

    if json_output:
        _emit_json(summary)
    else:
        sys.stdout.write(f"{_format_audit_human(summary)}\n")

    exit_code = EXIT_OK if summary["integrity_ok"] else EXIT_TAMPER_DETECTED
    raise typer.Exit(exit_code)
