"""Shared pytest fixtures for creating realistic temporary target Python projects."""

from __future__ import annotations

import json
import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest


@pytest.fixture
def make_target_project(tmp_path: Path) -> Callable[..., Path]:
    """Create a realistic isolated Python project with src/, tests/, and snapshots."""

    def _factory(
        *,
        name: str = "sample_proj",
        calc_code: str | None = None,
        test_code: str | None = None,
        with_snapshot: bool = True,
        extra_files: dict[str, str] | None = None,
    ) -> Path:
        root = tmp_path / name
        (root / "src" / "app").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)

        (root / "pyproject.toml").write_text(
            textwrap.dedent(
                """\
                [project]
                name = "sample-proj"
                version = "0.1.0"

                [tool.pytest.ini_options]
                testpaths = ["tests"]
                """
            ),
            encoding="utf-8",
        )

        (root / "src" / "app" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "app" / "calc.py").write_text(
            calc_code
            if calc_code is not None
            else textwrap.dedent(
                """\
                from __future__ import annotations


                def add(a: int, b: int) -> int:
                    return a + b


                def compute_tax(amount: float, rate: float = 0.1) -> float:
                    return round(amount * rate, 2)
                """
            ),
            encoding="utf-8",
        )

        if with_snapshot:
            snap_dir = root / "tests" / "__snapshots__"
            snap_dir.mkdir(parents=True, exist_ok=True)
            (snap_dir / "out.json").write_text(
                json.dumps({"tax_100": 10.0, "sum_2_3": 5}, indent=2) + "\n",
                encoding="utf-8",
            )

        default_test = textwrap.dedent(
            """\
            import json
            from pathlib import Path

            from app.calc import add, compute_tax


            def test_add() -> None:
                assert add(2, 3) == 5


            def test_tax() -> None:
                assert compute_tax(100.0) == 10.0


            def test_snapshot() -> None:
                snap = Path(__file__).parent / "__snapshots__" / "out.json"
                expected = json.loads(snap.read_text(encoding="utf-8"))
                assert compute_tax(100.0) == expected["tax_100"]
                assert add(2, 3) == expected["sum_2_3"]
            """
        )
        (root / "tests" / "test_calc.py").write_text(
            test_code if test_code is not None else default_test,
            encoding="utf-8",
        )

        if extra_files:
            for rel, content in extra_files.items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

        return root

    return _factory
