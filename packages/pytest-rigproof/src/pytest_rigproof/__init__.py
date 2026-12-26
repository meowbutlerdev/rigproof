"""pytest-rigproof: Tamper-evident sealed pytest runner for AI coding agents."""

from __future__ import annotations

__version__ = "0.1.2"  # x-release-please-version

EXIT_OK = 0
EXIT_CONTRACT_FAILURE = 1
EXIT_USAGE_ERROR = 2
EXIT_TAMPER_DETECTED = 10
