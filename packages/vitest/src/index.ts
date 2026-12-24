/** @rigproof/vitest: Tamper-evident sealed Vitest runner for AI coding agents. */

export const VERSION = "0.1.0";

export const EXIT_OK = 0;
export const EXIT_CONTRACT_FAILURE = 1;
export const EXIT_USAGE_ERROR = 2;
export const EXIT_TAMPER_DETECTED = 10;

export * from "./models.ts";
export * from "./config.ts";
export * from "./core/canonical.ts";
export * from "./core/manifest.ts";
export * from "./core/verifier.ts";
export * from "./core/sanitizer.ts";
export * from "./core/ast_guard.ts";
export * from "./core/telemetry.ts";
export * from "./runner/diagnostics.ts";
export * from "./runner/executor.ts";
