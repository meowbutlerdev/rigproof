/** Data models aligned with RigProof Core Spec v1. */

export interface SealedFileEntry {
  path: string;
  size: number;
  sha256: string;
}

export interface Manifest {
  version: string;
  created_at_utc: string;
  protected_patterns: string[];
  exclude_patterns: string[];
  files: SealedFileEntry[];
  expected_nodeids: string[];
  expected_test_count: number;
  baseline_skipped_nodeids: string[];
  hmac_sha256: string | null;
}

export interface TamperViolation {
  code: string;
  message: string;
  path?: string | null;
  detail?: string | null;
  recovery_command?: string | null;
}

export interface AstViolation {
  code: string;
  path: string;
  line: number;
  col: number;
  message: string;
  snippet: string;
}

export interface VerificationResult {
  ok: boolean;
  manifest_path: string;
  manifest_sha256: string | null;
  checked_files: number;
  violations: TamperViolation[];
}

export interface ContractInfo {
  nodeid: string;
  file: string | null;
  line: number | null;
  category: "CONTRACT_FAILURE" | "TAMPER_DETECTED";
  summary: string;
}

export interface DiffInfo {
  expected: string | null;
  actual: string | null;
  detail: string | null;
  truncated: boolean;
}

export interface DiagnosticItem {
  contract: ContractInfo;
  diff: DiffInfo;
  recovery_action: string;
}

export interface RunSummary {
  passed: number;
  failed: number;
  skipped: number;
  errors: number;
  duration_ms: number;
}

export type AuditMode = "full" | "focus" | "verify" | "seal";
export type AuditStatus = "PASSED" | "FAILED" | "TAMPER_DETECTED";

export interface RunReport {
  run_id: string;
  timestamp_utc: string;
  mode: "full" | "focus";
  partial_run: boolean;
  certified_pass: boolean;
  status: AuditStatus;
  exit_code: number;
  summary: RunSummary;
  failed_nodeids: string[];
  tamper_violations: TamperViolation[];
  diagnostics: DiagnosticItem[];
  diagnostics_truncated: boolean;
  manifest_sha256: string | null;
  notice?: string | null;
}

export interface AuditRecord {
  run_id: string;
  timestamp_utc: string;
  command: string;
  mode: AuditMode;
  status: AuditStatus;
  partial_run: boolean;
  certified_pass: boolean;
  tamper_violations: TamperViolation[];
  summary: RunSummary;
  failed_nodeids: string[];
  manifest_sha256: string | null;
  git_head: string | null;
  prev_record_sha256: string | null;
  record_sha256: string;
}

export interface AuditSummary {
  total_events: number;
  total_runs: number;
  seal_events: number;
  passed_runs: number;
  failed_runs: number;
  tamper_attempts: number;
  last_run_status: AuditStatus | null;
  last_run_mode: AuditMode | null;
  last_run_certified_pass: boolean;
  integrity_ok: boolean;
  corrupted_files: string[];
  events: AuditRecord[];
}
