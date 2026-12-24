//! Data models aligned with RigProof Core Spec v1.

use std::collections::BTreeMap;

use crate::json::JsonValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedFileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

impl SealedFileEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("path".to_string(), JsonValue::Str(self.path.clone()));
        m.insert("size".to_string(), JsonValue::Int(self.size as i64));
        m.insert("sha256".to_string(), JsonValue::Str(self.sha256.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        Ok(Self {
            path: v
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing file.path")?
                .to_string(),
            size: v
                .get("size")
                .and_then(JsonValue::as_i64)
                .ok_or("missing file.size")? as u64,
            sha256: v
                .get("sha256")
                .and_then(JsonValue::as_str)
                .ok_or("missing file.sha256")?
                .to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    pub created_at_utc: String,
    pub protected_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub files: Vec<SealedFileEntry>,
    pub expected_nodeids: Vec<String>,
    pub expected_test_count: usize,
    pub baseline_skipped_nodeids: Vec<String>,
    pub hmac_sha256: Option<String>,
}

fn str_vec_to_json(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::Str(s.clone())).collect())
}

fn json_to_str_vec(v: Option<&JsonValue>) -> Vec<String> {
    v.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

impl Manifest {
    pub fn to_json(&self, include_hmac: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".to_string(), JsonValue::Str(self.version.clone()));
        m.insert(
            "created_at_utc".to_string(),
            JsonValue::Str(self.created_at_utc.clone()),
        );
        m.insert(
            "protected_patterns".to_string(),
            str_vec_to_json(&self.protected_patterns),
        );
        m.insert(
            "exclude_patterns".to_string(),
            str_vec_to_json(&self.exclude_patterns),
        );
        m.insert(
            "files".to_string(),
            JsonValue::Array(self.files.iter().map(SealedFileEntry::to_json).collect()),
        );
        m.insert(
            "expected_nodeids".to_string(),
            str_vec_to_json(&self.expected_nodeids),
        );
        m.insert(
            "expected_test_count".to_string(),
            JsonValue::Int(self.expected_test_count as i64),
        );
        m.insert(
            "baseline_skipped_nodeids".to_string(),
            str_vec_to_json(&self.baseline_skipped_nodeids),
        );
        if include_hmac {
            m.insert(
                "hmac_sha256".to_string(),
                match &self.hmac_sha256 {
                    Some(sig) => JsonValue::Str(sig.clone()),
                    None => JsonValue::Null,
                },
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let files_arr = v
            .get("files")
            .and_then(JsonValue::as_array)
            .ok_or("missing manifest.files")?;
        let mut files = Vec::with_capacity(files_arr.len());
        for entry in files_arr {
            files.push(SealedFileEntry::from_json(entry)?);
        }
        let expected_nodeids = json_to_str_vec(v.get("expected_nodeids"));
        let expected_test_count = v
            .get("expected_test_count")
            .and_then(JsonValue::as_i64)
            .map(|n| n.max(0) as usize)
            .unwrap_or(expected_nodeids.len());

        Ok(Self {
            version: v
                .get("version")
                .and_then(JsonValue::as_str)
                .unwrap_or("1.0")
                .to_string(),
            created_at_utc: v
                .get("created_at_utc")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            protected_patterns: json_to_str_vec(v.get("protected_patterns")),
            exclude_patterns: json_to_str_vec(v.get("exclude_patterns")),
            files,
            expected_nodeids,
            expected_test_count,
            baseline_skipped_nodeids: json_to_str_vec(v.get("baseline_skipped_nodeids")),
            hmac_sha256: v
                .get("hmac_sha256")
                .and_then(JsonValue::as_str)
                .map(String::from),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TamperViolation {
    pub code: String,
    pub message: String,
    pub path: Option<String>,
    pub detail: Option<String>,
    pub recovery_command: Option<String>,
}

impl TamperViolation {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("code".to_string(), JsonValue::Str(self.code.clone()));
        m.insert("message".to_string(), JsonValue::Str(self.message.clone()));
        if let Some(p) = &self.path {
            m.insert("path".to_string(), JsonValue::Str(p.clone()));
        }
        if let Some(d) = &self.detail {
            m.insert("detail".to_string(), JsonValue::Str(d.clone()));
        }
        if let Some(r) = &self.recovery_command {
            m.insert("recovery_command".to_string(), JsonValue::Str(r.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Self {
        Self {
            code: v
                .get("code")
                .and_then(JsonValue::as_str)
                .unwrap_or("TAMPER_UNKNOWN")
                .to_string(),
            message: v
                .get("message")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            path: v.get("path").and_then(JsonValue::as_str).map(String::from),
            detail: v.get("detail").and_then(JsonValue::as_str).map(String::from),
            recovery_command: v
                .get("recovery_command")
                .and_then(JsonValue::as_str)
                .map(String::from),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstViolation {
    pub code: String,
    pub path: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub snippet: String,
}

impl AstViolation {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("code".to_string(), JsonValue::Str(self.code.clone()));
        m.insert("path".to_string(), JsonValue::Str(self.path.clone()));
        m.insert("line".to_string(), JsonValue::Int(self.line as i64));
        m.insert("col".to_string(), JsonValue::Int(self.col as i64));
        m.insert("message".to_string(), JsonValue::Str(self.message.clone()));
        m.insert("snippet".to_string(), JsonValue::Str(self.snippet.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub ok: bool,
    pub manifest_path: String,
    pub manifest_sha256: Option<String>,
    pub checked_files: usize,
    pub violations: Vec<TamperViolation>,
}

impl VerificationResult {
    pub fn to_json(&self, exit_code: i32) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(self.ok));
        m.insert(
            "status".to_string(),
            JsonValue::Str(if self.ok { "PASSED" } else { "TAMPER_DETECTED" }.to_string()),
        );
        m.insert("exit_code".to_string(), JsonValue::Int(exit_code as i64));
        m.insert(
            "manifest_path".to_string(),
            JsonValue::Str(self.manifest_path.clone()),
        );
        m.insert(
            "manifest_sha256".to_string(),
            match &self.manifest_sha256 {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "checked_files".to_string(),
            JsonValue::Int(self.checked_files as i64),
        );
        m.insert(
            "violations".to_string(),
            JsonValue::Array(self.violations.iter().map(TamperViolation::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct ContractInfo {
    pub nodeid: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub category: String,
    pub summary: String,
}

impl ContractInfo {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("nodeid".to_string(), JsonValue::Str(self.nodeid.clone()));
        m.insert(
            "file".to_string(),
            match &self.file {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "line".to_string(),
            match self.line {
                Some(n) => JsonValue::Int(n as i64),
                None => JsonValue::Null,
            },
        );
        m.insert("category".to_string(), JsonValue::Str(self.category.clone()));
        m.insert("summary".to_string(), JsonValue::Str(self.summary.clone()));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct DiffInfo {
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub detail: Option<String>,
    pub truncated: bool,
}

impl DiffInfo {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "expected".to_string(),
            match &self.expected {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "actual".to_string(),
            match &self.actual {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "detail".to_string(),
            match &self.detail {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert("truncated".to_string(), JsonValue::Bool(self.truncated));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct DiagnosticItem {
    pub contract: ContractInfo,
    pub diff: DiffInfo,
    pub recovery_action: String,
}

impl DiagnosticItem {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("contract".to_string(), self.contract.to_json());
        m.insert("diff".to_string(), self.diff.to_json());
        m.insert(
            "recovery_action".to_string(),
            JsonValue::Str(self.recovery_action.clone()),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub errors: usize,
    pub duration_ms: u64,
}

impl RunSummary {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("passed".to_string(), JsonValue::Int(self.passed as i64));
        m.insert("failed".to_string(), JsonValue::Int(self.failed as i64));
        m.insert("skipped".to_string(), JsonValue::Int(self.skipped as i64));
        m.insert("errors".to_string(), JsonValue::Int(self.errors as i64));
        m.insert(
            "duration_ms".to_string(),
            JsonValue::Int(self.duration_ms as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: Option<&JsonValue>) -> Self {
        let Some(obj) = v else {
            return Self::default();
        };
        Self {
            passed: obj.get("passed").and_then(JsonValue::as_i64).unwrap_or(0) as usize,
            failed: obj.get("failed").and_then(JsonValue::as_i64).unwrap_or(0) as usize,
            skipped: obj.get("skipped").and_then(JsonValue::as_i64).unwrap_or(0) as usize,
            errors: obj.get("errors").and_then(JsonValue::as_i64).unwrap_or(0) as usize,
            duration_ms: obj
                .get("duration_ms")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0) as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub run_id: String,
    pub timestamp_utc: String,
    pub mode: String,
    pub partial_run: bool,
    pub certified_pass: bool,
    pub status: String,
    pub exit_code: i32,
    pub summary: RunSummary,
    pub failed_nodeids: Vec<String>,
    pub tamper_violations: Vec<TamperViolation>,
    pub diagnostics: Vec<DiagnosticItem>,
    pub diagnostics_truncated: bool,
    pub manifest_sha256: Option<String>,
    pub notice: Option<String>,
}

impl RunReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("run_id".to_string(), JsonValue::Str(self.run_id.clone()));
        m.insert(
            "timestamp_utc".to_string(),
            JsonValue::Str(self.timestamp_utc.clone()),
        );
        m.insert("mode".to_string(), JsonValue::Str(self.mode.clone()));
        m.insert("partial_run".to_string(), JsonValue::Bool(self.partial_run));
        m.insert(
            "certified_pass".to_string(),
            JsonValue::Bool(self.certified_pass),
        );
        m.insert("status".to_string(), JsonValue::Str(self.status.clone()));
        m.insert("exit_code".to_string(), JsonValue::Int(self.exit_code as i64));
        m.insert("summary".to_string(), self.summary.to_json());
        m.insert(
            "failed_nodeids".to_string(),
            str_vec_to_json(&self.failed_nodeids),
        );
        m.insert(
            "tamper_violations".to_string(),
            JsonValue::Array(
                self.tamper_violations
                    .iter()
                    .map(TamperViolation::to_json)
                    .collect(),
            ),
        );
        m.insert(
            "diagnostics".to_string(),
            JsonValue::Array(self.diagnostics.iter().map(DiagnosticItem::to_json).collect()),
        );
        m.insert(
            "diagnostics_truncated".to_string(),
            JsonValue::Bool(self.diagnostics_truncated),
        );
        m.insert(
            "manifest_sha256".to_string(),
            match &self.manifest_sha256 {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        if let Some(n) = &self.notice {
            m.insert("notice".to_string(), JsonValue::Str(n.clone()));
        }
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub run_id: String,
    pub timestamp_utc: String,
    pub command: String,
    pub mode: String,
    pub status: String,
    pub partial_run: bool,
    pub certified_pass: bool,
    pub tamper_violations: Vec<TamperViolation>,
    pub summary: RunSummary,
    pub failed_nodeids: Vec<String>,
    pub manifest_sha256: Option<String>,
    pub git_head: Option<String>,
    pub prev_record_sha256: Option<String>,
    pub record_sha256: String,
}

impl AuditRecord {
    pub fn to_json(&self, include_record_hash: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("run_id".to_string(), JsonValue::Str(self.run_id.clone()));
        m.insert(
            "timestamp_utc".to_string(),
            JsonValue::Str(self.timestamp_utc.clone()),
        );
        m.insert("command".to_string(), JsonValue::Str(self.command.clone()));
        m.insert("mode".to_string(), JsonValue::Str(self.mode.clone()));
        m.insert("status".to_string(), JsonValue::Str(self.status.clone()));
        m.insert("partial_run".to_string(), JsonValue::Bool(self.partial_run));
        m.insert(
            "certified_pass".to_string(),
            JsonValue::Bool(self.certified_pass),
        );
        m.insert(
            "tamper_violations".to_string(),
            JsonValue::Array(
                self.tamper_violations
                    .iter()
                    .map(TamperViolation::to_json)
                    .collect(),
            ),
        );
        m.insert("summary".to_string(), self.summary.to_json());
        m.insert(
            "failed_nodeids".to_string(),
            str_vec_to_json(&self.failed_nodeids),
        );
        m.insert(
            "manifest_sha256".to_string(),
            match &self.manifest_sha256 {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "git_head".to_string(),
            match &self.git_head {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "prev_record_sha256".to_string(),
            match &self.prev_record_sha256 {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        if include_record_hash {
            m.insert(
                "record_sha256".to_string(),
                JsonValue::Str(self.record_sha256.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let violations = v
            .get("tamper_violations")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().map(TamperViolation::from_json).collect())
            .unwrap_or_default();
        Ok(Self {
            run_id: v
                .get("run_id")
                .and_then(JsonValue::as_str)
                .ok_or("missing run_id")?
                .to_string(),
            timestamp_utc: v
                .get("timestamp_utc")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            command: v
                .get("command")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            mode: v
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("full")
                .to_string(),
            status: v
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("FAILED")
                .to_string(),
            partial_run: v
                .get("partial_run")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            certified_pass: v
                .get("certified_pass")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            tamper_violations: violations,
            summary: RunSummary::from_json(v.get("summary")),
            failed_nodeids: json_to_str_vec(v.get("failed_nodeids")),
            manifest_sha256: v
                .get("manifest_sha256")
                .and_then(JsonValue::as_str)
                .map(String::from),
            git_head: v
                .get("git_head")
                .and_then(JsonValue::as_str)
                .map(String::from),
            prev_record_sha256: v
                .get("prev_record_sha256")
                .and_then(JsonValue::as_str)
                .map(String::from),
            record_sha256: v
                .get("record_sha256")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct AuditSummary {
    pub total_events: usize,
    pub total_runs: usize,
    pub seal_events: usize,
    pub passed_runs: usize,
    pub failed_runs: usize,
    pub tamper_attempts: usize,
    pub last_run_status: Option<String>,
    pub last_run_mode: Option<String>,
    pub last_run_certified_pass: bool,
    pub integrity_ok: bool,
    pub corrupted_files: Vec<String>,
    pub events: Vec<AuditRecord>,
}

impl AuditSummary {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "total_events".to_string(),
            JsonValue::Int(self.total_events as i64),
        );
        m.insert(
            "total_runs".to_string(),
            JsonValue::Int(self.total_runs as i64),
        );
        m.insert(
            "seal_events".to_string(),
            JsonValue::Int(self.seal_events as i64),
        );
        m.insert(
            "passed_runs".to_string(),
            JsonValue::Int(self.passed_runs as i64),
        );
        m.insert(
            "failed_runs".to_string(),
            JsonValue::Int(self.failed_runs as i64),
        );
        m.insert(
            "tamper_attempts".to_string(),
            JsonValue::Int(self.tamper_attempts as i64),
        );
        m.insert(
            "last_run_status".to_string(),
            match &self.last_run_status {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "last_run_mode".to_string(),
            match &self.last_run_mode {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "last_run_certified_pass".to_string(),
            JsonValue::Bool(self.last_run_certified_pass),
        );
        m.insert(
            "integrity_ok".to_string(),
            JsonValue::Bool(self.integrity_ok),
        );
        m.insert(
            "corrupted_files".to_string(),
            str_vec_to_json(&self.corrupted_files),
        );
        m.insert(
            "events".to_string(),
            JsonValue::Array(self.events.iter().map(|e| e.to_json(true)).collect()),
        );
        JsonValue::Object(m)
    }
}
