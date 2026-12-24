//! Tamper-evident hash-chained `.rigproof/events/*.jsonl` audit telemetry.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{load_config, RigproofCargoConfig};
use crate::crypto::{generate_run_id, sha256_bytes, timing_safe_eq_hex, utc_now_iso};
use crate::json::{parse_json, JsonValue};
use crate::models::{
    AuditRecord, AuditSummary, RunReport, RunSummary, TamperViolation, VerificationResult,
};

pub fn compute_record_hash_json(val: &JsonValue) -> String {
    let mut map = val.as_object().cloned().unwrap_or_default();
    map.remove("record_sha256");
    sha256_bytes(&JsonValue::Object(map).to_canonical_bytes())
}

pub fn compute_record_hash(record: &AuditRecord) -> String {
    sha256_bytes(&record.to_json(false).to_canonical_bytes())
}

/// Read `.git/HEAD` directly without spawning `git` (supports worktrees and packed-refs).
pub fn read_git_head_direct(project_root: &Path) -> Option<String> {
    let mut git_dir = project_root.join(".git");
    if git_dir.is_file() {
        let raw = fs::read_to_string(&git_dir).ok()?;
        let rel = raw.trim().strip_prefix("gitdir:")?.trim();
        let candidate = Path::new(rel);
        git_dir = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            project_root.join(candidate)
        };
    }
    let head_file = git_dir.join("HEAD");
    if !head_file.is_file() {
        return None;
    }
    let content = fs::read_to_string(&head_file).ok()?;
    let trimmed = content.trim();
    if let Some(ref_path) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_path.trim();
        let ref_file = git_dir.join(ref_rel);
        if ref_file.is_file() {
            let sha = fs::read_to_string(ref_file).ok()?.trim().to_string();
            return if sha.is_empty() { None } else { Some(sha) };
        }
        let packed = git_dir.join("packed-refs");
        if packed.is_file() {
            if let Ok(packed_text) = fs::read_to_string(packed) {
                for line in packed_text.lines() {
                    let l = line.trim();
                    if l.is_empty() || l.starts_with('#') || l.starts_with('^') {
                        continue;
                    }
                    let mut parts = l.split_whitespace();
                    if let (Some(sha), Some(name)) = (parts.next(), parts.next()) {
                        if name == ref_rel {
                            return Some(sha.to_string());
                        }
                    }
                }
            }
        }
        return None;
    }
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn resolve_events_dir(project_root: &Path, config: Option<&RigproofCargoConfig>) -> PathBuf {
    match config {
        Some(c) => project_root.join(&c.events_dir),
        None => project_root.join(load_config(project_root).events_dir),
    }
}

fn list_event_files(events_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(events_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .collect();
    files.sort();
    files
}

fn latest_record_hash(events_dir: &Path) -> Option<String> {
    let files = list_event_files(events_dir);
    let mut records: Vec<(String, String, Option<String>)> = Vec::new();
    let mut referenced: std::collections::HashSet<String> = std::collections::HashSet::new();
    for file in &files {
        let Ok(raw) = fs::read_to_string(file) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(parsed) = parse_json(trimmed) {
                if let Some(sig) = parsed.get("record_sha256").and_then(JsonValue::as_str) {
                    if !sig.is_empty() {
                        let ts = parsed
                            .get("timestamp_utc")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string();
                        let prev = parsed
                            .get("prev_record_sha256")
                            .and_then(JsonValue::as_str)
                            .map(str::to_string);
                        if let Some(ref p) = prev {
                            referenced.insert(p.clone());
                        }
                        records.push((ts, sig.to_string(), prev));
                    }
                }
            }
        }
    }
    let mut tips: Vec<&(String, String, Option<String>)> = records
        .iter()
        .filter(|(_, sig, _)| !referenced.contains(sig))
        .collect();
    if tips.is_empty() {
        tips = records.iter().collect();
    }
    tips.sort_by(|a, b| a.0.cmp(&b.0));
    tips.last().map(|(_, sig, _)| sig.clone())
}

pub fn write_audit_record(
    project_root: &Path,
    mut record: AuditRecord,
    config: Option<&RigproofCargoConfig>,
) -> Option<PathBuf> {
    let events_dir = resolve_events_dir(project_root, config);
    if fs::create_dir_all(&events_dir).is_err() {
        return None;
    }
    if record.prev_record_sha256.is_none() {
        record.prev_record_sha256 = latest_record_hash(&events_dir);
    }
    record.record_sha256 = compute_record_hash(&record);

    let file_path = events_dir.join(format!("{}.jsonl", record.run_id));
    let tmp_path = events_dir.join(format!("{}.jsonl.tmp", record.run_id));
    let line = format!("{}\n", record.to_json(true).to_canonical_string());
    if fs::write(&tmp_path, line.as_bytes()).is_err() {
        return None;
    }
    if fs::rename(&tmp_path, &file_path).is_err() {
        return None;
    }
    Some(file_path)
}

pub fn record_run_event(
    project_root: &Path,
    report: &RunReport,
    command: &str,
    config: Option<&RigproofCargoConfig>,
) {
    let rec = AuditRecord {
        run_id: report.run_id.clone(),
        timestamp_utc: report.timestamp_utc.clone(),
        command: command.to_string(),
        mode: report.mode.clone(),
        status: report.status.clone(),
        partial_run: report.partial_run,
        certified_pass: report.certified_pass,
        tamper_violations: report.tamper_violations.clone(),
        summary: report.summary.clone(),
        failed_nodeids: report.failed_nodeids.clone(),
        manifest_sha256: report.manifest_sha256.clone(),
        git_head: read_git_head_direct(project_root),
        prev_record_sha256: None,
        record_sha256: String::new(),
    };
    let _ = write_audit_record(project_root, rec, config);
}

pub fn record_verify_event(
    project_root: &Path,
    result: &VerificationResult,
    command: &str,
    config: Option<&RigproofCargoConfig>,
) {
    let rec = AuditRecord {
        run_id: generate_run_id(),
        timestamp_utc: utc_now_iso(),
        command: command.to_string(),
        mode: "verify".to_string(),
        status: if result.ok {
            "PASSED"
        } else {
            "TAMPER_DETECTED"
        }
        .to_string(),
        partial_run: false,
        certified_pass: false,
        tamper_violations: result.violations.clone(),
        summary: RunSummary::default(),
        failed_nodeids: Vec::new(),
        manifest_sha256: result.manifest_sha256.clone(),
        git_head: read_git_head_direct(project_root),
        prev_record_sha256: None,
        record_sha256: String::new(),
    };
    let _ = write_audit_record(project_root, rec, config);
}

pub fn record_seal_event(
    project_root: &Path,
    ok: bool,
    manifest_sha256: Option<String>,
    violations: Vec<TamperViolation>,
    config: Option<&RigproofCargoConfig>,
) {
    let rec = AuditRecord {
        run_id: generate_run_id(),
        timestamp_utc: utc_now_iso(),
        command: "cargo rigproof seal".to_string(),
        mode: "seal".to_string(),
        status: if ok { "PASSED" } else { "TAMPER_DETECTED" }.to_string(),
        partial_run: false,
        certified_pass: false,
        tamper_violations: violations,
        summary: RunSummary::default(),
        failed_nodeids: Vec::new(),
        manifest_sha256,
        git_head: read_git_head_direct(project_root),
        prev_record_sha256: None,
        record_sha256: String::new(),
    };
    let _ = write_audit_record(project_root, rec, config);
}

pub fn summarize_audit(
    project_root: &Path,
    last: usize,
    config: Option<&RigproofCargoConfig>,
) -> AuditSummary {
    let events_dir = resolve_events_dir(project_root, config);
    let files = list_event_files(&events_dir);

    let mut raw_entries: Vec<(AuditRecord, String)> = Vec::new();
    let mut corrupted_files: Vec<String> = Vec::new();

    for file in files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.to_string_lossy().to_string());
        let Ok(raw) = fs::read_to_string(&file) else {
            corrupted_files.push(name);
            continue;
        };
        let mut file_corrupt = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(parsed) = parse_json(trimmed) else {
                file_corrupt = true;
                continue;
            };
            let Ok(rec) = AuditRecord::from_json(&parsed) else {
                file_corrupt = true;
                continue;
            };
            let expected_hash = compute_record_hash_json(&parsed);
            if !timing_safe_eq_hex(&rec.record_sha256, &expected_hash) {
                file_corrupt = true;
            }
            raw_entries.push((rec, name.clone()));
        }
        if file_corrupt && !corrupted_files.contains(&name) {
            corrupted_files.push(name);
        }
    }

    let mut ordered_entries: Vec<(AuditRecord, String)> = Vec::with_capacity(raw_entries.len());
    let mut used = vec![false; raw_entries.len()];
    if !raw_entries.is_empty() {
        let mut current_prev: Option<String> = None;
        loop {
            let mut next_idx: Option<usize> = None;
            for (idx, (rec, _)) in raw_entries.iter().enumerate() {
                if used[idx] {
                    continue;
                }
                let matches = match (&current_prev, &rec.prev_record_sha256) {
                    (None, None) => true,
                    (Some(exp), Some(got)) => timing_safe_eq_hex(got, exp),
                    _ => false,
                };
                if matches {
                    next_idx = Some(idx);
                    break;
                }
            }
            let Some(idx) = next_idx else {
                break;
            };
            used[idx] = true;
            current_prev = Some(raw_entries[idx].0.record_sha256.clone());
            ordered_entries.push(raw_entries[idx].clone());
        }
        for (idx, (rec, name)) in raw_entries.iter().enumerate() {
            if !used[idx] {
                if !corrupted_files.contains(name) {
                    corrupted_files.push(name.clone());
                }
                ordered_entries.push((rec.clone(), name.clone()));
            }
        }
    }
    let all_events: Vec<AuditRecord> = ordered_entries.into_iter().map(|(r, _)| r).collect();

    let mut total_runs = 0;
    let mut seal_events = 0;
    let mut passed_runs = 0;
    let mut failed_runs = 0;
    let mut tamper_attempts = 0;
    let mut last_run_status = None;
    let mut last_run_mode = None;
    let mut last_run_certified_pass = false;

    for ev in &all_events {
        if ev.status == "TAMPER_DETECTED" {
            tamper_attempts += 1;
        }
        if ev.mode == "seal" {
            seal_events += 1;
        } else if ev.mode == "full" || ev.mode == "focus" {
            total_runs += 1;
            if ev.status == "PASSED" {
                passed_runs += 1;
            } else if ev.status == "FAILED" {
                failed_runs += 1;
            }
            last_run_status = Some(ev.status.clone());
            last_run_mode = Some(ev.mode.clone());
            last_run_certified_pass = ev.certified_pass;
        }
    }

    let tail = if last == 0 || all_events.len() <= last {
        all_events.clone()
    } else {
        all_events[all_events.len() - last..].to_vec()
    };

    AuditSummary {
        total_events: all_events.len(),
        total_runs,
        seal_events,
        passed_runs,
        failed_runs,
        tamper_attempts,
        last_run_status,
        last_run_mode,
        last_run_certified_pass,
        integrity_ok: corrupted_files.is_empty(),
        corrupted_files,
        events: tail,
    }
}
