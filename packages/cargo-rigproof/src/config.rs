//! Configuration loading for `cargo-rigproof`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::json::{parse_json, JsonValue};

pub const DEFAULT_MANIFEST_REL_PATH: &str = ".rigproof/manifest.json";
pub const DEFAULT_EVENTS_REL_DIR: &str = ".rigproof/events";

pub const DEFAULT_PROTECTED_PATTERNS: &[&str] = &[
    "tests/**/*.rs",
    "**/tests/**/*.rs",
    "**/snapshots/**",
    "**/*.snap",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "**/build.rs",
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain.toml",
    "rust-toolchain",
];

pub const DEFAULT_EXCLUDE_PATTERNS: &[&str] = &[
    ".git/**",
    "target/**",
    ".rigproof/**",
];

pub const UNTRACKED_HOOK_PATTERNS: &[&str] = &[
    "build.rs",
    "**/build.rs",
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain.toml",
    "rust-toolchain",
];

#[derive(Debug, Clone)]
pub struct RigproofCargoConfig {
    pub protected_patterns: Vec<String>,
    pub extra_protected_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub manifest_path: String,
    pub events_dir: String,
    pub max_chars: usize,
    pub strict_ast: bool,
}

impl Default for RigproofCargoConfig {
    fn default() -> Self {
        Self {
            protected_patterns: DEFAULT_PROTECTED_PATTERNS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            extra_protected_patterns: Vec::new(),
            exclude_patterns: DEFAULT_EXCLUDE_PATTERNS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            manifest_path: DEFAULT_MANIFEST_REL_PATH.to_string(),
            events_dir: DEFAULT_EVENTS_REL_DIR.to_string(),
            max_chars: 4000,
            strict_ast: false,
        }
    }
}

impl RigproofCargoConfig {
    pub fn all_protected_patterns(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for pat in self
            .protected_patterns
            .iter()
            .chain(self.extra_protected_patterns.iter())
        {
            if seen.insert(pat.clone()) {
                out.push(pat.clone());
            }
        }
        out
    }
}

fn json_string_array(v: Option<&JsonValue>, fallback: Vec<String>) -> Vec<String> {
    match v.and_then(JsonValue::as_array) {
        Some(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                } else {
                    return fallback;
                }
            }
            out
        }
        None => fallback,
    }
}

pub fn load_config(project_root: &Path) -> RigproofCargoConfig {
    let base = RigproofCargoConfig::default();
    let cfg_path = project_root.join("rigproof.config.json");
    if !cfg_path.is_file() {
        return base;
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return base;
    };
    let Ok(parsed) = parse_json(&raw) else {
        return base;
    };
    if parsed.as_object().is_none() {
        return base;
    }

    RigproofCargoConfig {
        protected_patterns: json_string_array(
            parsed.get("protected_patterns"),
            base.protected_patterns,
        ),
        extra_protected_patterns: json_string_array(
            parsed.get("extra_protected_patterns"),
            base.extra_protected_patterns,
        ),
        exclude_patterns: json_string_array(parsed.get("exclude_patterns"), base.exclude_patterns),
        manifest_path: parsed
            .get("manifest_path")
            .and_then(JsonValue::as_str)
            .map(String::from)
            .unwrap_or(base.manifest_path),
        events_dir: parsed
            .get("events_dir")
            .and_then(JsonValue::as_str)
            .map(String::from)
            .unwrap_or(base.events_dir),
        max_chars: parsed
            .get("max_chars")
            .and_then(JsonValue::as_i64)
            .filter(|&n| n > 0)
            .map(|n| n as usize)
            .unwrap_or(base.max_chars),
        strict_ast: parsed
            .get("strict_ast")
            .and_then(JsonValue::as_bool)
            .unwrap_or(base.strict_ast),
    }
}
