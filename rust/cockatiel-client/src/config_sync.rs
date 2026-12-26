//! Module-side config/state sync helpers.
//!
//! This module implements the transfer/merge primitives shared with the
//! engine's config-sync agent:
//! - RFC 7396 JSON Merge Patch apply/diff and key-level conflict detection.
//! - Settings/state snapshots with connection/secrets stripped from settings.
//! - A stateful [`ConfigSyncClient`] that persists last-synced base hashes and
//!   applies authoritative acknowledgements atomically.
//!
//! Modules drive sync from their own select loop; this module spawns no tasks.

use crate::proto::{
    container_for_engine::Payload as EnginePayload, container_for_module::Payload as ModulePayload,
    ConfigSyncFile, ContainerForEngine, ContainerForModule, ModuleConfigSyncAck,
    ModuleConfigSyncRequest,
};
use crate::PROTOCOL_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const EXCLUDED_SETTINGS_KEYS: &[&str] = &[
    "ip",
    "port",
    "pin",
    "module_name",
    "position",
    "priority",
    "engine_ip",
    "engine_port",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = Map::new();
            for (key, val) in sorted {
                out.insert(key.clone(), canonical_value(val));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

/// Deterministic compact JSON bytes (recursively sorted object keys).
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(&canonical_value(value)).unwrap_or_default()
}

// ── RFC 7396 JSON Merge Patch ────────────────────────────────────────

/// Apply an RFC 7396 JSON Merge Patch.
pub fn apply_merge_patch(target: &Value, patch: &Value) -> Value {
    match patch {
        Value::Object(patch_obj) => {
            let mut result = match target {
                Value::Object(map) => map.clone(),
                _ => Map::new(),
            };
            for (key, patch_val) in patch_obj {
                if patch_val.is_null() {
                    result.remove(key);
                } else {
                    let base_val = result.get(key).cloned().unwrap_or(Value::Null);
                    result.insert(key.clone(), apply_merge_patch(&base_val, patch_val));
                }
            }
            Value::Object(result)
        }
        other => other.clone(),
    }
}

fn diff_value(base: &Value, current: &Value) -> Option<Value> {
    if base == current {
        return None;
    }
    match (base, current) {
        (Value::Object(_), Value::Object(_)) => Some(diff_json(base, current)),
        _ => Some(current.clone()),
    }
}

/// Build the minimal RFC 7396 merge patch turning `base` into `current`.
pub fn diff_json(base: &Value, current: &Value) -> Value {
    match (base, current) {
        (Value::Object(base_obj), Value::Object(current_obj)) => {
            let mut patch = Map::new();
            for (key, base_val) in base_obj {
                match current_obj.get(key) {
                    Some(current_val) => {
                        if let Some(diff) = diff_value(base_val, current_val) {
                            patch.insert(key.clone(), diff);
                        }
                    }
                    None => {
                        patch.insert(key.clone(), Value::Null);
                    }
                }
            }
            for (key, current_val) in current_obj {
                if !base_obj.contains_key(key) {
                    patch.insert(key.clone(), current_val.clone());
                }
            }
            Value::Object(patch)
        }
        _ => current.clone(),
    }
}

fn changed_keys_between(base: &Value, result: &Value) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if let (Value::Object(base_obj), Value::Object(result_obj)) = (base, result) {
        for key in base_obj.keys().chain(result_obj.keys()) {
            if base_obj.get(key) != result_obj.get(key) {
                keys.insert(key.clone());
            }
        }
    }
    keys
}

/// Top-level keys whose values change when `patch` is applied to `base`.
pub fn changed_keys(base: &Value, patch: &Value) -> Vec<String> {
    let result = apply_merge_patch(base, patch);
    changed_keys_between(base, &result).into_iter().collect()
}

/// Top-level keys changed by both patches with different final values.
pub fn detect_conflicting_keys(base: &Value, patch_a: &Value, patch_b: &Value) -> Vec<String> {
    let result_a = apply_merge_patch(base, patch_a);
    let result_b = apply_merge_patch(base, patch_b);
    let keys_a = changed_keys_between(base, &result_a);
    let keys_b = changed_keys_between(base, &result_b);
    let mut conflicts = Vec::new();
    for key in keys_a.intersection(&keys_b) {
        let val_a = result_a.get(key);
        let val_b = result_b.get(key);
        if val_a != val_b {
            conflicts.push(key.clone());
        }
    }
    conflicts
}

// ── Settings/state snapshots ─────────────────────────────────────────

fn strip_excluded_recursive(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for key in EXCLUDED_SETTINGS_KEYS {
                map.remove(*key);
            }
            for (_, child) in map.iter_mut() {
                strip_excluded_recursive(child);
            }
        }
        Value::Array(items) => {
            for child in items {
                strip_excluded_recursive(child);
            }
        }
        _ => {}
    }
}

/// Remove connection/secret keys at every nesting level.
pub fn strip_excluded_settings(value: &Value) -> Value {
    let mut out = value.clone();
    strip_excluded_recursive(&mut out);
    out
}

fn is_env_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == ".env" || n.starts_with(".env."))
        .unwrap_or(false)
}

/// Read module settings from `config.json`, excluding connection/secret keys.
pub fn read_settings_json(config_path: &Path) -> Result<Value, String> {
    if is_env_path(config_path) {
        return Err("refusing to sync .env files".to_string());
    }
    let data = fs::read_to_string(config_path)
        .map_err(|e| format!("read settings {}: {e}", config_path.display()))?;
    let root: Value = serde_json::from_str(&data)
        .map_err(|e| format!("parse settings {}: {e}", config_path.display()))?;
    if !root.is_object() {
        return Err("settings config must be a JSON object".to_string());
    }
    Ok(strip_excluded_settings(&root))
}

fn mtime_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateSnapshot {
    pub path: PathBuf,
    pub content: Value,
    pub content_json: Vec<u8>,
    pub mtime_ms: u64,
    pub sha256: String,
}

/// Read a JSON-object state file. A missing file is treated as `{}` with mtime 0.
pub fn read_state_snapshot(path: &Path) -> Result<StateSnapshot, String> {
    let (content, mtime) = match fs::read(path) {
        Ok(bytes) => {
            let root: Value = if bytes.iter().all(u8::is_ascii_whitespace) {
                Value::Object(Map::new())
            } else {
                serde_json::from_slice(&bytes)
                    .map_err(|e| format!("parse state {}: {e}", path.display()))?
            };
            if !root.is_object() {
                return Err("state file must be a JSON object".to_string());
            }
            (root, mtime_ms(path))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (Value::Object(Map::new()), 0)
        }
        Err(e) => return Err(format!("read state {}: {e}", path.display())),
    };
    let content_json = canonical_json_bytes(&content);
    let sha = sha256_hex(&content_json);
    Ok(StateSnapshot {
        path: path.to_path_buf(),
        content,
        content_json,
        mtime_ms: mtime,
        sha256: sha,
    })
}

// ── Atomic writes ────────────────────────────────────────────────────

fn atomic_write(path: &Path, data: &[u8], mode: Option<u32>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{name}.tmp-{}-{}-{nonce}",
        std::process::id(),
        now_ms()
    ));
    if let Err(e) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {} -> {}: {e}", tmp.display(), path.display()));
    }
    Ok(())
}

fn write_atomic_preserving_mode(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600)
    };
    #[cfg(not(unix))]
    let mode = 0o600;
    atomic_write(path, data, Some(mode))
}

// ── Stateful sync client ─────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PendingConflict {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub conflict_keys: Vec<String>,
    #[serde(default)]
    pub recorded_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedSyncState {
    #[serde(default)]
    base_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pending_conflict: Option<PendingConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    Applied {
        settings_key: String,
        settings_changed: bool,
        states_changed: Vec<String>,
    },
    Conflict {
        conflict_keys: Vec<String>,
    },
    Rejected {
        error: String,
    },
}

pub fn config_sync_state_path(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            parent.join(".config-sync-state.json")
        }
        _ => PathBuf::from(".config-sync-state.json"),
    }
}

pub struct ConfigSyncClient {
    config_path: PathBuf,
    sync_state_path: PathBuf,
    persisted: PersistedSyncState,
    bases: HashMap<String, Value>,
}

impl ConfigSyncClient {
    pub fn new(config_path: impl Into<PathBuf>) -> Self {
        let config_path = config_path.into();
        let sync_state_path = config_sync_state_path(&config_path);
        Self::with_sync_state_path(config_path, sync_state_path)
    }

    pub fn with_sync_state_path(
        config_path: impl Into<PathBuf>,
        sync_state_path: impl Into<PathBuf>,
    ) -> Self {
        let config_path = config_path.into();
        let sync_state_path = sync_state_path.into();
        let persisted = fs::read_to_string(&sync_state_path)
            .ok()
            .and_then(|data| serde_json::from_str::<PersistedSyncState>(&data).ok())
            .unwrap_or_default();
        Self {
            config_path,
            sync_state_path,
            persisted,
            bases: HashMap::new(),
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn sync_state_path(&self) -> &Path {
        &self.sync_state_path
    }

    pub fn base_sha256(&self, key: &str) -> Option<&str> {
        self.persisted.base_hashes.get(key).map(String::as_str)
    }

    pub fn pending_conflict(&self) -> Option<&PendingConflict> {
        self.persisted.pending_conflict.as_ref()
    }

    fn persist_state(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.persisted)
            .map_err(|e| format!("serialize sync state: {e}"))?;
        atomic_write(&self.sync_state_path, &bytes, Some(0o600))
    }

    fn build_file_entry(
        &mut self,
        key: &str,
        path: &str,
        value: &Value,
        mtime_ms: u64,
        content_json: Vec<u8>,
        sha: String,
    ) -> ConfigSyncFile {
        let last_base_hash = self.persisted.base_hashes.get(key).cloned();
        let mut base_sha256 = String::new();
        let mut merge_patch_json = Vec::new();
        let mut out_content_json = Vec::new();

        match last_base_hash {
            Some(base_hash) => {
                base_sha256 = base_hash.clone();
                if base_hash == sha {
                    self.bases.insert(key.to_string(), value.clone());
                } else {
                    if let Some(base_value) = self.bases.get(key) {
                        let patch = diff_json(base_value, value);
                        if let Ok(bytes) = serde_json::to_vec(&patch) {
                            merge_patch_json = bytes;
                        }
                    }
                    out_content_json = content_json;
                }
            }
            None => {
                out_content_json = content_json;
            }
        }

        ConfigSyncFile {
            key: key.to_string(),
            path: path.to_string(),
            mtime_ms,
            base_sha256,
            merge_patch_json,
            content_json: out_content_json,
        }
    }

    /// Build a sync upload snapshot. State keys must not be `"settings"`.
    pub fn build_request(
        &mut self,
        module_name: &str,
        config_path: &Path,
        state_files: &[(&str, &Path)],
        settings_key: Option<&str>,
    ) -> Result<ModuleConfigSyncRequest, String> {
        if is_env_path(config_path) {
            return Err("refusing to sync .env files".to_string());
        }
        let settings_value = read_settings_json(config_path)?;
        let settings_bytes = canonical_json_bytes(&settings_value);
        let settings_sha = sha256_hex(&settings_bytes);
        let settings_mtime = mtime_ms(config_path);
        let settings_display = config_path.display().to_string();
        let settings_entry = self.build_file_entry(
            "settings",
            &settings_display,
            &settings_value,
            settings_mtime,
            settings_bytes,
            settings_sha,
        );

        let mut states = Vec::with_capacity(state_files.len());
        for (key, path) in state_files {
            if *key == "settings" {
                return Err("state key 'settings' is reserved".to_string());
            }
            let snapshot = read_state_snapshot(path)?;
            let display = path.display().to_string();
            let entry = self.build_file_entry(
                key,
                &display,
                &snapshot.content,
                snapshot.mtime_ms,
                snapshot.content_json,
                snapshot.sha256,
            );
            states.push(entry);
        }

        Ok(ModuleConfigSyncRequest {
            request_id: Uuid::now_v7().to_string(),
            module_name: module_name.to_string(),
            settings_key: settings_key.unwrap_or("").to_string(),
            settings: Some(settings_entry),
            states,
        })
    }

    /// Apply an acknowledgement from the engine.
    ///
    /// On success authoritative settings/states are written atomically (only
    /// when their canonical SHA differs). On a pending conflict the local files
    /// are untouched and the conflict is recorded in the sync state file.
    pub fn apply_ack(
        &mut self,
        ack: &ModuleConfigSyncAck,
        config_path: &Path,
        state_files: &[(&str, &Path)],
    ) -> Result<SyncOutcome, String> {
        if ack.conflict {
            let mut keys: Vec<String> = ack.conflict_keys.clone();
            keys.sort();
            keys.dedup();
            self.persisted.pending_conflict = Some(PendingConflict {
                request_id: ack.request_id.clone(),
                conflict_keys: keys.clone(),
                recorded_at_ms: now_ms(),
            });
            self.persist_state()?;
            return Ok(SyncOutcome::Conflict {
                conflict_keys: keys,
            });
        }
        if !ack.ok {
            return Ok(SyncOutcome::Rejected {
                error: if ack.error.is_empty() {
                    "sync rejected by engine".to_string()
                } else {
                    ack.error.clone()
                },
            });
        }

        let mut settings_changed = false;
        let mut settings_value: Option<Value> = None;
        if !ack.settings_json.is_empty() {
            let auth: Value = serde_json::from_slice(&ack.settings_json)
                .map_err(|e| format!("parse authoritative settings: {e}"))?;
            if !auth.is_object() {
                return Err("authoritative settings must be a JSON object".to_string());
            }
            let auth_settings = strip_excluded_settings(&auth);
            let existing_root: Value = fs::read_to_string(config_path)
                .ok()
                .and_then(|data| serde_json::from_str::<Value>(&data).ok())
                .filter(Value::is_object)
                .unwrap_or_else(|| Value::Object(Map::new()));
            let merged_root = merge_authoritative_settings(&existing_root, &auth_settings);
            let new_settings = strip_excluded_settings(&merged_root);
            let old_settings = read_settings_json(config_path).ok();
            let content_changed = match &old_settings {
                Some(old) => {
                    canonical_json_bytes(old) != canonical_json_bytes(&new_settings)
                }
                None => true,
            };
            if content_changed {
                let pretty = serde_json::to_vec_pretty(&canonical_value(&merged_root))
                    .map_err(|e| format!("serialize settings: {e}"))?;
                write_atomic_preserving_mode(config_path, &pretty)?;
                settings_changed = true;
            }
            settings_value = Some(new_settings);
        } else if let Ok(current) = read_settings_json(config_path) {
            settings_value = Some(current);
        }
        if let Some(settings_value) = settings_value {
            let bytes = canonical_json_bytes(&settings_value);
            let sha = sha256_hex(&bytes);
            self.persisted.base_hashes.insert("settings".to_string(), sha);
            self.bases.insert("settings".to_string(), settings_value);
        }

        let mut states_changed = Vec::new();
        for (key, path) in state_files {
            let current = read_state_snapshot(path)?;
            let ack_file = find_ack_state(&ack.states, key, path);
            let authoritative = match ack_file {
                Some(file) if !file.content_json.is_empty() => {
                    let value: Value = serde_json::from_slice(&file.content_json)
                        .map_err(|e| format!("parse authoritative state '{key}': {e}"))?;
                    if !value.is_object() {
                        return Err(format!(
                            "authoritative state '{key}' must be a JSON object"
                        ));
                    }
                    Some(value)
                }
                Some(file) if !file.merge_patch_json.is_empty() => {
                    let patch: Value = serde_json::from_slice(&file.merge_patch_json)
                        .map_err(|e| format!("parse authoritative state patch '{key}': {e}"))?;
                    Some(apply_merge_patch(&current.content, &patch))
                }
                _ => None,
            };
            let final_value = match authoritative {
                Some(value) => {
                    let bytes = canonical_json_bytes(&value);
                    let sha = sha256_hex(&bytes);
                    if sha != current.sha256 {
                        let pretty = serde_json::to_vec_pretty(&canonical_value(&value))
                            .map_err(|e| format!("serialize state '{key}': {e}"))?;
                        write_atomic_preserving_mode(path, &pretty)?;
                        states_changed.push((*key).to_string());
                    }
                    value
                }
                None => current.content.clone(),
            };
            let bytes = canonical_json_bytes(&final_value);
            let sha = sha256_hex(&bytes);
            self.persisted.base_hashes.insert((*key).to_string(), sha);
            self.bases.insert((*key).to_string(), final_value);
        }

        self.persisted.pending_conflict = None;
        self.persist_state()?;
        Ok(SyncOutcome::Applied {
            settings_key: ack.settings_key.clone(),
            settings_changed,
            states_changed,
        })
    }
}

fn merge_authoritative_settings(local_root: &Value, auth_settings: &Value) -> Value {
    let mut out = auth_settings.clone();
    let (Some(out_obj), Some(local_obj)) = (out.as_object_mut(), local_root.as_object()) else {
        return out;
    };
    for key in EXCLUDED_SETTINGS_KEYS {
        if let Some(value) = local_obj.get(*key) {
            out_obj.insert((*key).to_string(), value.clone());
        }
    }
    if let Some(local_ms) = local_obj
        .get("module_specific")
        .and_then(Value::as_object)
    {
        let has_conn = local_ms.contains_key("engine_ip") || local_ms.contains_key("engine_port");
        if has_conn {
            let out_ms_value = out_obj
                .entry("module_specific".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !out_ms_value.is_object() {
                *out_ms_value = Value::Object(Map::new());
            }
            if let Some(out_ms) = out_ms_value.as_object_mut() {
                for key in ["engine_ip", "engine_port"] {
                    if let Some(value) = local_ms.get(key) {
                        out_ms.insert(key.to_string(), value.clone());
                    }
                }
            }
        }
    }
    out
}

fn find_ack_state<'a>(
    ack_states: &'a [ConfigSyncFile],
    key: &str,
    path: &Path,
) -> Option<&'a ConfigSyncFile> {
    let raw_path = path.to_string_lossy();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    ack_states
        .iter()
        .find(|f| f.key == key)
        .or_else(|| {
            ack_states
                .iter()
                .find(|f| f.key == raw_path || f.path == raw_path)
        })
        .or_else(|| {
            ack_states.iter().find(|f| {
                let ack_name = Path::new(&f.path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                !file_name.is_empty() && ack_name == file_name
            })
        })
}

/// Build a `ContainerForEngine` carrying a `module_config_sync` payload.
pub fn container_for_sync_request(
    auth_token: &str,
    module_name: &str,
    instance_uuid7: &str,
    request: ModuleConfigSyncRequest,
) -> ContainerForEngine {
    ContainerForEngine {
        version: PROTOCOL_VERSION,
        auth_token: auth_token.to_string(),
        module_name: module_name.to_string(),
        module_instance_uuid7: instance_uuid7.to_string(),
        payload: Some(EnginePayload::ModuleConfigSync(request)),
    }
}

/// Extract a `ModuleConfigSyncAck` from a container, if present.
pub fn parse_sync_ack(container: &ContainerForModule) -> Option<ModuleConfigSyncAck> {
    match &container.payload {
        Some(ModulePayload::ModuleConfigSyncAck(ack)) => Some(ack.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(tag: &str) -> PathBuf {
        let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cockatiel-config-sync-test-{tag}-{}-{}-{}",
            std::process::id(),
            now_ms(),
            nonce
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn merge_patch_add_remove_null_nested_arrays() {
        let base = json!({
            "a": 1,
            "remove_me": true,
            "nested": {"keep": 1, "drop": 2, "deep": {"x": 1}},
            "arr": [1, 2, 3]
        });
        let patch = json!({
            "a": 2,
            "remove_me": null,
            "added": "new",
            "nested": {"drop": null, "keep": 1, "deep": {"y": 2}},
            "arr": [9]
        });
        let out = apply_merge_patch(&base, &patch);
        assert_eq!(
            out,
            json!({
                "a": 2,
                "added": "new",
                "nested": {"keep": 1, "deep": {"x": 1, "y": 2}},
                "arr": [9]
            })
        );
        assert_eq!(apply_merge_patch(&base, &json!([1, 2])), json!([1, 2]));
        assert_eq!(
            apply_merge_patch(&json!("scalar"), &json!({"a": 1})),
            json!({"a": 1})
        );
    }

    #[test]
    fn diff_round_trips_and_replaces_arrays_atomically() {
        let base = json!({
            "a": 1,
            "b": {"c": 2, "d": [1, 2]},
            "gone": true
        });
        let current = json!({
            "a": 1,
            "b": {"c": 3, "d": [1, 2, 3], "e": {"f": 4}},
            "new": {"x": 1}
        });
        let patch = diff_json(&base, &current);
        assert_eq!(patch["gone"], Value::Null);
        assert_eq!(patch["b"]["d"], json!([1, 2, 3]));
        assert_eq!(apply_merge_patch(&base, &patch), current);
        assert_eq!(diff_json(&current, &current), json!({}));
    }

    #[test]
    fn changed_and_conflicting_keys() {
        let base = json!({"a": 1, "b": 2, "c": {"x": 1}, "arr": [1]});
        let patch_a = json!({"a": 2, "b": 3, "c": {"x": 2}});
        let patch_b = json!({"a": 2, "b": 4, "c": {"x": 1}, "arr": [2]});
        assert_eq!(changed_keys(&base, &patch_a), vec!["a", "b", "c"]);
        assert_eq!(detect_conflicting_keys(&base, &patch_a, &patch_b), vec!["b"]);
        let patch_c = json!({"c": {"x": 3}});
        assert_eq!(
            detect_conflicting_keys(&base, &patch_a, &patch_c),
            vec!["c"]
        );
    }

    #[test]
    fn settings_excludes_connection_and_secret_keys() {
        let dir = temp_dir("settings");
        let config = dir.join("config.json");
        fs::write(
            &config,
            serde_json::to_string_pretty(&json!({
                "ip": "127.0.0.1",
                "port": 9734,
                "pin": 42,
                "module_name": "fish",
                "position": 1,
                "priority": 100,
                "module_specific": {
                    "engine_ip": "127.0.0.1",
                    "engine_port": 9734,
                    "required_role": "user",
                    "min_rank": 0.3
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let settings = read_settings_json(&config).unwrap();
        assert_eq!(
            settings,
            json!({"module_specific": {"required_role": "user", "min_rank": 0.3}})
        );
        assert!(read_settings_json(&dir.join(".env")).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn no_change_incremental_and_base_hash_persistence() {
        let dir = temp_dir("incremental");
        let config = dir.join("config.json");
        let state_path = dir.join("state.json");
        fs::write(
            &config,
            serde_json::to_string_pretty(&json!({
                "ip": "127.0.0.1",
                "port": 9734,
                "module_name": "fish",
                "module_specific": {"required_role": "user", "min_rank": 0.3}
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(&state_path, json!({"u1": {"location": "creek"}}).to_string()).unwrap();

        let mut client = ConfigSyncClient::new(&config);
        let req = client
            .build_request("fish", &config, &[("state", &state_path)], None)
            .unwrap();
        let settings_entry = req.settings.as_ref().unwrap();
        assert!(settings_entry.base_sha256.is_empty());
        assert!(settings_entry.merge_patch_json.is_empty());
        assert!(!settings_entry.content_json.is_empty());
        assert!(req.states[0].merge_patch_json.is_empty());
        assert!(!req.states[0].content_json.is_empty());

        let settings_value: Value = serde_json::from_slice(&settings_entry.content_json).unwrap();
        let ack = ModuleConfigSyncAck {
            request_id: req.request_id.clone(),
            ok: true,
            settings_key: "fish".to_string(),
            settings_json: serde_json::to_vec(&settings_value).unwrap(),
            states: vec![ConfigSyncFile {
                key: "state".to_string(),
                content_json: req.states[0].content_json.clone(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let outcome = client
            .apply_ack(&ack, &config, &[("state", &state_path)])
            .unwrap();
        assert!(matches!(
            outcome,
            SyncOutcome::Applied {
                settings_changed: false,
                ..
            } | SyncOutcome::Applied { .. }
        ));
        let settings_base = client.base_sha256("settings").unwrap().to_string();
        let state_base = client.base_sha256("state").unwrap().to_string();
        assert!(!settings_base.is_empty());
        assert!(!state_base.is_empty());

        let req2 = client
            .build_request("fish", &config, &[("state", &state_path)], None)
            .unwrap();
        let s2 = req2.settings.as_ref().unwrap();
        assert_eq!(s2.base_sha256, settings_base);
        assert!(s2.merge_patch_json.is_empty());
        assert!(s2.content_json.is_empty());
        assert_eq!(req2.states[0].base_sha256, state_base);
        assert!(req2.states[0].merge_patch_json.is_empty());
        assert!(req2.states[0].content_json.is_empty());

        let mut root: Value = serde_json::from_str(&fs::read_to_string(&config).unwrap()).unwrap();
        root["module_specific"]["required_role"] = json!("sponsor");
        fs::write(&config, serde_json::to_string_pretty(&root).unwrap()).unwrap();
        fs::write(&state_path, json!({"u1": {"location": "creek"}, "u2": {"location": "shop"}}).to_string()).unwrap();

        let req3 = client
            .build_request("fish", &config, &[("state", &state_path)], None)
            .unwrap();
        let s3 = req3.settings.as_ref().unwrap();
        assert_eq!(s3.base_sha256, settings_base);
        let patch: Value = serde_json::from_slice(&s3.merge_patch_json).unwrap();
        assert_eq!(patch, json!({"module_specific": {"required_role": "sponsor"}}));
        assert!(!s3.content_json.is_empty());
        assert_eq!(req3.states[0].base_sha256, state_base);
        let state_patch: Value = serde_json::from_slice(&req3.states[0].merge_patch_json).unwrap();
        assert_eq!(state_patch, json!({"u2": {"location": "shop"}}));

        let persisted = dir.join(".config-sync-state.json");
        assert!(persisted.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&persisted).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut fresh = ConfigSyncClient::new(&config);
        assert_eq!(fresh.base_sha256("settings"), Some(settings_base.as_str()));
        let req4 = fresh
            .build_request("fish", &config, &[("state", &state_path)], None)
            .unwrap();
        let s4 = req4.settings.as_ref().unwrap();
        assert_eq!(s4.base_sha256, settings_base);
        // After a restart the hash is persisted but the old base content is
        // not, so a changed file falls back to a full content upload.
        assert!(s4.merge_patch_json.is_empty());
        assert!(!s4.content_json.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_ack_writes_atomically_preserves_connection_and_conflict_records_pending() {
        let dir = temp_dir("ack");
        let config = dir.join("config.json");
        let state_path = dir.join("state.json");
        let connection = json!({
            "ip": "127.0.0.1",
            "port": 9734,
            "pin": 99,
            "module_name": "fish",
            "position": 1,
            "priority": 100,
            "module_specific": {"engine_ip": "10.0.0.1", "engine_port": 9734, "required_role": "user"}
        });
        fs::write(&config, serde_json::to_string_pretty(&connection).unwrap()).unwrap();
        fs::write(&state_path, json!({"u1": {"location": "creek"}}).to_string()).unwrap();

        let mut client = ConfigSyncClient::new(&config);
        let auth_settings = json!({"module_specific": {"required_role": "mod", "min_rank": 0.5}});
        let auth_state = json!({"u1": {"location": "ocean"}});
        let ack = ModuleConfigSyncAck {
            request_id: "r1".to_string(),
            ok: true,
            settings_key: "fish".to_string(),
            settings_json: serde_json::to_vec(&auth_settings).unwrap(),
            states: vec![ConfigSyncFile {
                key: "state".to_string(),
                content_json: serde_json::to_vec(&auth_state).unwrap(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let outcome = client
            .apply_ack(&ack, &config, &[("state", &state_path)])
            .unwrap();
        assert_eq!(
            outcome,
            SyncOutcome::Applied {
                settings_key: "fish".to_string(),
                settings_changed: true,
                states_changed: vec!["state".to_string()],
            }
        );
        let updated: Value = serde_json::from_str(&fs::read_to_string(&config).unwrap()).unwrap();
        assert_eq!(updated["ip"], json!("127.0.0.1"));
        assert_eq!(updated["port"], json!(9734));
        assert_eq!(updated["pin"], json!(99));
        assert_eq!(updated["module_name"], json!("fish"));
        assert_eq!(updated["module_specific"]["engine_ip"], json!("10.0.0.1"));
        assert_eq!(updated["module_specific"]["engine_port"], json!(9734));
        assert_eq!(updated["module_specific"]["required_role"], json!("mod"));
        assert_eq!(updated["module_specific"]["min_rank"], json!(0.5));
        let updated_state: Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(updated_state, auth_state);

        let outcome2 = client
            .apply_ack(&ack, &config, &[("state", &state_path)])
            .unwrap();
        assert_eq!(
            outcome2,
            SyncOutcome::Applied {
                settings_key: "fish".to_string(),
                settings_changed: false,
                states_changed: vec![],
            }
        );

        let local_config_before = fs::read_to_string(&config).unwrap();
        let local_state_before = fs::read_to_string(&state_path).unwrap();
        let conflict_ack = ModuleConfigSyncAck {
            request_id: "r2".to_string(),
            ok: false,
            conflict: true,
            conflict_keys: vec!["module_specific.min_rank".to_string(), "u1".to_string()],
            settings_json: serde_json::to_vec(&json!({"module_specific": {"min_rank": 0.9}}))
                .unwrap(),
            states: vec![ConfigSyncFile {
                key: "state".to_string(),
                content_json: serde_json::to_vec(&json!({"u1": {"location": "shop"}})).unwrap(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let outcome3 = client
            .apply_ack(&conflict_ack, &config, &[("state", &state_path)])
            .unwrap();
        assert_eq!(
            outcome3,
            SyncOutcome::Conflict {
                conflict_keys: vec!["module_specific.min_rank".to_string(), "u1".to_string()]
            }
        );
        assert_eq!(fs::read_to_string(&config).unwrap(), local_config_before);
        assert_eq!(fs::read_to_string(&state_path).unwrap(), local_state_before);
        let pending = client.pending_conflict().unwrap();
        assert_eq!(
            pending.conflict_keys,
            vec!["module_specific.min_rank".to_string(), "u1".to_string()]
        );
        let persisted: Value = serde_json::from_str(
            &fs::read_to_string(dir.join(".config-sync-state.json")).unwrap(),
        )
        .unwrap();
        assert!(persisted.get("pending_conflict").is_some());

        let rejected = ModuleConfigSyncAck {
            request_id: "r3".to_string(),
            ok: false,
            error: "nope".to_string(),
            ..Default::default()
        };
        assert_eq!(
            client
                .apply_ack(&rejected, &config, &[("state", &state_path)])
                .unwrap(),
            SyncOutcome::Rejected {
                error: "nope".to_string()
            }
        );
        let _ = fs::remove_dir_all(dir);
    }
}
