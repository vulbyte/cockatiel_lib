# cockatiel-client

Rust SDK for connecting modules to the Cockatiel engine (`CockatielClient`,
protocol types via `cockatiel_proto`, dev-config helpers).

## Config/state sync (`config_sync`)

`cockatiel_client::config_sync` provides the module-side primitives shared with
the engine's config-sync agent:

- `apply_merge_patch` / `diff_json` — RFC 7396 JSON Merge Patch helpers.
- `changed_keys` / `detect_conflicting_keys` — top-level key-level conflict
  detection between two patches relative to one base.
- `read_settings_json` — settings from a module `config.json` with
  `ip`, `port`, `pin`, `module_name`, `position`, `priority`, `engine_ip`,
  `engine_port` stripped (`.env` is never read).
- `read_state_snapshot` / `sha256_hex` — JSON-object state snapshot with
  canonical content, `mtime_ms` and SHA-256.
- `ConfigSyncClient` — stores last-synced base hashes in
  `.config-sync-state.json` next to `config.json` (atomic `0600`), builds
  `ModuleConfigSyncRequest` uploads (incremental merge patch when the base is
  known, full content fallback), and applies `ModuleConfigSyncAck` atomically.
  On `conflict` it never clobbers local files; it records the pending conflict
  and returns `SyncOutcome::Conflict { conflict_keys }`.
- `container_for_sync_request` / `parse_sync_ack` — container helpers for the
  `module_config_sync` payload tag.

No background task is spawned; drive it from the module's existing select loop:

```rust
let mut sync = ConfigSyncClient::new(CONFIG_PATH);
// periodically / after debounced state writes:
let req = sync.build_request(module_name, Path::new(CONFIG_PATH),
    &[("state", state_path.as_path())], None)?;
send(container_for_sync_request(auth, module_name, instance, req));

// on incoming ContainerForModule:
if let Some(ack) = parse_sync_ack(&container) {
    match sync.apply_ack(&ack, Path::new(CONFIG_PATH), &[("state", state_path.as_path())]) {
        Ok(SyncOutcome::Applied { settings_changed, states_changed, .. }) => { /* reload */ }
        Ok(SyncOutcome::Conflict { conflict_keys }) => { /* warn; local untouched */ }
        Ok(SyncOutcome::Rejected { error }) => { /* warn */ }
        Err(e) => { /* warn */ }
    }
}
```
