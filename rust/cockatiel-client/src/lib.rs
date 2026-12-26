use futures_util::{SinkExt, StreamExt};
use prost::Message as ProstMessage;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::sleep;
use tokio_tungstenite::{
    client_async_tls_with_config, connect_async,
    tungstenite::{client::IntoClientRequest, protocol::Message},
    MaybeTlsStream, WebSocketStream,
};
use uuid::Uuid;

// The protocol types are compiled from the shared cockatiel_proto crate — the
// single source of truth for the wire format. Consumers keep using
// `cockatiel_client::proto::*` and `cockatiel_client::PromptKind`.
pub use cockatiel_proto::proto;
pub use cockatiel_proto::{PROTOCOL_VERSION, PromptKind};

pub mod config_sync;

use proto::container_for_engine::Payload as EnginePayload;
use proto::container_for_module::Payload as ModulePayload;
use proto::*;

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// How long the SDK waits for the engine to answer the first ConnectionRequest
/// with a ConnectionRequestReturn. The engine surfaces an approval prompt with a
/// 30s timeout when a module needs operator approval, so this MUST outlive that
/// prompt; otherwise a module gives up just as the operator approves it.
const CONNECTION_REQUEST_RETURN_TIMEOUT_MS: u64 = 60_000;

/// Optional V1 distributed-placement attribution injected by a node at launch.
/// Empty env vars keep the legacy direct-module handshake unchanged.
fn placement_env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

// ── Config ───────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct CockatielConfig {
    #[serde(default = "default_ip")]
    pub ip: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "is_zero_pin")]
    pub pin: i32,
    pub module_name: String,
    #[serde(default = "default_position")]
    pub position: i32,
    #[serde(default = "default_priority")]
    pub priority: u32,
}

fn default_ip() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    9734
}
fn default_position() -> i32 {
    1
}
fn default_priority() -> u32 {
    100
}

fn is_zero_pin(pin: &i32) -> bool {
    *pin == 0
}

impl CockatielConfig {
    pub fn load_or_create<P: AsRef<Path>>(path: P) -> Self {
        if let Ok(file_content) = fs::read_to_string(&path) {
            if let Ok(config) = serde_json::from_str(&file_content) {
                return config;
            }
            // The file exists but isn't a bare connection config — it may be a
            // combined file (connection settings + `module_specific`). Don't
            // clobber it; fill in the default connection fields only.
            if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&file_content) {
                if let Some(obj) = root.as_object_mut() {
                    obj.entry("ip".to_string())
                        .or_insert_with(|| serde_json::json!(default_ip()));
                    obj.entry("port".to_string())
                        .or_insert_with(|| serde_json::json!(default_port()));
                    obj.entry("module_name".to_string())
                        .or_insert_with(|| serde_json::json!("unnamed_module"));
                    obj.entry("position".to_string())
                        .or_insert_with(|| serde_json::json!(default_position()));
                    obj.entry("priority".to_string())
                        .or_insert_with(|| serde_json::json!(default_priority()));
                }
                let _ = fs::write(&path, serde_json::to_string_pretty(&root).unwrap());
                if let Ok(config) = serde_json::from_str::<Self>(&serde_json::to_string(&root).unwrap()) {
                    return config;
                }
            }
        }

        let default_config = Self {
            ip: default_ip(),
            port: default_port(),
            pin: 0,
            module_name: "unnamed_module".to_string(),
            position: default_position(),
            priority: default_priority(),
        };

        let _ = fs::write(path, serde_json::to_string_pretty(&default_config).unwrap());
        default_config
    }
}

// ── Client ───────────────────────────────────────────────────────────

/// Load a KEY=VALUE `.env` file into the process environment so the module can
/// read its secrets via `std::env::var`. Real environment variables win — this
/// only fills in values that weren't already set. Values that parse as JSON
/// arrays are joined with "\n" (so list credentials load as one multi-line env
/// var, matching how the engine presents them).
pub fn load_env_file(path: impl AsRef<std::path::Path>) {
    let Ok(content) = std::fs::read_to_string(path.as_ref()) else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_string();
            let mut value = value.trim().trim_matches('"').to_string();
            if key.is_empty() {
                continue;
            }
            if let Ok(items) = serde_json::from_str::<Vec<String>>(&value) {
                value = items.join("\n");
            }
            if std::env::var(&key).is_err() {
                // Startup-only; values come from a file the module owns.
                unsafe {
                    std::env::set_var(key, value);
                }
            }
        }
    }
}

/// Merge key=value pairs into a `.env` file (creating it if missing), with
/// owner-only permissions since the file holds secrets.
pub fn write_env_file(path: impl AsRef<std::path::Path>, pairs: &[(&str, &str)]) {
    let path = path.as_ref();
    let mut lines: Vec<String> = std::fs::read_to_string(path)
        .map(|c| c.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default();
    for (key, value) in pairs {
        let entry = format!("{}={}", key, value);
        let prefix = format!("{}=", key);
        if let Some(idx) = lines.iter().position(|l| l.trim().starts_with(&prefix)) {
            lines[idx] = entry;
        } else {
            lines.push(entry);
        }
    }
    let mut content = lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    if std::fs::write(path, content).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

// ── Dev-mode config isolation ────────────────────────────────────────
//
// With `COCKATIEL_DEV` set, a component reads/writes `dev-<name>` (seeded from
// `default-<name>`) instead of `<name>`, so config edits never persist. On each
// dev start the dev file is reset from the default (or removed so code defaults
// regenerate). The engine keeps an inlined copy of this logic.
pub mod devcfg {
    use std::path::{Path, PathBuf};

    /// Whether dev mode is active (`COCKATIEL_DEV` set to anything truthy).
    pub fn is_dev() -> bool {
        match std::env::var("COCKATIEL_DEV") {
            Ok(v) => {
                let v = v.trim().to_ascii_lowercase();
                !(v.is_empty() || v == "0" || v == "false" || v == "no")
            }
            Err(_) => false,
        }
    }

    fn prefixed(base: &Path, prefix: &str) -> PathBuf {
        let name = base
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let new = format!("{prefix}{name}");
        match base.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join(new),
            _ => PathBuf::from(new),
        }
    }

    pub fn dev_path(base: impl AsRef<Path>) -> PathBuf {
        prefixed(base.as_ref(), "dev-")
    }

    pub fn default_path(base: impl AsRef<Path>) -> PathBuf {
        prefixed(base.as_ref(), "default-")
    }

    /// The path a loader should use for config `base` in the current mode.
    pub fn resolve(base: impl AsRef<Path>) -> PathBuf {
        if is_dev() {
            dev_path(base.as_ref())
        } else {
            base.as_ref().to_path_buf()
        }
    }

    /// Whether dev resets are suppressed (`COCKATIEL_NOCLEAR` truthy). Only
    /// meaningful in dev: keeps the dev files from being reset each run.
    pub fn noclear() -> bool {
        matches!(std::env::var("COCKATIEL_NOCLEAR"), Ok(v) if {
            let v = v.trim().to_ascii_lowercase();
            !(v.is_empty() || v == "0" || v == "false" || v == "no")
        })
    }

    /// In dev, reset the dev file from the default file (copy), or remove the
    /// dev file so the caller regenerates code defaults. No-op outside dev, or
    /// when `--noclear` is active.
    pub fn reset_if_dev(base: impl AsRef<Path>) {
        if !is_dev() || noclear() {
            return;
        }
        let base = base.as_ref();
        let dev = dev_path(base);
        let def = default_path(base);
        if def.exists() {
            let _ = std::fs::copy(&def, &dev);
        } else if dev.exists() {
            let _ = std::fs::remove_file(&dev);
        }
    }

    /// After a dev run generates defaults, persist them as the factory default so
    /// `default-<name>` becomes the reset target next time. No-op outside dev or
    /// when the default already exists.
    pub fn ensure_factory_default(base: impl AsRef<Path>, contents: &str) {
        if !is_dev() {
            return;
        }
        let def = default_path(base.as_ref());
        if !def.exists() {
            let _ = std::fs::write(&def, contents);
        }
    }
}

/// Read the `sub` claim from a JWT payload WITHOUT verifying the signature. The
/// engine mints per-launch JWTs (`sub` = instance uuid, `name` = module name);
/// a launched module reads its instance uuid back from the token it was given.
pub fn jwt_subject(jwt: &str) -> Option<String> {
    use base64::Engine as _;
    let payload = jwt.split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    v.get("sub").and_then(|s| s.as_str()).map(str::to_string)
}

pub struct CockatielClient {
    pub stream: WsStream,
    pub config: CockatielConfig,
    pub auth_token: String,
    pub instance_uuid7: String,
}impl CockatielClient {
    /// Full two-phase handshake:
    /// 1. Connect WebSocket
    /// 2. Send ConnectionRequest with PIN
    /// 3. Wait for ConnectionRequestReturn (auth_token)
    /// 4. Sever connection
    /// 5. Reconnect with auth_token
    pub async fn connect(config_path: impl Into<String>) -> Result<Self, String> {
        Self::connect_with(config_path, None, None).await
    }

    /// Like [`connect`], but performs a SINGLE socket attempt (no internal
    /// 5s × 60 retry loop). Callers that own their own reconnect/backoff loop
    /// (e.g. a long-running module) should use this so a down engine doesn't
    /// spam connection attempts; the handshake itself can still wait for
    /// first-time approval.
    pub async fn connect_once(config_path: impl Into<String>) -> Result<Self, String> {
        Self::connect_with_attempts(config_path, None, None, 1).await
    }

    /// [`connect`], but with an explicit IP/port override that wins over both
    /// the config file and any `--ip`/`--port` CLI args. Used by a terminal UI
    /// that lets the operator point the module at a different engine.
    pub async fn connect_with(
        config_path: impl Into<String>,
        ip_override: Option<&str>,
        port_override: Option<u16>,
    ) -> Result<Self, String> {
        Self::connect_with_attempts(config_path, ip_override, port_override, 60).await
    }

    async fn connect_with_attempts(
        config_path: impl Into<String>,
        ip_override: Option<&str>,
        port_override: Option<u16>,
        max_attempts: u32,
    ) -> Result<Self, String> {
        let base_path: String = config_path.into();
        // Dev mode: use `dev-<name>` (reset from `default-<name>` each start).
        crate::devcfg::reset_if_dev(&base_path);
        let config_path = crate::devcfg::resolve(&base_path).to_string_lossy().to_string();
        let mut config = CockatielConfig::load_or_create(&config_path);
        let mut changed = false;

        // PIN delivery: an injected env var (set by the supervisor) wins over
        // the config file, so the PIN never has to travel on the command line
        // (visible in `ps`). `--pin` on argv remains a manual-run override.
        // The env PIN is never persisted back into config.json — the PIN does
        // not live in config files (they're gitignored, but a stale pin in one
        // must not shadow the injected value either).
        if let Ok(pin_env) = std::env::var("COCKATIEL_PIN") {
            if let Ok(pin) = pin_env.parse() {
                if config.pin != pin {
                    config.pin = pin;
                }
            }
        }

        // Apply CLI overrides: --ip, --port, --pin, --name
        let args: Vec<String> = std::env::args().collect();
        let mut secret_arg: Option<String> = None;
        let mut i = 1;
        while i < args.len() {
            if (args[i] == "--ip" || args[i] == "-i") && i + 1 < args.len() {
                config.ip = args[i + 1].clone();
                changed = true;
                i += 2;
            } else if (args[i] == "--port" || args[i] == "-p") && i + 1 < args.len() {
                if let Ok(port) = args[i + 1].parse() {
                    config.port = port;
                    changed = true;
                }
                i += 2;
            } else if (args[i] == "--pin") && i + 1 < args.len() {
                if let Ok(pin) = args[i + 1].parse() {
                    config.pin = pin;
                    changed = true;
                }
                i += 2;
            } else if (args[i] == "--secret") && i + 1 < args.len() {
                secret_arg = Some(args[i + 1].clone());
                i += 2;
            } else if (args[i] == "--name" || args[i] == "-n") && i + 1 < args.len() {
                let name = args[i + 1].clone();
                if !name.trim().is_empty() {
                    config.module_name = name.trim().to_string();
                    changed = true;
                }
                i += 2;
            } else {
                i += 1;
            }
        }

        // A pre-minted JWT the engine handed this launch (env is preferred over
        // argv, which is visible in `ps`). When present it replaces the PIN.
        let secret: Option<String> = std::env::var("COCKATIEL_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or(secret_arg);

        // An explicit operator override wins over everything above.
        if let Some(ip) = ip_override {
            if !ip.trim().is_empty() {
                config.ip = ip.trim().to_string();
                changed = true;
            }
        }
        if let Some(port) = port_override {
            config.port = port;
            changed = true;
        }

        // Persist CLI overrides back to the config file. Merge into any
        // existing JSON so a single config.json can hold BOTH the connection
        // settings (ip/port/pin/module_name) and the module's own settings
        // (e.g. `module_specific`) without clobbering them.
        if changed {
            let mut root: serde_json::Value = std::fs::read_to_string(&config_path)
                .ok()
                .and_then(|data| serde_json::from_str(&data).ok())
                .unwrap_or_else(|| serde_json::json!({}));
            if root.is_object() {
                // Never drop module-specific settings even if the read above
                // failed (e.g. transient lock): re-read and preserve them.
                let preserved_ms = if root.get("module_specific").is_none() {
                    std::fs::read_to_string(&config_path)
                        .ok()
                        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
                        .and_then(|full| full.get("module_specific").cloned())
                } else {
                    None
                };
                let obj = root.as_object_mut().unwrap();
                obj.insert("ip".to_string(), serde_json::json!(config.ip));
                obj.insert("port".to_string(), serde_json::json!(config.port));
                obj.insert("module_name".to_string(), serde_json::json!(config.module_name));
                obj.insert("position".to_string(), serde_json::json!(config.position));
                obj.insert("priority".to_string(), serde_json::json!(config.priority));
                if let Some(ms) = preserved_ms {
                    obj.insert("module_specific".to_string(), ms);
                }
                if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                    let _ = fs::write(&config_path, pretty);
                }
            }
        }

        let ws_url = format!("ws://{}:{}", config.ip, config.port);

        // ── Phase 1: Connect + handshake ───────────────────────────────
        let mut ws = Self::connect_ws(&ws_url, max_attempts).await?;

        let (auth_token, assigned_uuid) = if let Some(jwt) = secret {
            // Secret path: the engine minted this JWT for our launch. Present it
            // (plus the instance uuid embedded in its `sub`) and skip the PIN.
            let instance = jwt_subject(&jwt).ok_or_else(|| {
                "COCKATIEL_SECRET is not a valid JWT (missing sub claim)".to_string()
            })?;
            let request = ContainerForEngine {
                version: PROTOCOL_VERSION,
                auth_token: jwt.clone(),
                module_name: config.module_name.clone(),
                module_instance_uuid7: instance.clone(),
                payload: Some(EnginePayload::ConnectionRequest(ConnectionRequest {
                    pin: 0,
                    process_position: config.position,
                    priority: config.priority,
                    module_instance_uuid7: instance.clone(),
                    node_id: placement_env("COCKATIEL_NODE_ID"),
                    placement_instance_id: placement_env("COCKATIEL_PLACEMENT_INSTANCE_ID"),
                    node_boot_id: placement_env("COCKATIEL_NODE_BOOT_ID"),
                    ..Default::default()
                })),
            };
            Self::send_raw(&mut ws, &request).await?;
            let response = Self::receive_raw(&mut ws, CONNECTION_REQUEST_RETURN_TIMEOUT_MS).await?;
            match response.payload {
                Some(ModulePayload::ConnectionRequestReturn(ret)) => {
                    if ret.new_port == 0 {
                        let token = if response.auth_token.is_empty() {
                            jwt
                        } else {
                            response.auth_token
                        };
                        let uuid = if ret.module_instance_uuid7.is_empty() {
                            instance
                        } else {
                            ret.module_instance_uuid7
                        };
                        (token, uuid)
                    } else {
                        return Err(format!(
                            "Connection rejected by engine (new_port={})",
                            ret.new_port
                        ));
                    }
                }
                other => {
                    return Err(format!("Expected ConnectionRequestReturn, got: {other:?}"));
                }
            }
        } else {
            let connection_request = ContainerForEngine {
                version: PROTOCOL_VERSION,
                auth_token: String::new(),
                module_name: config.module_name.clone(),
                module_instance_uuid7: Uuid::now_v7().to_string(),
                payload: Some(EnginePayload::ConnectionRequest(ConnectionRequest {
                    pin: config.pin,
                    process_position: config.position,
                    priority: config.priority,
                    module_instance_uuid7: String::new(), // engine will assign
                    node_id: placement_env("COCKATIEL_NODE_ID"),
                    placement_instance_id: placement_env("COCKATIEL_PLACEMENT_INSTANCE_ID"),
                    node_boot_id: placement_env("COCKATIEL_NODE_BOOT_ID"),
                    ..Default::default()
                })),
            };

            Self::send_raw(&mut ws, &connection_request).await?;

            // Wait for ConnectionRequestReturn. This outlives the engine's 30s
            // approval prompt so a first-time module is not disconnected while the
            // operator is still deciding.
            let response = Self::receive_raw(&mut ws, CONNECTION_REQUEST_RETURN_TIMEOUT_MS).await?;

            match response.payload {
                Some(ModulePayload::ConnectionRequestReturn(ret)) => {
                    if ret.new_port == 0 && !response.auth_token.is_empty() {
                        (response.auth_token, ret.module_instance_uuid7)
                    } else if ret.new_port == 0 && response.auth_token.is_empty() {
                        return Err("Connection rejected: invalid PIN or module not whitelisted. Pass --pin <PIN> or set pin in your config.json".into());
                    } else {
                        return Err(format!(
                            "Connection rejected: new_port={}, auth_token_empty={}",
                            ret.new_port,
                            response.auth_token.is_empty()
                        ));
                    }
                }
                other => {
                    return Err(format!(
                        "Expected ConnectionRequestReturn, got: {:?}",
                        other
                    ));
                }
            }
        };

        println!(
            "[{}] Authenticated as {} [{}]",
            config.module_name, config.module_name, assigned_uuid
        );

        Ok(Self {
            stream: ws,
            config,
            auth_token,
            instance_uuid7: assigned_uuid,
        })
    }

    /// Send a payload to the engine. Automatically includes auth_token and instance_uuid7.
    pub async fn send(&mut self, payload: EnginePayload) -> Result<(), String> {
        let container = ContainerForEngine {
            version: PROTOCOL_VERSION,
            auth_token: self.auth_token.clone(),
            module_name: self.config.module_name.clone(),
            module_instance_uuid7: self.instance_uuid7.clone(),
            payload: Some(payload),
        };

        Self::send_raw(&mut self.stream, &container).await
    }

    /// Receive the next Container from the engine.
    pub async fn receive(&mut self) -> Option<ContainerForModule> {
        match Self::receive_raw(&mut self.stream, u64::MAX).await {
            Ok(container) => self.maybe_answer_probe(container).await,
            Err(_) => None,
        }
    }

    /// Receive with a timeout in milliseconds.
    pub async fn receive_timeout(&mut self, timeout_ms: u64) -> Result<ContainerForModule, String> {
        let container = Self::receive_raw(&mut self.stream, timeout_ms).await?;
        match self.maybe_answer_probe(container).await {
            Some(c) => Ok(c),
            None => Err("connection closed while answering a liveness probe".to_string()),
        }
    }

    /// Transparently answer the engine's liveness probes: an incoming
    /// `AuthVerify` is a request to prove we're alive, so reply with our
    /// current auth token (which the engine verifies) and keep reading.
    async fn maybe_answer_probe(&mut self, container: ContainerForModule) -> Option<ContainerForModule> {
        if matches!(container.payload, Some(ModulePayload::AuthVerify(_))) {
            let reply = ContainerForEngine {
                version: PROTOCOL_VERSION,
                auth_token: self.auth_token.clone(),
                module_name: self.config.module_name.clone(),
                module_instance_uuid7: self.instance_uuid7.clone(),
                payload: Some(EnginePayload::AuthVerify(AuthVerify {
                    cur_auth: self.auth_token.clone(),
                })),
            };
            let _ = Self::send_raw(&mut self.stream, &reply).await;
            // Keep reading — the probe was an interleaved control message.
            Self::receive_raw(&mut self.stream, u64::MAX).await.ok()
        } else {
            Some(container)
        }
    }

    /// Reconnect to the engine using stored auth credentials.
    pub async fn reconnect(&mut self) -> Result<(), String> {
        let ws_url = format!("ws://{}:{}", self.config.ip, self.config.port);

        let _ = self.stream.close(None).await;
        let _ = &mut self.stream;

        sleep(Duration::from_millis(100)).await;

        let mut ws = Self::connect_ws(&ws_url, 60).await?;

        let reauth = ContainerForEngine {
            version: PROTOCOL_VERSION,
            auth_token: self.auth_token.clone(),
            module_name: self.config.module_name.clone(),
            module_instance_uuid7: self.instance_uuid7.clone(),
            // The engine gates the first frame on ANY fresh socket to a
            // ConnectionRequest, so the reauth carries one; the JWT in
            // auth_token is what re-authenticates (pin is ignored).
            payload: Some(EnginePayload::ConnectionRequest(ConnectionRequest {
                pin: 0,
                process_position: self.config.position,
                priority: self.config.priority,
                module_instance_uuid7: self.instance_uuid7.clone(),
                node_id: placement_env("COCKATIEL_NODE_ID"),
                placement_instance_id: placement_env("COCKATIEL_PLACEMENT_INSTANCE_ID"),
                node_boot_id: placement_env("COCKATIEL_NODE_BOOT_ID"),
                ..Default::default()
            })),
        };

        Self::send_raw(&mut ws, &reauth).await?;

        self.stream = ws;
        Ok(())
    }

    // ── Internal helpers ───────────────────────────────────────────────

    async fn connect_ws(url: &str, max_attempts: u32) -> Result<WsStream, String> {
    // WSS is chosen when the supervisor points us at the engine's self-signed
    // certificate via COCKATIEL_TLS_CERT. That cert is PINNED as the trust
    // root — a self-signed engine cert would never pass webpki-roots, and we
    // deliberately don't accept arbitrary certs.
    let (scheme, connector): (&str, Option<tokio_tungstenite::Connector>) =
        match std::env::var("COCKATIEL_TLS_CERT") {
            Ok(path) if !path.trim().is_empty() => {
                let cfg = Self::pinned_tls_config(&path)?;
                ("wss", Some(tokio_tungstenite::Connector::Rustls(Arc::new(cfg))))
            }
            _ => ("ws", None),
        };
    let hostport = url
        .strip_prefix("ws://")
        .or_else(|| url.strip_prefix("wss://"))
        .unwrap_or(url);
    let url = format!("{}://{}", scheme, hostport);

    let mut attempt = 0;

    loop {
        attempt += 1;
        let result: Result<WsStream, String> = match &connector {
            Some(c) => {
                // TLS verification uses the pinned engine cert as the trust
                // anchor. Verify the handshake as SNI `localhost` (the engine
                // cert's SAN) while dialing the configured host/IP, so modules
                // on remote hosts can connect by IP without a SAN mismatch.
                let host = hostport.split('/').next().unwrap_or(hostport);
                let port = host
                    .rsplit_once(':')
                    .map(|(_, p)| p)
                    .unwrap_or("9734");
                let tcp = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(host),
                )
                .await
                .map_err(|_| format!("connect {host} timed out"))?
                .map_err(|e| format!("connect {host}: {e}"))?;
                let request = format!("wss://localhost:{}/", port)
                    .into_client_request()
                    .map_err(|e| format!("build websocket request: {e}"))?;
                client_async_tls_with_config(request, tcp, None, Some(c.clone()))
                    .await
                    .map(|(ws, _)| ws)
                    .map_err(|e| e.to_string())
            }
            None => connect_async(&url)
                .await
                .map(|(ws, _)| ws)
                .map_err(|e| e.to_string()),
        };
        match result {
            Ok(ws_stream) => return Ok(ws_stream),
            Err(e) => {
                if attempt >= max_attempts {
                    return Err(format!("Failed to connect after {} attempts: {}", max_attempts, e));
                }
                eprintln!(
                    "[cockatiel] Connection failed (attempt {}/{}): {}. Retrying in 5s...",
                    attempt, max_attempts, e
                );
                sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// Build a rustls client config that trusts exactly the engine's self-signed
/// certificate (cert pinning). Any other chain is rejected.
fn pinned_tls_config(cert_pem_path: &str) -> Result<rustls::ClientConfig, String> {
    // rustls 0.23 requires a process-level CryptoProvider. Install the aws_lc_rs
    // provider once (idempotent) so `ClientConfig::builder()` doesn't panic with
    // "could not automatically determine the process-level CryptoProvider".
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert_bytes = std::fs::read(cert_pem_path).map_err(|e| format!("read TLS cert {}: {}", cert_pem_path, e))?;
    let mut reader = std::io::BufReader::new(cert_bytes.as_slice());
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse TLS cert: {}", e))?;
    if certs.is_empty() {
        return Err(format!("no certificate found in {}", cert_pem_path));
    }
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| format!("pinning TLS cert failed: {}", e))?;
    }
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

    async fn send_raw(ws: &mut WsStream, container: &ContainerForEngine) -> Result<(), String> {
        let mut buf = Vec::new();
        container
            .encode(&mut buf)
            .map_err(|e| format!("Encode error: {}", e))?;
        ws.send(Message::Binary(buf))
            .await
            .map_err(|e| format!("Send error: {}", e))
    }

    async fn receive_raw(ws: &mut WsStream, timeout_ms: u64) -> Result<ContainerForModule, String> {
        let result = tokio::time::timeout(Duration::from_millis(timeout_ms), ws.next()).await;
        match result {
            Ok(Some(Ok(Message::Binary(data)))) => {
                ContainerForModule::decode(data.as_ref()).map_err(|e| format!("Decode error: {}", e))
            }
            Ok(Some(Ok(Message::Close(_)))) => Err("Connection closed by server".into()),
            Ok(Some(Ok(_))) => Err("Received non-binary message".into()),
            Ok(Some(Err(e))) => Err(format!("WebSocket error: {}", e)),
            Ok(None) => Err("Stream ended".into()),
            Err(_) => Err("Timeout".into()),
        }
    }
}

#[cfg(test)]
mod handshake_timeout_tests {
    use super::CONNECTION_REQUEST_RETURN_TIMEOUT_MS;

    /// The engine asks the operator to approve a first connection with a 30s
    /// prompt timeout. The SDK must wait longer than that, or it drops the
    /// socket before the operator can approve it.
    #[test]
    fn connection_request_return_wait_outlives_the_engine_approval_prompt() {
        let wait = std::hint::black_box(CONNECTION_REQUEST_RETURN_TIMEOUT_MS);
        assert_eq!(wait, 60_000);
        assert!(wait > 30_000);
    }
}

#[cfg(test)]
mod dev_auth_tests {
    use super::*;

    #[test]
    fn dev_and_default_paths_are_prefixed_siblings() {
        assert_eq!(devcfg::dev_path("config.json"), std::path::PathBuf::from("dev-config.json"));
        assert_eq!(devcfg::default_path("config.json"), std::path::PathBuf::from("default-config.json"));
        assert_eq!(
            devcfg::dev_path("/a/b/web_control_config.json"),
            std::path::PathBuf::from("/a/b/dev-web_control_config.json")
        );
    }

    #[test]
    fn jwt_subject_reads_sub_without_verifying() {
        use base64::Engine as _;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"inst-1","name":"m"}"#);
        let jwt = format!("head.{payload}.sig");
        assert_eq!(jwt_subject(&jwt).as_deref(), Some("inst-1"));
        assert_eq!(jwt_subject("not-a-jwt"), None);
    }
}
