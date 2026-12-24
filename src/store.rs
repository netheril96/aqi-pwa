//! Crash-safe atomic JSON persistence for VAPID keys and application state.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Mutex;

use crate::domain::{AlertTier, NotifiedLevel};
use crate::push::{PushEndpoint, PushError, PushSubscription, VapidKeyPair};

/// Current persisted JSON schema version for both `vapid.json` and `state.json`.
pub const SCHEMA_VERSION: u32 = 1;
/// Filename for persisted VAPID key pair inside `--data-dir`.
pub const VAPID_FILE_NAME: &str = "vapid.json";
/// Filename for persisted alert & subscription state inside `--data-dir`.
pub const STATE_FILE_NAME: &str = "state.json";
/// Unix permissions applied directly on creation for `vapid.json` (`0600`).
pub const VAPID_FILE_MODE: u32 = 0o600;
/// Unix permissions applied directly on creation for `state.json` (`0644`).
pub const STATE_FILE_MODE: u32 = 0o644;

const MAX_TEMP_ATTEMPTS: usize = 32;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors returned by persistence operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Filesystem I/O failure on a specific path.
    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        /// Path associated with the failed I/O operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// Persisted file failed UTF-8, BOM, JSON, or domain validation.
    #[error("invalid persisted file '{}': {reason}", path.display())]
    InvalidFile {
        /// Path of the corrupt or invalid file.
        path: PathBuf,
        /// Human-readable diagnostic reason.
        reason: String,
    },
    /// Persisted file declared an unsupported `schema_version`.
    #[error(
        "unsupported schema_version {found} in '{}' (expected {expected})",
        path.display()
    )]
    UnsupportedSchemaVersion {
        /// Path of the incompatible file.
        path: PathBuf,
        /// Found schema version number.
        found: u64,
        /// Expected schema version number.
        expected: u32,
    },
    /// VAPID cryptographic generation or validation failed.
    #[error(transparent)]
    Vapid(#[from] PushError),
    /// Serialization error.
    #[error("failed to serialize persisted JSON: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Background blocking persistence task panicked or was cancelled.
    #[error("blocking persistence task failed: {0}")]
    TaskJoin(String),
}

/// RAII guard that removes a temporary file on drop unless explicitly disarmed.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Ensure `data_dir` exists and is writable by creating, syncing, and removing a probe file.
pub fn ensure_writable_dir(data_dir: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(data_dir).map_err(|source| StoreError::Io {
        path: data_dir.to_path_buf(),
        source,
    })?;

    let (probe_path, probe_file) = create_unique_temp_file(data_dir, ".aqi-write-probe", 0o600)?;
    let mut guard = TempFileGuard::new(probe_path.clone());

    probe_file.sync_all().map_err(|source| StoreError::Io {
        path: probe_path.clone(),
        source,
    })?;
    drop(probe_file);

    std::fs::remove_file(&probe_path).map_err(|source| StoreError::Io {
        path: probe_path,
        source,
    })?;
    guard.disarm();
    Ok(())
}

/// Atomically write `bytes` to `path` using a unique sibling temp file, `sync_all`, rename, and dir fsync.
pub fn write_atomic(path: &Path, bytes: &[u8], unix_mode: u32) -> Result<(), StoreError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        Some(_) | None => Path::new("."),
    };
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let prefix = format!(".{stem}.tmp");

    let (tmp_path, mut file) = create_unique_temp_file(parent, &prefix, unix_mode)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    file.write_all(bytes).map_err(|source| StoreError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    file.sync_all().map_err(|source| StoreError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    drop(file);

    std::fs::rename(&tmp_path, path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    guard.disarm();

    sync_parent_dir(parent)?;
    Ok(())
}

fn create_unique_temp_file(
    dir: &Path,
    prefix: &str,
    unix_mode: u32,
) -> Result<(PathBuf, File), StoreError> {
    let pid = std::process::id();
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!("{prefix}.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;

        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(StoreError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }

    Err(StoreError::Io {
        path: dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted unique temp file attempts",
        ),
    })
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) -> Result<(), StoreError> {
    let handle = File::open(dir).map_err(|source| StoreError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    handle.sync_all().map_err(|source| StoreError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn read_strict_utf8(path: &Path) -> Result<Option<String>, StoreError> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(StoreError::InvalidFile {
            path: path.to_path_buf(),
            reason: "unexpected UTF-8 BOM".to_owned(),
        });
    }

    String::from_utf8(bytes)
        .map(Some)
        .map_err(|err| StoreError::InvalidFile {
            path: path.to_path_buf(),
            reason: format!("invalid UTF-8: {err}"),
        })
}

fn parse_versioned_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
    text: &str,
) -> Result<T, StoreError> {
    let value: Value = serde_json::from_str(text).map_err(|err| StoreError::InvalidFile {
        path: path.to_path_buf(),
        reason: format!("malformed JSON: {err}"),
    })?;

    let Some(obj) = value.as_object() else {
        return Err(StoreError::InvalidFile {
            path: path.to_path_buf(),
            reason: "root JSON value must be an object".to_owned(),
        });
    };

    let Some(found_ver) = obj.get("schema_version").and_then(Value::as_u64) else {
        return Err(StoreError::InvalidFile {
            path: path.to_path_buf(),
            reason: "missing or invalid integer schema_version".to_owned(),
        });
    };

    if found_ver != u64::from(SCHEMA_VERSION) {
        return Err(StoreError::UnsupportedSchemaVersion {
            path: path.to_path_buf(),
            found: found_ver,
            expected: SCHEMA_VERSION,
        });
    }

    serde_json::from_value(value).map_err(|err| StoreError::InvalidFile {
        path: path.to_path_buf(),
        reason: format!("schema validation failed: {err}"),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedVapid {
    schema_version: u32,
    private_key_pem: String,
    public_key_b64: String,
}

/// Persistent loader/initializer for `<data-dir>/vapid.json`.
#[derive(Debug, Clone, Copy)]
pub struct VapidStore;

impl VapidStore {
    /// Synchronously ensure `data_dir` is writable and load or generate `vapid.json`.
    pub fn load_or_generate(data_dir: &Path) -> Result<VapidKeyPair, StoreError> {
        ensure_writable_dir(data_dir)?;
        let path = data_dir.join(VAPID_FILE_NAME);

        if let Some(text) = read_strict_utf8(&path)? {
            let persisted: PersistedVapid = parse_versioned_json(&path, &text)?;
            return VapidKeyPair::from_parts(persisted.private_key_pem, persisted.public_key_b64)
                .map_err(StoreError::Vapid);
        }

        let key_pair = VapidKeyPair::generate()?;
        let persisted = PersistedVapid {
            schema_version: SCHEMA_VERSION,
            private_key_pem: key_pair.private_key_pem().to_owned(),
            public_key_b64: key_pair.public_key_b64().to_owned(),
        };
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        write_atomic(&path, &bytes, VAPID_FILE_MODE)?;
        Ok(key_pair)
    }

    /// Asynchronously load or generate `vapid.json` on a blocking thread pool worker.
    pub async fn load_or_generate_async(data_dir: PathBuf) -> Result<VapidKeyPair, StoreError> {
        tokio::task::spawn_blocking(move || Self::load_or_generate(&data_dir))
            .await
            .map_err(|err| StoreError::TaskJoin(err.to_string()))?
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedState {
    schema_version: u32,
    last_notified_level: NotifiedLevel,
    subscriptions: Vec<PushSubscription>,
}

/// Synchronous file helper for `<data-dir>/state.json`.
#[derive(Debug, Clone, Copy)]
pub struct StateStore;

impl StateStore {
    fn load(state_path: &Path) -> Result<LiveState, StoreError> {
        let Some(text) = read_strict_utf8(state_path)? else {
            return Ok(LiveState::default());
        };

        let persisted: PersistedState = parse_versioned_json(state_path, &text)?;

        let mut seen_endpoints = HashSet::with_capacity(persisted.subscriptions.len());
        for sub in &persisted.subscriptions {
            if !seen_endpoints.insert(&sub.endpoint) {
                return Err(StoreError::InvalidFile {
                    path: state_path.to_path_buf(),
                    reason: "duplicate subscription endpoint in state.json".to_owned(),
                });
            }
        }

        Ok(LiveState {
            last_notified_level: persisted.last_notified_level,
            subscriptions: persisted.subscriptions,
        })
    }

    fn save(state_path: &Path, live: &LiveState) -> Result<(), StoreError> {
        let persisted = PersistedState {
            schema_version: SCHEMA_VERSION,
            last_notified_level: live.last_notified_level,
            subscriptions: live.subscriptions.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        write_atomic(state_path, &bytes, STATE_FILE_MODE)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LiveState {
    last_notified_level: NotifiedLevel,
    subscriptions: Vec<PushSubscription>,
}

#[derive(Debug)]
struct StateManagerInner {
    state_path: PathBuf,
    state: Mutex<LiveState>,
}

/// Thread-safe async state manager backed by crash-safe atomic `state.json` persistence.
#[derive(Debug, Clone)]
pub struct StateManager {
    inner: Arc<StateManagerInner>,
}

impl StateManager {
    /// Ensure `data_dir` is writable, load or initialize `state.json`, and normalize `last_notified_level`.
    pub async fn load_or_init(
        data_dir: PathBuf,
        min_alert_tier: AlertTier,
    ) -> Result<Self, StoreError> {
        let (state_path, live) = tokio::task::spawn_blocking(move || {
            ensure_writable_dir(&data_dir)?;
            let state_path = data_dir.join(STATE_FILE_NAME);
            let mut live = StateStore::load(&state_path)?;
            let normalized = live.last_notified_level.normalize(min_alert_tier);
            if normalized != live.last_notified_level {
                live.last_notified_level = normalized;
                StateStore::save(&state_path, &live)?;
            }
            Ok::<(PathBuf, LiveState), StoreError>((state_path, live))
        })
        .await
        .map_err(|err| StoreError::TaskJoin(err.to_string()))??;

        Ok(Self {
            inner: Arc::new(StateManagerInner {
                state_path,
                state: Mutex::new(live),
            }),
        })
    }

    /// Snapshot `(last_notified_level, subscriptions)` for a poll evaluation without holding locks across I/O.
    pub async fn snapshot_for_poll(&self) -> (NotifiedLevel, Vec<PushSubscription>) {
        let guard = self.inner.state.lock().await;
        (guard.last_notified_level, guard.subscriptions.clone())
    }

    /// Read the current persisted [`NotifiedLevel`].
    pub async fn last_notified_level(&self) -> NotifiedLevel {
        self.inner.state.lock().await.last_notified_level
    }

    /// Look up a registered subscription by endpoint.
    pub async fn find_subscription(&self, endpoint: &PushEndpoint) -> Option<PushSubscription> {
        let guard = self.inner.state.lock().await;
        guard
            .subscriptions
            .iter()
            .find(|sub| &sub.endpoint == endpoint)
            .cloned()
    }

    /// Insert or update a subscription deduplicated by `endpoint`.
    ///
    /// Returns `Ok(false)` without writing to disk if the exact `(endpoint, p256dh, auth)`
    /// tuple is already registered.
    pub async fn upsert_subscription(&self, sub: PushSubscription) -> Result<bool, StoreError> {
        let mut guard = self.inner.state.lock().await;
        let mut candidate = guard.clone();

        if let Some(existing) = candidate
            .subscriptions
            .iter_mut()
            .find(|s| s.endpoint == sub.endpoint)
        {
            if *existing == sub {
                return Ok(false);
            }
            *existing = sub;
        } else {
            candidate.subscriptions.push(sub);
        }

        self.persist_candidate(&candidate).await?;
        *guard = candidate;
        Ok(true)
    }

    /// Remove a subscription matching `endpoint`.
    ///
    /// Returns `Ok(false)` without writing to disk if no matching subscription exists.
    pub async fn remove_subscription_by_endpoint(
        &self,
        endpoint: &PushEndpoint,
    ) -> Result<bool, StoreError> {
        let mut guard = self.inner.state.lock().await;
        let Some(pos) = guard
            .subscriptions
            .iter()
            .position(|sub| &sub.endpoint == endpoint)
        else {
            return Ok(false);
        };

        let mut candidate = guard.clone();
        candidate.subscriptions.remove(pos);

        self.persist_candidate(&candidate).await?;
        *guard = candidate;
        Ok(true)
    }

    /// Prune expired subscriptions matching on the exact `(endpoint, p256dh, auth)` tuple.
    ///
    /// Skips writing to disk if zero subscriptions were removed.
    pub async fn prune_exact_subscriptions(
        &self,
        gone: &[PushSubscription],
    ) -> Result<usize, StoreError> {
        if gone.is_empty() {
            return Ok(0);
        }

        let mut guard = self.inner.state.lock().await;
        let mut candidate = guard.clone();
        let before = candidate.subscriptions.len();
        candidate.subscriptions.retain(|sub| !gone.contains(sub));
        let removed = before.saturating_sub(candidate.subscriptions.len());
        if removed == 0 {
            return Ok(0);
        }

        self.persist_candidate(&candidate).await?;
        *guard = candidate;
        Ok(removed)
    }

    /// Atomically apply optional `last_notified_level` advancement and exact-tuple pruning in one write.
    ///
    /// Skips writing to disk when neither field changed.
    pub async fn apply_poll_outcome(
        &self,
        next_level: Option<NotifiedLevel>,
        gone: &[PushSubscription],
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.state.lock().await;
        let mut candidate = guard.clone();

        if let Some(level) = next_level {
            candidate.last_notified_level = level;
        }
        if !gone.is_empty() {
            candidate.subscriptions.retain(|sub| !gone.contains(sub));
        }

        if candidate == *guard {
            return Ok(());
        }

        self.persist_candidate(&candidate).await?;
        *guard = candidate;
        Ok(())
    }

    async fn persist_candidate(&self, candidate: &LiveState) -> Result<(), StoreError> {
        let state_path = self.inner.state_path.clone();
        let snapshot = candidate.clone();
        tokio::task::spawn_blocking(move || StateStore::save(&state_path, &snapshot))
            .await
            .map_err(|err| StoreError::TaskJoin(err.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;
    use tempfile::TempDir;

    use crate::push::{AuthSecretB64, P256PublicKeyB64};

    use super::*;

    fn make_sub(endpoint: &str, auth_byte: u8) -> PushSubscription {
        let sk = SigningKey::random(&mut OsRng);
        let pub_b64 =
            URL_SAFE_NO_PAD.encode(sk.verifying_key().to_encoded_point(false).as_bytes());
        let auth_b64 = URL_SAFE_NO_PAD.encode([auth_byte; 16]);
        PushSubscription {
            endpoint: PushEndpoint::parse(endpoint).expect("valid endpoint"),
            p256dh: P256PublicKeyB64::parse(&pub_b64).expect("valid p256dh"),
            auth: AuthSecretB64::parse(&auth_b64).expect("valid auth"),
        }
    }

    #[cfg(unix)]
    fn file_identity(path: &Path) -> (u64, std::time::SystemTime) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).expect("metadata");
        let mtime = meta.modified().expect("mtime");
        (meta.ino(), mtime)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn readonly_data_dir_fails_fast_even_when_files_exist() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        // Populate both vapid.json and state.json first.
        let _vapid = VapidStore::load_or_generate(&dir).expect("init vapid");
        let mgr = StateManager::load_or_init(dir.clone(), AlertTier::Usg)
            .await
            .expect("init state");
        mgr.upsert_subscription(make_sub("https://web.push.apple.com/a", 1))
            .await
            .expect("save state");

        // Make directory read-only (0555).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");

        let vapid_res = VapidStore::load_or_generate(&dir);
        let state_res = StateManager::load_or_init(dir.clone(), AlertTier::Usg).await;

        // Restore writable permissions before assertions / TempDir drop.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        assert!(matches!(vapid_res, Err(StoreError::Io { .. })));
        assert!(matches!(state_res, Err(StoreError::Io { .. })));
    }

    #[test]
    fn vapid_store_generates_0600_reloads_and_fails_fast_on_corruption() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("dir with spaces");

        let generated = VapidStore::load_or_generate(&dir).expect("generate");
        let vapid_path = dir.join(VAPID_FILE_NAME);
        assert!(vapid_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&vapid_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "vapid.json must be created with 0600");
        }

        // Reloading returns identical key pair.
        let reloaded = VapidStore::load_or_generate(&dir).expect("reload");
        assert_eq!(reloaded, generated);

        // Corrupt JSON fails fast without overwriting existing file.
        let corrupt = b"{not valid json";
        std::fs::write(&vapid_path, corrupt).expect("write corrupt");
        assert!(matches!(
            VapidStore::load_or_generate(&dir),
            Err(StoreError::InvalidFile { .. })
        ));
        assert_eq!(std::fs::read(&vapid_path).expect("read"), corrupt);

        // UTF-8 BOM fails fast without overwriting.
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(br#"{"schema_version":1}"#);
        std::fs::write(&vapid_path, &with_bom).expect("write bom");
        assert!(matches!(
            VapidStore::load_or_generate(&dir),
            Err(StoreError::InvalidFile { .. })
        ));
        assert_eq!(std::fs::read(&vapid_path).expect("read"), with_bom);

        // Unsupported schema_version fails fast without overwriting.
        let future_schema = br#"{"schema_version":2,"private_key_pem":"x","public_key_b64":"y","extra":true}"#;
        std::fs::write(&vapid_path, future_schema).expect("write future");
        assert!(matches!(
            VapidStore::load_or_generate(&dir),
            Err(StoreError::UnsupportedSchemaVersion {
                found: 2,
                expected: 1,
                ..
            })
        ));
        assert_eq!(std::fs::read(&vapid_path).expect("read"), future_schema);

        // Mismatched public/private key fails fast without overwriting.
        let other = VapidKeyPair::generate().expect("other");
        let mismatched = serde_json::json!({
            "schema_version": 1,
            "private_key_pem": generated.private_key_pem(),
            "public_key_b64": other.public_key_b64(),
        });
        let mismatched_bytes = serde_json::to_vec(&mismatched).expect("serialize");
        std::fs::write(&vapid_path, &mismatched_bytes).expect("write mismatch");
        assert!(matches!(
            VapidStore::load_or_generate(&dir),
            Err(StoreError::Vapid(PushError::InvalidVapidKey(_)))
        ));
        assert_eq!(std::fs::read(&vapid_path).expect("read"), mismatched_bytes);
    }

    #[tokio::test]
    async fn state_manager_persists_reloads_and_normalizes_on_min_tier_increase() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("family data dir");

        let mgr = StateManager::load_or_init(dir.clone(), AlertTier::Usg)
            .await
            .expect("fresh init");
        assert_eq!(mgr.last_notified_level().await, NotifiedLevel::BelowThreshold);
        assert_eq!(mgr.snapshot_for_poll().await.1.len(), 0);

        let sub1 = make_sub("https://web.push.apple.com/device-1", 1);
        assert!(mgr.upsert_subscription(sub1.clone()).await.expect("upsert"));
        mgr.apply_poll_outcome(Some(NotifiedLevel::Alerted(AlertTier::Usg)), &[])
            .await
            .expect("advance level");

        // Reload with same min_alert_tier=Usg preserves Alerted(Usg) and subscription.
        let reloaded = StateManager::load_or_init(dir.clone(), AlertTier::Usg)
            .await
            .expect("reload");
        let (lvl, loaded_subscriptions) = reloaded.snapshot_for_poll().await;
        assert_eq!(lvl, NotifiedLevel::Alerted(AlertTier::Usg));
        assert_eq!(loaded_subscriptions, vec![sub1.clone()]);

        // Reload with raised min_alert_tier=Unhealthy normalizes Alerted(Usg) -> BelowThreshold
        // and persists the normalized level to disk.
        let raised = StateManager::load_or_init(dir.clone(), AlertTier::Unhealthy)
            .await
            .expect("reload raised");
        assert_eq!(
            raised.last_notified_level().await,
            NotifiedLevel::BelowThreshold
        );

        let reloaded_again = StateManager::load_or_init(dir, AlertTier::Usg)
            .await
            .expect("reload after normalize");
        assert_eq!(
            reloaded_again.last_notified_level().await,
            NotifiedLevel::BelowThreshold
        );
        assert_eq!(reloaded_again.snapshot_for_poll().await.1, vec![sub1]);
    }

    #[tokio::test]
    async fn idempotent_noop_operations_skip_disk_writes() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().to_path_buf();
        let state_path = dir.join(STATE_FILE_NAME);

        let mgr = StateManager::load_or_init(dir, AlertTier::Usg)
            .await
            .expect("init");
        let sub = make_sub("https://web.push.apple.com/device-noop", 7);
        assert!(mgr.upsert_subscription(sub.clone()).await.expect("first upsert"));
        mgr.apply_poll_outcome(Some(NotifiedLevel::Alerted(AlertTier::Usg)), &[])
            .await
            .expect("set level");

        #[cfg(unix)]
        let before = file_identity(&state_path);

        // 1. Duplicate upsert is a no-op (no rewrite).
        assert!(!mgr.upsert_subscription(sub).await.expect("dup upsert"));
        // 2. Removing unknown endpoint is a no-op (no rewrite).
        let missing_ep = PushEndpoint::parse("https://web.push.apple.com/unknown").expect("ep");
        assert!(
            !mgr.remove_subscription_by_endpoint(&missing_ep)
                .await
                .expect("remove missing")
        );
        // 3. Unchanged poll outcome is a no-op (no rewrite).
        mgr.apply_poll_outcome(Some(NotifiedLevel::Alerted(AlertTier::Usg)), &[])
            .await
            .expect("unchanged outcome");

        #[cfg(unix)]
        assert_eq!(
            file_identity(&state_path),
            before,
            "state.json inode and mtime must stay untouched across no-op calls"
        );
    }

    #[tokio::test]
    async fn exact_tuple_pruning_preserves_rotated_keys_for_same_endpoint() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        let mgr = StateManager::load_or_init(dir, AlertTier::Usg)
            .await
            .expect("init");
        let ep = "https://web.push.apple.com/device-rotate";
        let old_sub = make_sub(ep, 1);
        let new_sub = make_sub(ep, 2);
        assert_ne!(old_sub, new_sub);

        assert!(mgr.upsert_subscription(old_sub.clone()).await.expect("insert old"));
        assert!(mgr.upsert_subscription(new_sub.clone()).await.expect("rotate keys"));

        // Pruning stale old_sub must NOT remove new_sub even though endpoint matches!
        assert_eq!(
            mgr.prune_exact_subscriptions(std::slice::from_ref(&old_sub))
                .await
                .expect("prune old"),
            0
        );
        assert_eq!(
            mgr.find_subscription(&new_sub.endpoint).await,
            Some(new_sub.clone())
        );

        // Pruning exact new_sub removes it.
        assert_eq!(
            mgr.prune_exact_subscriptions(std::slice::from_ref(&new_sub))
                .await
                .expect("prune new"),
            1
        );
        assert_eq!(mgr.find_subscription(&new_sub.endpoint).await, None);
    }

    #[tokio::test]
    async fn state_manager_fails_fast_on_corrupt_bom_or_unknown_schema() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().to_path_buf();
        let state_path = dir.join(STATE_FILE_NAME);

        // Raw invalid UTF-8 bytes.
        std::fs::write(&state_path, [0xFFu8, 0xFEu8]).expect("write invalid utf8");
        assert!(matches!(
            StateManager::load_or_init(dir.clone(), AlertTier::Usg).await,
            Err(StoreError::InvalidFile { .. })
        ));

        // Corrupt JSON.
        std::fs::write(&state_path, b"not json").expect("write");
        assert!(matches!(
            StateManager::load_or_init(dir.clone(), AlertTier::Usg).await,
            Err(StoreError::InvalidFile { .. })
        ));

        // UTF-8 BOM.
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(br#"{"schema_version":1,"last_notified_level":{"kind":"below_threshold"},"subscriptions":[]}"#);
        std::fs::write(&state_path, bom).expect("write");
        assert!(matches!(
            StateManager::load_or_init(dir.clone(), AlertTier::Usg).await,
            Err(StoreError::InvalidFile { .. })
        ));

        // Unsupported schema_version.
        std::fs::write(&state_path, br#"{"schema_version":99,"future":true}"#).expect("write");
        assert!(matches!(
            StateManager::load_or_init(dir.clone(), AlertTier::Usg).await,
            Err(StoreError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1,
                ..
            })
        ));

        // Duplicate endpoint in state.json fails fast.
        let sub = make_sub("https://web.push.apple.com/dup", 3);
        let dup_json = serde_json::json!({
            "schema_version": 1,
            "last_notified_level": { "kind": "below_threshold" },
            "subscriptions": [sub, sub],
        });
        std::fs::write(
            &state_path,
            serde_json::to_vec(&dup_json).expect("serialize"),
        )
        .expect("write");
        assert!(matches!(
            StateManager::load_or_init(dir, AlertTier::Usg).await,
            Err(StoreError::InvalidFile { .. })
        ));
    }

    #[test]
    fn write_atomic_cleans_up_temp_files_on_error() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();

        // Create a non-empty directory at the target path so temp creation & sync_all
        // succeed, then rename over the non-empty directory fails — proving TempFileGuard
        // deletes the sibling temp file.
        let blocking_dir = dir.join("state.json");
        std::fs::create_dir(&blocking_dir).expect("mkdir");
        std::fs::write(blocking_dir.join("keep"), b"x").expect("write child");

        let err = write_atomic(&blocking_dir, b"{\"a\":1}", STATE_FILE_MODE)
            .expect_err("rename over non-empty dir must fail");
        assert!(matches!(err, StoreError::Io { .. }));

        // Verify zero leftover `.state.json.tmp.*` files remain in `dir`.
        let entries: Vec<String> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.json".to_owned()]);
    }
}
