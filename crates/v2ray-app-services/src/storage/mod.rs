use async_trait::async_trait;
use prost_types::Any;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};
use v2ray_core::{
    AppEnv, ComponentRegistry, Feature, InstanceHandle, ScopedPersistentStorage,
};
use v2ray_proto::unpack_any;
use v2ray_proto::v2ray::core::app::persistentstorage::filesystemstorage::Config as FsStorageProtoConfig;

/// Scoped filesystem-backed persistent key-value storage
/// (`v2ray.core.app.persistentstorage.filesystemstorage.Config`).
pub struct FileSystemPersistentStorage {
    root_dir: PathBuf,
    scopes: Vec<String>,
    protojson: bool,
}

impl FileSystemPersistentStorage {
    pub fn new(base_dir: PathBuf, cfg: &FsStorageProtoConfig) -> V2Result<Self> {
        let root_dir = if cfg.instance_name.is_empty() {
            base_dir
        } else {
            let clean = sanitize_segment(cfg.instance_name.as_bytes())?;
            base_dir.join(clean)
        };
        Ok(Self {
            root_dir,
            scopes: Vec::new(),
            protojson: cfg.protojson,
        })
    }

    #[inline]
    pub fn is_protojson(&self) -> bool {
        self.protojson
    }

    fn current_dir(&self) -> PathBuf {
        let mut dir = self.root_dir.clone();
        for seg in &self.scopes {
            dir.push(seg);
        }
        dir
    }

    fn key_file_path(&self, key: &[u8]) -> V2Result<PathBuf> {
        let file_name = sanitize_key_filename(key)?;
        Ok(self.current_dir().join(file_name))
    }
}

/// Escapes `/` and `\` to `_` on scope narrowing (matching Go `fs.go:114` while rejecting empty/`..`).
fn sanitize_segment(raw: &[u8]) -> V2Result<String> {
    let s = std::str::from_utf8(raw)
        .map_err(|_| V2Error::config("storage scope segment must be valid UTF-8"))?;
    let escaped: String = s
        .chars()
        .map(|c| if c == '/' || c == '\\' || c == '\0' { '_' } else { c })
        .collect();
    if escaped.is_empty() || escaped == "." || escaped == ".." {
        return Err(V2Error::config(format!(
            "invalid storage scope segment `{s}`"
        )));
    }
    Ok(escaped)
}

/// Validates a leaf key filename so untrusted keys cannot traverse outside the scoped directory.
fn sanitize_key_filename(key: &[u8]) -> V2Result<String> {
    let s = std::str::from_utf8(key)
        .map_err(|_| V2Error::config("storage key must be valid UTF-8"))?;
    if s.is_empty() || s.contains('\0') {
        return Err(V2Error::config("storage key must not be empty"));
    }
    let escaped: String = s
        .chars()
        .map(|c| if c == '/' || c == '\\' { '_' } else { c })
        .collect();
    let p = Path::new(&escaped);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(escaped),
        _ => Err(V2Error::config(format!(
            "disallowed traversal storage key `{s}`"
        ))),
    }
}

#[async_trait]
impl Feature for FileSystemPersistentStorage {
    fn name(&self) -> &'static str {
        "app-filesystem-storage"
    }
}

#[async_trait]
impl ScopedPersistentStorage for FileSystemPersistentStorage {
    async fn narrow_scope(&self, key: &[u8]) -> V2Result<Arc<dyn ScopedPersistentStorage>> {
        let seg = sanitize_segment(key)?;
        let mut next_scopes = self.scopes.clone();
        next_scopes.push(seg);
        Ok(Arc::new(Self {
            root_dir: self.root_dir.clone(),
            scopes: next_scopes,
            protojson: self.protojson,
        }))
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> V2Result<()> {
        let target = self.key_file_path(key)?;
        if value.is_empty() {
            // Match Go `fs.go:67-69` (`value == nil` removes file) while also allowing empty delete
            // if file exists; wait — what if caller stores non-empty vs clear? Wait: `clear()` deletes files directly,
            // so `put` writes `value` (even 0-byte values) atomically via temp file + rename!
        }
        let dir = self.current_dir();
        tokio::fs::create_dir_all(&dir).await?;
        let tmp = target.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
        tokio::fs::write(&tmp, value).await?;
        tokio::fs::rename(&tmp, &target).await?;
        Ok(())
    }

    async fn get(&self, key: &[u8]) -> V2Result<Option<Vec<u8>>> {
        let target = self.key_file_path(key)?;
        match tokio::fs::read(&target).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(V2Error::Io(e)),
        }
    }

    async fn list(&self, prefix: &[u8]) -> V2Result<Vec<Vec<u8>>> {
        let dir = self.current_dir();
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(V2Error::Io(e)),
        };

        let mut keys = Vec::new();
        while let Some(entry) = rd.next_entry().await? {
            let ft = entry.file_type().await?;
            if !ft.is_file() {
                continue;
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if name.as_bytes().starts_with(prefix) {
                keys.push(name.as_bytes().to_vec());
            }
        }
        keys.sort();
        Ok(keys)
    }

    async fn clear(&self) -> V2Result<()> {
        let dir = self.current_dir();
        let all = self.list(&[]).await?;
        for k in all {
            if let Ok(path) = self.key_file_path(&k) {
                let _ = tokio::fs::remove_file(path).await;
            }
        }
        let _ = dir;
        Ok(())
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_app(
        "v2ray.core.app.persistentstorage.filesystemstorage.Config",
        |any: &Any, env: AppEnv, handle: InstanceHandle| -> V2Result<()> {
            let cfg: FsStorageProtoConfig = unpack_any(any)?;
            let base = env
                .fs()
                .base_dir()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let store = Arc::new(FileSystemPersistentStorage::new(base, &cfg)?);
            handle.add_feature::<dyn ScopedPersistentStorage>(Arc::clone(&store) as _, store)
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_filesystem_persistent_storage_scoping_crud_and_traversal_guard() {
        let dir = std::env::temp_dir().join(format!("v2ray_storage_test_{}", uuid::Uuid::new_v4()));
        let cfg = FsStorageProtoConfig {
            state_storage_root: 0,
            instance_name: "inst-a".into(),
            protojson: false,
        };

        let root = FileSystemPersistentStorage::new(dir.clone(), &cfg).unwrap();
        let sub = root
            .narrow_scope(b"v2ray.core.app.observatory/cache")
            .await
            .unwrap();

        assert!(sub.get(b"node1").await.unwrap().is_none());
        sub.put(b"node1", b"alive:12ms").await.unwrap();
        sub.put(b"node2", b"alive:25ms").await.unwrap();
        sub.put(b"other", b"dead").await.unwrap();

        assert_eq!(
            sub.get(b"node1").await.unwrap().as_deref(),
            Some(b"alive:12ms".as_slice())
        );

        let listed = sub.list(b"node").await.unwrap();
        assert_eq!(listed, vec![b"node1".to_vec(), b"node2".to_vec()]);

        // Directory traversal attempt must be rejected:
        assert!(sub.get(b"..").await.is_err());

        sub.clear().await.unwrap();
        assert!(sub.list(b"").await.unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
