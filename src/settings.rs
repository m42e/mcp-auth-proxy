use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::ExtraHeader;

/// An item stored under its own name.
pub trait Named {
    fn name(&self) -> &str;
}

/// A profile that limits tool access under a URL prefix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    /// Upstream name → list of allowed tool names.
    /// Upstreams not listed here have no tools accessible through this profile.
    pub allowed_tools: HashMap<String, Vec<String>>,
}

impl Named for Profile {
    fn name(&self) -> &str {
        &self.name
    }
}

/// Configuration for an MCP server added via the settings UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_auth_header")]
    pub auth_header: String,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default)]
    pub log_mcp_traffic: bool,
    pub credential_ref: String,
    /// Additional headers to inject, each resolved via the credential provider
    #[serde(default)]
    pub extra_headers: Vec<ExtraHeader>,
}

impl Named for McpServerConfig {
    fn name(&self) -> &str {
        &self.name
    }
}

fn default_auth_header() -> String {
    "Authorization".to_string()
}

pub type ProfileStore = JsonStore<Profile>;
pub type McpServerStore = JsonStore<McpServerConfig>;

/// Named items backed by a JSON file. A change only takes effect once it is on disk.
pub struct JsonStore<T> {
    items: RwLock<HashMap<String, T>>,
    path: PathBuf,
}

impl<T: Named + Clone + Serialize + DeserializeOwned> JsonStore<T> {
    /// Load the store. A missing file is an empty store; an unreadable one is an error, because
    /// starting empty would overwrite its contents on the next save.
    pub fn load(path: PathBuf) -> Result<Self> {
        let items = match std::fs::read_to_string(&path) {
            Ok(data) => serde_json::from_str::<Vec<T>>(&data)
                .with_context(|| {
                    format!(
                        "failed to parse {} — fix the file, or move it away to start empty",
                        path.display()
                    )
                })?
                .into_iter()
                .map(|item| (item.name().to_string(), item))
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => {
                return Err(e).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        Ok(Self {
            items: RwLock::new(items),
            path,
        })
    }

    pub async fn list(&self) -> Vec<T> {
        self.items.read().await.values().cloned().collect()
    }

    pub async fn get(&self, name: &str) -> Option<T> {
        self.items.read().await.get(name).cloned()
    }

    pub async fn upsert(&self, item: T) -> Result<()> {
        let mut items = self.items.write().await;
        let mut updated = items.clone();
        updated.insert(item.name().to_string(), item);
        self.persist(&updated)?;
        *items = updated;
        Ok(())
    }

    /// Returns whether the item existed.
    pub async fn delete(&self, name: &str) -> Result<bool> {
        let mut items = self.items.write().await;
        let mut updated = items.clone();
        if updated.remove(name).is_none() {
            return Ok(false);
        }
        self.persist(&updated)?;
        *items = updated;
        Ok(true)
    }

    fn persist(&self, items: &HashMap<String, T>) -> Result<()> {
        let mut values: Vec<&T> = items.values().collect();
        values.sort_by(|a, b| a.name().cmp(b.name()));
        let data = serde_json::to_vec_pretty(&values).context("failed to serialize settings")?;
        write_atomic(&self.path, &data)
            .with_context(|| format!("failed to save {}", self.path.display()))
    }
}

/// Replace a file in one step, so a crash or full disk cannot leave it half-written.
/// The file is readable only by its owner.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    // Write through symlinks instead of replacing them.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut temp = path.clone().into_os_string();
    temp.push(format!(".{}.tmp", std::process::id()));
    let temp = PathBuf::from(temp);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temp, &path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::temp_dir;

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.to_string(),
            allowed_tools: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn persists_across_reloads() {
        let path = temp_dir().join("data/profiles.json");
        let store = ProfileStore::load(path.clone()).unwrap();
        store.upsert(profile("a")).await.unwrap();
        store.upsert(profile("b")).await.unwrap();
        assert!(store.delete("a").await.unwrap());
        assert!(!store.delete("a").await.unwrap());

        let items = ProfileStore::load(path).unwrap().list().await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "b");
    }

    #[test]
    fn refuses_to_load_a_corrupt_file_and_leaves_it_alone() {
        let path = temp_dir().join("servers.json");
        std::fs::write(&path, "[{\"name\": ").unwrap();
        let error = McpServerStore::load(path.clone()).err().unwrap();
        assert!(format!("{error:#}").contains("servers.json"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[{\"name\": ");
    }

    #[tokio::test]
    async fn failed_save_is_reported_and_not_applied() {
        let dir = temp_dir();
        // A regular file where the data directory should be makes every save fail.
        std::fs::write(dir.join("data"), "").unwrap();
        let store = ProfileStore {
            items: Default::default(),
            path: dir.join("data/profiles.json"),
        };
        assert!(store.upsert(profile("a")).await.is_err());
        assert!(store.get("a").await.is_none());
    }
}
