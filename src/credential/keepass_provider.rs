use anyhow::{Context, Result};
use async_trait::async_trait;
use std::path::PathBuf;
use tracing::debug;

use super::CredentialProvider;

/// KeePass credential provider using the `keepass` crate for direct .kdbx access.
///
/// Reference format: `[group/...]entry[/field]`; the field defaults to Password.
/// - `entry` → root-level entry, Password field
/// - `entry/UserName` → root-level entry, specific field
/// - `group/entry` → entry in group, Password field
/// - `group/entry/UserName` → specific field
///
/// If a reference can be read both ways, `entry/field` wins.
pub struct KeePassProvider {
    database_path: PathBuf,
    password_env: String,
    key_file: Option<PathBuf>,
}

impl KeePassProvider {
    pub fn new(database_path: PathBuf, password_env: String, key_file: Option<PathBuf>) -> Self {
        Self {
            database_path,
            password_env,
            key_file,
        }
    }
}

#[async_trait]
impl CredentialProvider for KeePassProvider {
    async fn resolve(&self, reference: &str) -> Result<String> {
        debug!(reference, db = ?self.database_path, "resolving KeePass credential");

        let master_password = std::env::var(&self.password_env).with_context(|| {
            format!(
                "KeePass master password env var '{}' not set",
                self.password_env
            )
        })?;

        let db_path = self.database_path.clone();
        let key_file = self.key_file.clone();
        let reference = reference.to_string();

        // KeePass DB operations are blocking — run in a spawn_blocking
        tokio::task::spawn_blocking(move || {
            resolve_keepass(&db_path, &master_password, key_file.as_deref(), &reference)
        })
        .await
        .context("KeePass task panicked")?
    }
}

fn resolve_keepass(
    db_path: &std::path::Path,
    master_password: &str,
    key_file: Option<&std::path::Path>,
    reference: &str,
) -> Result<String> {
    use keepass::{Database, DatabaseKey};
    use std::fs::File;

    let mut db_file = File::open(db_path)
        .with_context(|| format!("failed to open KeePass database: {}", db_path.display()))?;

    let mut key = DatabaseKey::new();
    key = key.with_password(master_password);

    if let Some(kf_path) = key_file {
        let mut kf = File::open(kf_path)
            .with_context(|| format!("failed to open KeePass key file: {}", kf_path.display()))?;
        key = key.with_keyfile(&mut kf)
            .context("failed to read KeePass key file")?;
    }

    let db = Database::open(&mut db_file, key).context("failed to unlock KeePass database")?;

    find_value(&db.root, reference)
}

fn find_value(root: &keepass::db::Group, reference: &str) -> Result<String> {
    let parts: Vec<&str> = reference.split('/').collect();

    // Read the last part as a field name first, then as an entry name.
    let mut missing_field = None;
    if let [group @ .., entry_name, field] = parts.as_slice() {
        if let Some(entry) = find_entry(root, group, entry_name) {
            match field_value(entry, field) {
                Some(value) => return Ok(value.to_string()),
                None => missing_field = Some((entry_name, field)),
            }
        }
    }
    if let [group @ .., entry_name] = parts.as_slice() {
        if let Some(entry) = find_entry(root, group, entry_name) {
            return field_value(entry, "Password")
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("KeePass entry '{reference}' has no password"));
        }
    }

    if let Some((entry_name, field)) = missing_field {
        anyhow::bail!("KeePass entry '{entry_name}' has no field '{field}'");
    }
    anyhow::bail!(
        "KeePass entry not found for reference '{reference}' (expected [group/...]entry[/field])"
    )
}

fn find_entry<'a>(
    root: &'a keepass::db::Group,
    group_path: &[&str],
    title: &str,
) -> Option<&'a keepass::db::Entry> {
    find_group(root, group_path)?
        .children
        .iter()
        .find_map(|node| match node {
            keepass::db::Node::Entry(entry) if entry.get_title() == Some(title) => Some(entry),
            _ => None,
        })
}

fn field_value<'a>(entry: &'a keepass::db::Entry, field: &str) -> Option<&'a str> {
    match field {
        "Password" => entry.get_password(),
        "UserName" | "Username" => entry.get_username(),
        "URL" => entry.get_url(),
        _ => entry.get(field),
    }
}

fn find_group<'a>(
    group: &'a keepass::db::Group,
    path: &[&str],
) -> Option<&'a keepass::db::Group> {
    let mut current = group;

    for part in path {
        let mut found = false;
        for node in &current.children {
            if let keepass::db::Node::Group(g) = node {
                if g.name == *part {
                    current = g;
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return None;
        }
    }

    Some(current)
}

#[cfg(test)]
mod tests {
    use super::find_value;
    use keepass::db::{Entry, Group, Node, Value};

    fn entry(title: &str, password: &str) -> Node {
        let mut entry = Entry::new();
        for (key, value) in [("Title", title), ("Password", password), ("UserName", "me")] {
            entry
                .fields
                .insert(key.to_string(), Value::Unprotected(value.to_string()));
        }
        Node::Entry(entry)
    }

    #[test]
    fn resolves_all_documented_reference_forms() {
        let mut group = Group::new("work");
        group.children.push(entry("api", "in-group"));
        let mut root = Group::new("Root");
        root.children.push(entry("top", "at-root"));
        root.children.push(Node::Group(group));

        let get = |reference| find_value(&root, reference).map_err(|e| e.to_string());
        assert_eq!(get("top").unwrap(), "at-root");
        assert_eq!(get("top/UserName").unwrap(), "me");
        assert_eq!(get("work/api").unwrap(), "in-group");
        assert_eq!(get("work/api/Username").unwrap(), "me");
        assert!(get("top/nope").unwrap_err().contains("no field 'nope'"));
        assert!(get("nope/api").unwrap_err().contains("not found"));
    }
}
