use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::process::Command;
use tracing::debug;

use super::{run_cli, CredentialProvider};

/// Bitwarden credential provider using the `bw` CLI.
///
/// Supports:
/// - API key login via `BW_CLIENTID` + `BW_CLIENTSECRET` env vars
/// - Session token via `BW_SESSION` env var
/// - Interactive unlock
///
/// References are item search terms (name, ID, or URI).
pub struct BitwardenProvider {
    /// One `bw` call at a time: login and unlock change shared CLI state.
    cli: tokio::sync::Mutex<()>,
}

impl BitwardenProvider {
    pub fn new() -> Self {
        Self {
            cli: Default::default(),
        }
    }

    /// Ensure the vault is unlocked and return the session token.
    async fn get_session(&self) -> Result<Option<String>> {
        // Check if BW_SESSION is already set
        if let Some(session) = env_non_empty("BW_SESSION") {
            return Ok(Some(session));
        }

        // Check vault status
        let output = run_cli(Command::new("bw").arg("status"), "bw status").await?;
        let status = String::from_utf8_lossy(&output.stdout);
        let mut locked = status.contains("\"locked\"");

        if status.contains("\"unauthenticated\"") {
            // Try API key login if env vars are set
            if env_non_empty("BW_CLIENTID").is_none() || env_non_empty("BW_CLIENTSECRET").is_none()
            {
                anyhow::bail!(
                    "Bitwarden vault is not authenticated. Run `bw login` or set BW_CLIENTID + BW_CLIENTSECRET"
                );
            }
            let login =
                run_cli(Command::new("bw").args(["login", "--apikey"]), "bw login --apikey").await?;
            if !login.status.success() {
                anyhow::bail!("Bitwarden API key login failed: {}", stderr_text(&login));
            }
            // An API key login leaves the vault locked.
            locked = true;
        }

        if locked {
            if env_non_empty("BW_PASSWORD").is_none() {
                anyhow::bail!(
                    "Bitwarden vault is locked. Set BW_PASSWORD, or run `bw unlock` and set BW_SESSION"
                );
            }
            let unlock = run_cli(
                Command::new("bw").args(["unlock", "--passwordenv", "BW_PASSWORD", "--raw"]),
                "bw unlock",
            )
            .await?;
            if !unlock.status.success() {
                anyhow::bail!(
                    "Bitwarden could not unlock the vault with BW_PASSWORD: {}",
                    stderr_text(&unlock)
                );
            }
            let session =
                String::from_utf8(unlock.stdout).context("bw unlock returned non-UTF-8")?;
            let session = session.trim();
            if session.is_empty() {
                anyhow::bail!("`bw unlock` succeeded but returned no session key");
            }
            return Ok(Some(session.to_string()));
        }

        // Vault is unlocked without a session token (might work for some commands)
        Ok(None)
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn stderr_text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

/// Build a `bw` command. The session key goes in the environment: arguments are visible to
/// other local users.
fn bw(session: &Option<String>, args: &[&str]) -> Command {
    let mut command = Command::new("bw");
    command.args(args);
    if let Some(session) = session {
        command.env("BW_SESSION", session);
    }
    command
}

#[async_trait]
impl CredentialProvider for BitwardenProvider {
    async fn resolve(&self, reference: &str) -> Result<String> {
        debug!(reference, "resolving Bitwarden credential");

        let _guard = self.cli.lock().await;
        let session = self.get_session().await?;

        let output = run_cli(
            &mut bw(&session, &["get", "password", reference]),
            "bw get password",
        )
        .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);

            // If "get password" fails, try "get item" and extract the password field
            if stderr.contains("Not found") {
                return self.resolve_item_field(reference, &session).await;
            }

            anyhow::bail!("Bitwarden `bw get password` failed: {}", stderr.trim());
        }

        let secret =
            String::from_utf8(output.stdout).context("Bitwarden returned non-UTF-8 output")?;

        Ok(secret.trim_end().to_string())
    }
}

impl BitwardenProvider {
    /// Fallback: get the full item JSON and extract the password or a custom field.
    /// Reference format: "item-name" or "item-name/field-name"
    async fn resolve_item_field(
        &self,
        reference: &str,
        session: &Option<String>,
    ) -> Result<String> {
        let (item_name, field_name) = if let Some(pos) = reference.rfind('/') {
            (&reference[..pos], Some(&reference[pos + 1..]))
        } else {
            (reference, None)
        };

        let output = run_cli(&mut bw(session, &["get", "item", item_name]), "bw get item").await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("Bitwarden `bw get item` failed: {}", stderr.trim());
        }

        let item: serde_json::Value = serde_json::from_slice(&output.stdout)
            .context("failed to parse Bitwarden item JSON")?;

        if let Some(field) = field_name {
            // Look in custom fields
            if let Some(fields) = item["fields"].as_array() {
                for f in fields {
                    if f["name"].as_str() == Some(field) {
                        if let Some(value) = f["value"].as_str() {
                            return Ok(value.to_string());
                        }
                    }
                }
            }
            // Look in login fields
            if let Some(value) = item["login"][field].as_str() {
                return Ok(value.to_string());
            }
            anyhow::bail!(
                "Bitwarden: field '{}' not found in item '{}'",
                field,
                item_name
            );
        }

        // Default to login.password
        item["login"]["password"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow::anyhow!("Bitwarden: no password field in item '{}'", item_name))
    }
}
