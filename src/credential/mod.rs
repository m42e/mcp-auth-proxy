pub mod aws_secrets_manager;
pub mod bitwarden;
pub mod keepass_provider;
pub mod onepassword;

use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::process::Command;

use crate::config::{expand_tilde, CredentialProviderConfig};

/// Long enough for a biometric prompt, short enough that a stuck CLI becomes a visible error.
const CLI_TIMEOUT: Duration = Duration::from_secs(60);

/// Run a password-manager CLI without letting it wait forever for input it cannot get.
async fn run_cli(command: &mut Command, description: &str) -> Result<Output> {
    run_cli_with_timeout(command, description, CLI_TIMEOUT).await
}

async fn run_cli_with_timeout(
    command: &mut Command,
    description: &str,
    timeout: Duration,
) -> Result<Output> {
    command.stdin(Stdio::null()).kill_on_drop(true);
    tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "`{description}` did not finish within {}s — it may be waiting for you to unlock \
                 the vault",
                timeout.as_secs()
            )
        })?
        .with_context(|| format!("failed to run `{description}` — is the CLI installed and on PATH?"))
}

/// Trait for resolving credential references to actual secret values.
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    /// Resolve a credential reference string to its secret value.
    async fn resolve(&self, reference: &str) -> Result<String>;
}

/// Create a credential provider from configuration.
pub fn create_provider(config: &CredentialProviderConfig) -> Result<Box<dyn CredentialProvider>> {
    match config {
        CredentialProviderConfig::OnePassword { .. } => {
            Ok(Box::new(onepassword::OnePasswordProvider::new()))
        }
        CredentialProviderConfig::Bitwarden { .. } => {
            Ok(Box::new(bitwarden::BitwardenProvider::new()))
        }
        CredentialProviderConfig::KeePass {
            database_path,
            password_env,
            key_file,
        } => Ok(Box::new(keepass_provider::KeePassProvider::new(
            expand_tilde(database_path),
            password_env.clone(),
            key_file.as_deref().map(expand_tilde),
        ))),
        CredentialProviderConfig::AwsSecretsManager { region, profile } => Ok(Box::new(
            aws_secrets_manager::AwsSecretsManagerProvider::new(region.clone(), profile.clone()),
        )),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stuck_cli_times_out_with_an_explanation() {
        let error =
            run_cli_with_timeout(Command::new("sleep").arg("30"), "op read", Duration::from_millis(50))
                .await
                .unwrap_err();
        assert!(error.to_string().contains("`op read` did not finish"), "{error}");
    }
}
