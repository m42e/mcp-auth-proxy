mod auth;
mod config;
mod credential;
mod mcp_logging;
mod mcp_protocol;
mod proxy;
mod settings;
mod storage;
#[cfg(test)]
mod test_util;
mod upstream_status;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::{AuthMethod, Config, UpstreamConfig};
use crate::credential::CredentialProvider;
use crate::proxy::{AllowedHosts, AppState, UpstreamState};

#[derive(Parser)]
#[command(name = "mcp-auth-proxy")]
#[command(version)]
#[command(about = "MCP authentication proxy — forwards requests with injected credentials")]
struct Cli {
    /// Path to the TOML configuration file
    #[arg(short, long, default_value = "config.toml")]
    config: String,

    /// Check the config, every credential and the connection to every upstream, then exit.
    /// The exit code is 1 if anything failed
    #[arg(long)]
    validate: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    // Load config
    let config_str = std::fs::read_to_string(&cli.config)
        .with_context(|| format!("failed to read config file: {}", cli.config))?;
    let config: Config = toml::from_str(&config_str)
        .with_context(|| format!("failed to parse config file: {}", cli.config))?;
    config
        .validate()
        .with_context(|| format!("invalid config file: {}", cli.config))?;

    info!(upstreams = config.upstreams.len(), "loaded configuration");

    // Create credential provider
    let credential_provider: Arc<dyn CredentialProvider> =
        Arc::from(credential::create_provider(&config.credential_provider)?);

    // Create token storage
    let token_storage: Arc<dyn storage::TokenStorage> =
        Arc::from(storage::create_storage(&config.token_storage)?);

    // Data saved by the settings UI lives next to the config file
    let data_dir = std::path::Path::new(&cli.config)
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .join("data");
    let profile_store = settings::ProfileStore::load(data_dir.join("profiles.json"))?;
    let mcp_server_store = settings::McpServerStore::load(data_dir.join("servers.json"))?;

    // Build upstream states
    let mut upstreams = HashMap::new();
    for upstream_config in &config.upstreams {
        let upstream = UpstreamState::from_config(
            upstream_config,
            credential_provider.clone(),
            token_storage.clone(),
        )
        .with_context(|| format!("upstream '{}'", upstream_config.name))?;
        if let Some(warning) = &upstream.warning {
            warn!(upstream = %upstream.name, "{warning}");
        }
        upstreams.insert(upstream.name.clone(), Arc::new(upstream));
    }

    // Add the servers created in the settings UI
    let mut broken_servers = 0;
    for server in mcp_server_store.list().await {
        if upstreams.contains_key(&server.name) {
            warn!(
                server = %server.name,
                "ignoring the server saved in the settings UI: the config file defines one with the same name"
            );
            continue;
        }
        match UpstreamState::from_server(
            &server,
            credential_provider.clone(),
            token_storage.clone(),
        ) {
            Ok(upstream) => {
                info!(server = %server.name, "restored persisted MCP server");
                upstreams.insert(server.name.clone(), Arc::new(upstream));
            }
            Err(e) => {
                broken_servers += 1;
                error!(server = %server.name, error = %format!("{e:#}"), "failed to restore persisted MCP server");
            }
        }
    }
    for profile in profile_store.list().await {
        if upstreams.contains_key(&profile.name) {
            warn!(
                name = %profile.name,
                "a profile and an MCP server share this name; the server is unreachable until one is renamed"
            );
        }
    }

    if cli.validate {
        let failed = broken_servers
            + validate_upstreams(&config.upstreams, &upstreams, &*credential_provider).await;
        if failed > 0 {
            anyhow::bail!("validation failed for {failed} upstream(s), see above");
        }
        info!("validation successful");
        return Ok(());
    }

    // Start server
    let host = &config.server.host;
    let addr = format!("{}:{}", host, config.server.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind to {}", addr))?;
    if !proxy::is_loopback(host) {
        warn!(
            addr = %addr,
            "listening on a non-local address: everyone who can reach it can use all configured credentials"
        );
    }

    // List tools in the background, independently, so one slow upstream does not hold up others
    for upstream in upstreams.values() {
        proxy::spawn_refresh(upstream.clone());
    }

    let app = proxy::build_router(
        Arc::new(AppState {
            upstreams: upstreams.into(),
            profile_store,
            mcp_server_store,
            credential_provider,
            token_storage,
            settings_lock: Default::default(),
        }),
        AllowedHosts::new(host, &config.server.allowed_hosts),
    );

    info!(addr = %addr, "mcp-auth-proxy listening — settings and status at http://{addr}/settings");

    axum::serve(listener, app)
        .await
        .context("server error")?;

    Ok(())
}

/// Check every upstream and return how many failed.
async fn validate_upstreams(
    configs: &[UpstreamConfig],
    upstreams: &HashMap<String, Arc<UpstreamState>>,
    credential_provider: &dyn CredentialProvider,
) -> usize {
    let checks = upstreams.values().map(|upstream| async move {
        let oauth_config = configs.iter().find(|config| {
            config.route_name() == upstream.name && config.auth.method == AuthMethod::OAuth
        });
        let result = match oauth_config {
            // Connecting would open a browser, so only check what can be checked without one.
            Some(config) => validate_oauth_secrets(config, credential_provider).await,
            None => upstream
                .refresh_tools()
                .await
                .map(|tools| format!("connected, {} tools", tools.len())),
        };
        (upstream, result)
    });
    let mut results = futures_util::future::join_all(checks).await;
    results.sort_by(|(a, _), (b, _)| a.name.cmp(&b.name));

    let mut failed = 0;
    for (upstream, result) in results {
        match result {
            Ok(detail) => info!(upstream = %upstream.name, "OK: {detail}"),
            Err(e) => {
                failed += 1;
                error!(upstream = %upstream.name, "FAILED: {e:#}");
            }
        }
    }
    failed
}

async fn validate_oauth_secrets(
    config: &UpstreamConfig,
    credential_provider: &dyn CredentialProvider,
) -> Result<String> {
    let client_secret = config
        .auth
        .oauth
        .iter()
        .filter_map(|oauth| oauth.client_secret_ref.as_ref());
    let extra_headers = config.auth.extra_headers.iter().map(|h| &h.credential_ref);
    for reference in client_secret.chain(extra_headers) {
        credential_provider
            .resolve(reference)
            .await
            .with_context(|| format!("could not get the credential '{reference}'"))?;
    }
    Ok("credentials found; the OAuth login itself is not tested by --validate".to_string())
}
