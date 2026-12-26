use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::response::Response;
use http::StatusCode;
use serde_json::Value;

use super::http_upstream::{excerpt, CredentialRejected, HttpUpstream, ProxyRequest};
use super::stdio_upstream::StdioUpstream;
use crate::auth::{self, static_token::StaticTokenAuth, AuthStrategy};
use crate::config::{
    default_request_timeout_secs, AuthConfig, AuthMethod, TransportType, UpstreamConfig,
};
use crate::credential::CredentialProvider;
use crate::settings::McpServerConfig;
use crate::storage::TokenStorage;
use crate::upstream_status::UpstreamStatus;

pub enum Transport {
    Http {
        http: HttpUpstream,
        auth: Arc<dyn AuthStrategy>,
    },
    Stdio(StdioUpstream),
}

/// Shared state for a single upstream.
pub struct UpstreamState {
    /// First path segment under which the upstream is served.
    pub name: String,
    pub transport: Transport,
    pub status: UpstreamStatus,
    /// Whether this upstream was loaded from the config file (not editable via UI).
    pub from_config: bool,
    /// Auth header name for display purposes.
    pub auth_header: String,
    pub auth_prefix: Option<String>,
    /// Credential reference for display purposes.
    pub credential_ref: Option<String>,
    /// Whether MCP request and response payloads should be logged.
    pub log_mcp_traffic: bool,
    /// A configuration problem that does not stop the upstream from running.
    pub warning: Option<String>,
}

impl UpstreamState {
    /// Create an upstream from a config file entry. The config must have been validated.
    pub fn from_config(
        config: &UpstreamConfig,
        credential_provider: Arc<dyn CredentialProvider>,
        token_storage: Arc<dyn TokenStorage>,
    ) -> Result<Self> {
        let name = config.route_name().to_string();
        let request_timeout = Duration::from_secs(config.request_timeout_secs);
        let mut warning = None;

        let transport = match config.transport {
            TransportType::Http => {
                let url = config.url.as_deref().context("missing 'url'")?;
                Transport::Http {
                    http: HttpUpstream::new(
                        name.clone(),
                        url,
                        config.log_mcp_traffic,
                        request_timeout,
                    )?,
                    auth: auth::create_auth_strategy(
                        &config.auth,
                        &config.name,
                        Some(url),
                        credential_provider,
                        token_storage,
                    )?,
                }
            }
            TransportType::Stdio => {
                let credential_env = match (&config.auth.env_var, &config.auth.credential_ref) {
                    (Some(env_var), Some(credential_ref)) => Some(Arc::new(StaticTokenAuth::new(
                        env_var.clone(),
                        config.auth.prefix.clone(),
                        credential_ref.clone(),
                        credential_provider,
                    ))
                        as Arc<dyn AuthStrategy>),
                    _ => {
                        warning = Some(
                            "The credential is not passed to this process. Set env_var in \
                             [upstream.auth] to the environment variable it reads."
                                .to_string(),
                        );
                        None
                    }
                };
                if !config.auth.extra_headers.is_empty() {
                    warning = Some("extra_headers are ignored for stdio upstreams.".to_string());
                }
                Transport::Stdio(StdioUpstream::new(
                    name.clone(),
                    config.command.clone().context("missing 'command'")?,
                    config.args.clone(),
                    config.env.clone(),
                    credential_env,
                    config.log_mcp_traffic,
                    request_timeout,
                ))
            }
        };

        Ok(Self {
            name,
            transport,
            status: UpstreamStatus::default(),
            from_config: true,
            auth_header: match config.transport {
                TransportType::Http => config.auth.header.clone(),
                TransportType::Stdio => config.auth.env_var.clone().unwrap_or_default(),
            },
            auth_prefix: config.auth.prefix.clone(),
            credential_ref: config.auth.credential_ref.clone(),
            log_mcp_traffic: config.log_mcp_traffic,
            warning,
        })
    }

    /// Create an upstream from a server added in the settings UI.
    pub fn from_server(
        server: &McpServerConfig,
        credential_provider: Arc<dyn CredentialProvider>,
        token_storage: Arc<dyn TokenStorage>,
    ) -> Result<Self> {
        let auth_config = AuthConfig {
            method: AuthMethod::Static,
            header: server.auth_header.clone(),
            prefix: server.auth_prefix.clone(),
            credential_ref: Some(server.credential_ref.clone()),
            env_var: None,
            oauth: None,
            extra_headers: server.extra_headers.clone(),
        };
        let auth = auth::create_auth_strategy(
            &auth_config,
            &server.name,
            None,
            credential_provider,
            token_storage,
        )?;
        let http = HttpUpstream::new(
            server.name.clone(),
            &server.url,
            server.log_mcp_traffic,
            Duration::from_secs(default_request_timeout_secs()),
        )?;
        Ok(Self {
            name: server.name.clone(),
            transport: Transport::Http { http, auth },
            status: UpstreamStatus::default(),
            from_config: false,
            auth_header: server.auth_header.clone(),
            auth_prefix: server.auth_prefix.clone(),
            credential_ref: Some(server.credential_ref.clone()),
            log_mcp_traffic: server.log_mcp_traffic,
            warning: None,
        })
    }

    /// Name and address for error messages.
    pub fn describe(&self) -> String {
        match &self.transport {
            Transport::Http { http, .. } => {
                format!("upstream '{}' ({})", self.name, http.display_url())
            }
            Transport::Stdio(_) => format!("upstream '{}' (stdio)", self.name),
        }
    }

    pub fn login_url(&self) -> Option<String> {
        match &self.transport {
            Transport::Http { auth, .. } => auth.login_url(),
            Transport::Stdio(_) => None,
        }
    }

    /// Forward a client request. If the upstream answers 401, get a new credential and try once
    /// more; a credential that still does not work is an error of the proxy, not of the client.
    pub async fn forward(&self, request: ProxyRequest) -> Result<Response> {
        let (http, auth) = match &self.transport {
            Transport::Http { http, auth } => (http, auth),
            Transport::Stdio(stdio) => return stdio.forward(request).await,
        };

        let headers = auth
            .get_auth_headers()
            .await
            .context("could not get the credential")?;
        let mut response = http.forward(request.clone(), &headers).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }

        if let Some(renewed) = renew_credential(auth, &headers).await? {
            response = http.forward(request, &renewed).await?;
            if response.status() != StatusCode::UNAUTHORIZED {
                return Ok(response);
            }
        }
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap_or_default();
        Err(anyhow::Error::new(CredentialRejected(excerpt(&body))))
    }

    async fn fetch_tools(&self) -> Result<Vec<Value>> {
        let (http, auth) = match &self.transport {
            Transport::Http { http, auth } => (http, auth),
            Transport::Stdio(stdio) => return stdio.fetch_tools().await,
        };

        let headers = auth
            .get_auth_headers()
            .await
            .context("could not get the credential")?;
        match http.fetch_tools(&headers).await {
            Err(error) if error.is::<CredentialRejected>() => {
                match renew_credential(auth, &headers).await? {
                    Some(renewed) => http.fetch_tools(&renewed).await,
                    None => Err(error),
                }
            }
            result => result,
        }
    }

    /// List the upstream's tools and record the outcome in its status.
    pub async fn refresh_tools(&self) -> Result<Vec<Value>> {
        let _check = self.status.start_check();
        match self.fetch_tools().await {
            Ok(tools) => {
                self.status.check_succeeded(&self.name, tools.clone());
                Ok(tools)
            }
            Err(error) => {
                self.status.check_failed(format!("{error:#}"));
                Err(error)
            }
        }
    }
}

/// Replace a rejected credential. Returns `None` if there is no different one to try.
async fn renew_credential(
    auth: &Arc<dyn AuthStrategy>,
    rejected: &[(String, String)],
) -> Result<Option<Vec<(String, String)>>> {
    auth.handle_unauthorized(rejected).await?;
    let renewed = auth
        .get_auth_headers()
        .await
        .context("the upstream rejected the credential (HTTP 401) and it could not be renewed")?;
    Ok((renewed != rejected).then_some(renewed))
}
