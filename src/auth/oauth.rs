use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use oauth2::basic::{BasicClient, BasicErrorResponseType};
use oauth2::{
    AsyncHttpClient, AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge,
    RedirectUrl, RequestTokenError, Scope, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use super::AuthStrategy;
use crate::config::OAuthConfig;
use crate::credential::CredentialProvider;
use crate::storage::TokenStorage;

const TOKEN_EXPIRY_BUFFER: Duration = Duration::from_secs(300); // 5 minutes
/// Upper bound for a server-supplied token lifetime.
const MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);
/// How long the login page may stay unanswered.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// After a failed login, wait this long before opening another browser tab. MCP clients retry on
/// their own and would otherwise open one tab per attempt.
const LOGIN_RETRY_DELAY: Duration = Duration::from_secs(30);
/// A token rejected this soon after login means that logging in again will not help.
const FRESH_LOGIN: Duration = Duration::from_secs(60);

/// Upstreams usually share a callback port, so logins on the same port take turns.
fn login_lock(port: u16) -> Arc<tokio::sync::Mutex<()>> {
    type Locks = StdMutex<HashMap<u16, Arc<tokio::sync::Mutex<()>>>>;
    static LOCKS: LazyLock<Locks> = LazyLock::new(Default::default);
    LOCKS.lock().unwrap().entry(port).or_default().clone()
}

type OpenBrowser = Arc<dyn Fn(&str) + Send + Sync>;

/// OAuth 2.1 authentication with Dynamic Client Registration (DCR) and PKCE.
pub struct OAuthAuth {
    inner: Arc<OAuthInner>,
}

struct OAuthInner {
    upstream_name: String,
    header_name: String,
    config: OAuthConfig,
    resource_url: String,
    http_client: reqwest::Client,
    credential_provider: Arc<dyn CredentialProvider>,
    token_storage: Arc<dyn TokenStorage>,
    state: RwLock<OAuthState>,
    /// Set while a login is waiting for the user.
    login_url: StdMutex<Option<String>>,
    login_timeout: Duration,
    open_browser: OpenBrowser,
}

#[derive(Default)]
struct OAuthState {
    /// Discovered server metadata
    metadata: Option<ServerMetadata>,
    /// DCR client credentials
    client_credentials: Option<ClientCredentials>,
    /// Current access token + expiry
    access_token: Option<CachedAccessToken>,
    /// Refresh token
    refresh_token: Option<String>,
    /// When the user last completed a login
    last_login: Option<Instant>,
    /// Why the last login failed, until one succeeds
    login_failure: Option<(Instant, String)>,
}

struct CachedAccessToken {
    value: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientCredentials {
    client_id: String,
    client_secret: Option<String>,
    #[serde(default = "default_client_auth_method")]
    token_endpoint_auth_method: String,
    /// Redirect URI this client was registered with (unknown for older stored registrations)
    #[serde(default)]
    redirect_uri: Option<String>,
}

fn default_client_auth_method() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Deserialize)]
struct ServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    authorization_response_iss_parameter_supported: Option<bool>,
    #[serde(skip)]
    resource_scopes: Vec<String>,
    #[serde(skip)]
    resource_identifier: String,
}

#[derive(Debug, Deserialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Option<Vec<String>>,
}

#[derive(Debug, Default)]
struct CallbackResponse {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

enum RefreshError {
    /// The server could not be reached or is having trouble; the refresh token may still be good.
    Temporary(anyhow::Error),
    /// The server refused the refresh token, or the client itself.
    Rejected {
        error: anyhow::Error,
        client_rejected: bool,
    },
}

#[derive(Debug, Serialize)]
struct DcrRequest {
    client_name: String,
    application_type: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
}

#[derive(Debug, Deserialize)]
struct DcrResponse {
    client_id: String,
    client_secret: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

impl OAuthAuth {
    pub fn new(
        upstream_name: String,
        header_name: String,
        config: &OAuthConfig,
        resource_url: String,
        credential_provider: Arc<dyn CredentialProvider>,
        token_storage: Arc<dyn TokenStorage>,
    ) -> Result<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("failed to create HTTP client for OAuth")?;

        let inner = OAuthInner {
            upstream_name,
            header_name,
            config: config.clone(),
            resource_url: canonical_resource_url(&resource_url)?,
            http_client,
            credential_provider,
            token_storage,
            state: RwLock::default(),
            login_url: StdMutex::default(),
            login_timeout: LOGIN_TIMEOUT,
            open_browser: Arc::new(open_system_browser),
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

fn open_system_browser(url: &str) {
    let url = url.to_string();
    // `open` can block until the browser has started.
    tokio::task::spawn_blocking(move || {
        if let Err(error) = open::that(&url) {
            warn!(%error, "could not open a browser — open the login URL above yourself");
        }
    });
}

impl OAuthInner {
    fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.config.redirect_port)
    }

    fn storage_key(&self, issuer: &str, suffix: &str) -> String {
        use sha2::{Digest, Sha256};

        let issuer_hash = Sha256::digest(issuer.as_bytes());
        let issuer_key = issuer_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("oauth_{}_{}_{}", self.upstream_name, issuer_key, suffix)
    }

    /// Discover and validate OAuth server metadata for the configured issuer.
    async fn discover(&self) -> Result<ServerMetadata> {
        let issuer = self.config.server_url.as_str();
        let (resource_identifier, resource_scopes) =
            self.validate_resource_metadata(issuer).await?;
        let metadata_urls = authorization_metadata_urls(issuer)?;
        let mut last_error = None;
        let mut metadata = None;

        for well_known_url in metadata_urls {
            debug!(url = %well_known_url, issuer, "discovering OAuth server metadata");
            let response = match self.http_client.get(&well_known_url).send().await {
                Ok(response) => response,
                Err(error) => {
                    last_error = Some(error.to_string());
                    continue;
                }
            };
            if response.status() == reqwest::StatusCode::NOT_FOUND
                || response.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED
            {
                continue;
            }
            if !response.status().is_success() {
                last_error = Some(format!(
                    "metadata endpoint returned HTTP {}",
                    response.status()
                ));
                continue;
            }

            match response.json::<ServerMetadata>().await {
                Ok(candidate) if candidate.issuer == issuer => {
                    metadata = Some(candidate);
                    break;
                }
                Ok(candidate) => {
                    anyhow::bail!(
                        "OAuth metadata issuer mismatch: configured '{}', metadata declares '{}'",
                        issuer,
                        candidate.issuer
                    );
                }
                Err(error) => last_error = Some(format!("invalid metadata: {error}")),
            }
        }

        let mut metadata = metadata.ok_or_else(|| {
            anyhow::anyhow!(
                "OAuth metadata discovery failed for issuer '{}': {}",
                issuer,
                last_error.unwrap_or_else(|| "no supported metadata endpoint found".to_string())
            )
        })?;
        // These URLs come from the server; one of them is handed to the browser.
        for (name, endpoint) in [
            ("authorization_endpoint", Some(&metadata.authorization_endpoint)),
            ("token_endpoint", Some(&metadata.token_endpoint)),
            ("registration_endpoint", metadata.registration_endpoint.as_ref()),
        ] {
            if let Some(endpoint) = endpoint {
                let parsed = url::Url::parse(endpoint)
                    .with_context(|| format!("OAuth metadata has an invalid {name}"))?;
                if !is_secure_url(&parsed) {
                    anyhow::bail!("OAuth metadata has an insecure {name}: '{endpoint}'");
                }
            }
        }
        metadata.resource_scopes = resource_scopes;
        metadata.resource_identifier = resource_identifier;

        debug!(
            auth_endpoint = %metadata.authorization_endpoint,
            token_endpoint = %metadata.token_endpoint,
            has_registration = metadata.registration_endpoint.is_some(),
            "OAuth discovery complete"
        );

        Ok(metadata)
    }

    async fn validate_resource_metadata(&self, issuer: &str) -> Result<(String, Vec<String>)> {
        let (challenged_metadata_url, challenged_scopes) =
            self.discover_protected_resource_challenge().await;
        let metadata_urls = match challenged_metadata_url {
            Some(url) => vec![validate_metadata_url(&url)?],
            None => protected_resource_metadata_urls(&self.resource_url)?,
        };
        for metadata_url in metadata_urls {
            let response = self
                .http_client
                .get(&metadata_url)
                .send()
                .await
                .with_context(|| {
                    format!("failed to fetch protected resource metadata from {metadata_url}")
                })?;
            if response.status() == reqwest::StatusCode::NOT_FOUND
                || response.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED
            {
                continue;
            }
            if !response.status().is_success() {
                anyhow::bail!(
                    "protected resource metadata request to {} returned HTTP {}",
                    metadata_url,
                    response.status()
                );
            }

            let metadata: ProtectedResourceMetadata = response
                .json()
                .await
                .context("failed to parse protected resource metadata")?;
            let declared_resource = canonical_resource_url(&metadata.resource)?;
            if !resource_is_same_or_parent(&self.resource_url, &declared_resource)? {
                anyhow::bail!(
                    "protected resource metadata identifies '{}', which does not cover '{}'",
                    declared_resource,
                    self.resource_url
                );
            }
            if !metadata
                .authorization_servers
                .iter()
                .any(|authorization_server| authorization_server == issuer)
            {
                anyhow::bail!(
                    "configured OAuth issuer '{}' is not listed by protected resource '{}'",
                    issuer,
                    self.resource_url
                );
            }
            // A scope challenge is authoritative for this resource operation. Otherwise honor
            // explicit config, then fall back to the resource's advertised minimal scopes.
            let scopes = if let Some(challenged_scopes) = challenged_scopes.as_ref() {
                challenged_scopes.clone()
            } else if self.config.scopes.is_empty() {
                metadata.scopes_supported.clone().unwrap_or_default()
            } else {
                self.config.scopes.clone()
            };
            return Ok((declared_resource, scopes));
        }

        anyhow::bail!(
            "protected resource metadata was not found for '{}'",
            self.resource_url
        )
    }

    /// Read the resource metadata URL and scope guidance from the server's Bearer challenge.
    /// The probe is unauthenticated and intentionally best-effort; servers that do not expose a
    /// challenge on GET can still use the standard well-known metadata URLs.
    async fn discover_protected_resource_challenge(&self) -> (Option<String>, Option<Vec<String>>) {
        let response = self
            .http_client
            .get(&self.resource_url)
            .header(
                reqwest::header::ACCEPT,
                "text/event-stream, application/json",
            )
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        let Ok(response) = response else {
            return (None, None);
        };

        parse_bearer_challenge(response.headers())
    }

    /// Perform Dynamic Client Registration.
    async fn register_client(&self, metadata: &ServerMetadata) -> Result<ClientCredentials> {
        let registration_endpoint = metadata
            .registration_endpoint
            .as_ref()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "OAuth server does not support Dynamic Client Registration (no registration_endpoint)"
                )
            })?;

        let redirect_uri = self.redirect_uri();

        let dcr_request = DcrRequest {
            client_name: self.config.client_name.clone(),
            application_type: "native".to_string(),
            redirect_uris: vec![redirect_uri.clone()],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: "none".to_string(),
        };

        debug!(endpoint = %registration_endpoint, "performing Dynamic Client Registration");

        let resp = self
            .http_client
            .post(registration_endpoint)
            .json(&dcr_request)
            .send()
            .await
            .context("DCR request failed")?;

        if !resp.status().is_success() {
            anyhow::bail!(
                "DCR failed with status {}: {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }

        let dcr_resp: DcrResponse = resp.json().await.context("failed to parse DCR response")?;

        let token_endpoint_auth_method = dcr_resp
            .token_endpoint_auth_method
            .unwrap_or_else(|| "none".to_string());

        let creds = ClientCredentials {
            client_id: dcr_resp.client_id,
            client_secret: (token_endpoint_auth_method != "none")
                .then_some(dcr_resp.client_secret)
                .flatten(),
            token_endpoint_auth_method,
            redirect_uri: Some(redirect_uri),
        };

        let creds_json =
            serde_json::to_string(&creds).context("failed to serialize DCR credentials")?;
        self.store(metadata, "client", &creds_json).await;

        info!(client_id = %creds.client_id, "DCR registration successful");

        Ok(creds)
    }

    /// Persist a secret. The session keeps working without it, so a storage problem is a warning
    /// about the next restart, not a failed login.
    async fn store(&self, metadata: &ServerMetadata, suffix: &str, value: &str) {
        let key = self.storage_key(&metadata.issuer, suffix);
        if let Err(error) = self.token_storage.set(&key, value).await {
            warn!(
                upstream = %self.upstream_name,
                error = %format!("{error:#}"),
                "could not save the OAuth {suffix}; you will have to log in again after a restart"
            );
        }
    }

    async fn forget(&self, metadata: &ServerMetadata, suffix: &str) {
        let key = self.storage_key(&metadata.issuer, suffix);
        if let Err(error) = self.token_storage.delete(&key).await {
            warn!(
                upstream = %self.upstream_name,
                error = %format!("{error:#}"),
                "could not delete the stored OAuth {suffix}"
            );
        }
    }

    /// Run the full PKCE authorization code flow.
    async fn authorize(
        &self,
        metadata: &ServerMetadata,
        client_creds: &ClientCredentials,
    ) -> Result<(String, Option<String>, Option<Duration>)> {
        let mut client = BasicClient::new(ClientId::new(client_creds.client_id.clone()))
            .set_auth_uri(AuthUrl::new(metadata.authorization_endpoint.clone())?)
            .set_token_uri(TokenUrl::new(metadata.token_endpoint.clone())?)
            .set_redirect_uri(RedirectUrl::new(self.redirect_uri())?);

        if let Some(ref secret) = client_creds.client_secret {
            client = client.set_client_secret(ClientSecret::new(secret.clone()));
        }
        if client_creds.token_endpoint_auth_method == "client_secret_post" {
            client = client.set_auth_type(AuthType::RequestBody);
        }

        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

        let mut auth_request = client
            .authorize_url(CsrfToken::new_random)
            .add_extra_param("resource", metadata.resource_identifier.as_str());

        for scope in &metadata.resource_scopes {
            auth_request = auth_request.add_scope(Scope::new(scope.clone()));
        }

        let (auth_url, csrf_state) = auth_request.set_pkce_challenge(pkce_challenge).url();

        let port = self.config.redirect_port;
        let login_lock = login_lock(port);
        let _login = login_lock.lock().await;
        // Bind before opening the browser so a fast redirect cannot beat the listener.
        let listener = TcpListener::bind(("127.0.0.1", port)).await.with_context(|| {
            format!("cannot receive the OAuth login: port {port} is unavailable (see redirect_port)")
        })?;

        info!(
            upstream = %self.upstream_name,
            url = %auth_url,
            "login required — opening the browser; if nothing opens, visit this URL"
        );
        let _shown = LoginUrlGuard::show(&self.login_url, auth_url.as_str());
        (self.open_browser)(auth_url.as_str());

        let (callback, browser) = tokio::time::timeout(
            self.login_timeout,
            wait_for_callback(listener, csrf_state.secret()),
        )
        .await
        .map_err(|_| LoginTimedOut(self.login_timeout))??;

        // The browser hears back only once the outcome is known.
        let result = async {
            let code = check_callback(metadata, callback)?;
            client
                .exchange_code(AuthorizationCode::new(code))
                .set_pkce_verifier(pkce_verifier)
                .add_extra_param("resource", metadata.resource_identifier.as_str())
                .request_async(&self.http_client)
                .await
                .context("the login succeeded, but exchanging the code for a token failed")
        }
        .await;
        let (status, title, message) = match result {
            Ok(_) => (
                "200 OK",
                "Login complete",
                "You can close this window. The proxy is connected.",
            ),
            Err(_) => (
                "400 Bad Request",
                "Login failed",
                "The reason is shown on the proxy's settings page (/settings) and in its log.",
            ),
        };
        respond(browser, status, title, message).await;
        let token = result?;

        let refresh_token = token.refresh_token().map(|t| t.secret().clone());
        if let Some(ref refresh_token) = refresh_token {
            self.store(metadata, "refresh_token", refresh_token).await;
        }

        info!(upstream = %self.upstream_name, "OAuth login successful");

        Ok((
            token.access_token().secret().clone(),
            refresh_token,
            token.expires_in(),
        ))
    }

    /// Refresh the access token using the refresh token.
    async fn refresh_access_token(
        &self,
        metadata: &ServerMetadata,
        client_creds: &ClientCredentials,
        refresh_token: &str,
    ) -> Result<(String, Option<String>, Option<Duration>), RefreshError> {
        let token_url = TokenUrl::new(metadata.token_endpoint.clone())
            .map_err(|e| RefreshError::Temporary(e.into()))?;
        let mut client = BasicClient::new(ClientId::new(client_creds.client_id.clone()))
            .set_token_uri(token_url);

        if let Some(ref secret) = client_creds.client_secret {
            client = client.set_client_secret(ClientSecret::new(secret.clone()));
        }
        if client_creds.token_endpoint_auth_method == "client_secret_post" {
            client = client.set_auth_type(AuthType::RequestBody);
        }

        debug!("refreshing OAuth access token");

        // The oauth2 crate hides the HTTP status, which is what separates an outage (keep the
        // token) from a refusal (log in again).
        let status = Arc::new(AtomicU16::new(0));
        let http = |request: oauth2::HttpRequest| {
            let client = self.http_client.clone();
            let status = status.clone();
            async move {
                let response = client.call(request).await;
                if let Ok(response) = &response {
                    status.store(response.status().as_u16(), Ordering::Relaxed);
                }
                response
            }
        };
        let token = client
            .exchange_refresh_token(&oauth2::RefreshToken::new(refresh_token.to_string()))
            .add_extra_param("resource", metadata.resource_identifier.as_str())
            .request_async(&http)
            .await
            .map_err(|error| {
                let client_rejected = matches!(
                    &error,
                    RequestTokenError::ServerResponse(response) if matches!(
                        response.error(),
                        BasicErrorResponseType::InvalidClient
                            | BasicErrorResponseType::UnauthorizedClient
                    )
                );
                let error = anyhow::Error::new(error).context("OAuth token refresh failed");
                match status.load(Ordering::Relaxed) {
                    0 | 429 | 500.. => RefreshError::Temporary(error),
                    _ => RefreshError::Rejected {
                        error,
                        client_rejected,
                    },
                }
            })?;

        let new_refresh_token = token.refresh_token().map(|t| t.secret().clone());
        if let Some(ref refresh_token) = new_refresh_token {
            self.store(metadata, "refresh_token", refresh_token).await;
        }

        Ok((
            token.access_token().secret().clone(),
            new_refresh_token,
            token.expires_in(),
        ))
    }

    /// Client credentials from the config, from storage, or newly registered.
    async fn client_credentials(&self, metadata: &ServerMetadata) -> Result<ClientCredentials> {
        let Some(client_id) = self.config.client_id.as_ref() else {
            // Try loading issuer-bound credentials before performing DCR.
            let stored = self
                .token_storage
                .get(&self.storage_key(&metadata.issuer, "client"))
                .await?;
            if let Some(json) = stored {
                match serde_json::from_str::<ClientCredentials>(&json) {
                    // A client registered for another callback port would be refused at login.
                    Ok(creds)
                        if creds
                            .redirect_uri
                            .as_ref()
                            .is_none_or(|uri| *uri == self.redirect_uri()) =>
                    {
                        return Ok(creds)
                    }
                    Ok(_) => info!("redirect_port changed; registering a new OAuth client"),
                    Err(error) => {
                        warn!(%error, "stored OAuth client is unreadable; registering a new one")
                    }
                }
            }
            return self.register_client(metadata).await;
        };

        let client_secret = match self.config.client_secret_ref.as_deref() {
            Some(reference) => Some(
                self.credential_provider
                    .resolve(reference)
                    .await
                    .context("failed to resolve client_secret_ref")?,
            ),
            None => None,
        };
        let token_endpoint_auth_method = self
            .config
            .token_endpoint_auth_method
            .clone()
            .unwrap_or_else(|| {
                if client_secret.is_some() {
                    "client_secret_basic".to_string()
                } else {
                    "none".to_string()
                }
            });
        if token_endpoint_auth_method == "none" && client_secret.is_some() {
            anyhow::bail!(
                "OAuth client_secret_ref requires client_secret_basic or client_secret_post"
            );
        }
        if token_endpoint_auth_method != "none" && client_secret.is_none() {
            anyhow::bail!(
                "OAuth token endpoint auth method '{token_endpoint_auth_method}' requires client_secret_ref"
            );
        }
        Ok(ClientCredentials {
            client_id: client_id.clone(),
            client_secret,
            token_endpoint_auth_method,
            redirect_uri: None,
        })
    }

    async fn cached_token(&self) -> Option<String> {
        let state = self.state.read().await;
        state
            .access_token
            .as_ref()
            .filter(|token| token.expires_at > Instant::now())
            .map(|token| token.value.clone())
    }

    /// Get a new access token, refreshing or logging in as needed.
    async fn renew_token(&self) -> Result<String> {
        let mut state = self.state.write().await;

        // Another request may have renewed it while this one waited for the lock.
        if let Some(ref token) = state.access_token {
            if token.expires_at > Instant::now() {
                return Ok(token.value.clone());
            }
        }

        // Ensure metadata is discovered
        let metadata = match state.metadata.clone() {
            Some(metadata) => metadata,
            None => {
                let metadata = self.discover().await?;
                state.metadata = Some(metadata.clone());
                metadata
            }
        };

        if state.client_credentials.is_none() {
            state.client_credentials = Some(self.client_credentials(&metadata).await?);
        }
        if state.refresh_token.is_none() {
            state.refresh_token = self
                .token_storage
                .get(&self.storage_key(&metadata.issuer, "refresh_token"))
                .await?;
        }

        let mut result = None;
        if let (Some(refresh_token), Some(client)) =
            (state.refresh_token.clone(), state.client_credentials.clone())
        {
            match self
                .refresh_access_token(&metadata, &client, &refresh_token)
                .await
            {
                Ok(tokens) => result = Some(tokens),
                Err(RefreshError::Temporary(error)) => {
                    return Err(error.context(
                        "the OAuth server is unavailable; your login is kept and will be retried",
                    ));
                }
                Err(RefreshError::Rejected {
                    error,
                    client_rejected,
                }) => {
                    warn!(
                        upstream = %self.upstream_name,
                        error = %format!("{error:#}"),
                        "OAuth session expired, a new login is needed"
                    );
                    state.refresh_token = None;
                    self.forget(&metadata, "refresh_token").await;
                    if client_rejected && self.config.client_id.is_none() {
                        self.forget(&metadata, "client").await;
                        state.client_credentials = Some(self.register_client(&metadata).await?);
                    }
                }
            }
        }

        let (access_token, refresh_token, expires_in) = match result {
            Some(tokens) => tokens,
            None => self.login(&mut state, &metadata).await?,
        };

        let lifetime = expires_in
            .unwrap_or(Duration::from_secs(3600))
            .min(MAX_TOKEN_LIFETIME);
        let expiry_buffer = TOKEN_EXPIRY_BUFFER.min(lifetime / 10);
        state.access_token = Some(CachedAccessToken {
            value: access_token.clone(),
            expires_at: Instant::now() + lifetime.saturating_sub(expiry_buffer),
        });
        if refresh_token.is_some() {
            state.refresh_token = refresh_token;
        }

        Ok(access_token)
    }

    async fn login(
        &self,
        state: &mut OAuthState,
        metadata: &ServerMetadata,
    ) -> Result<(String, Option<String>, Option<Duration>)> {
        if let Some((failed_at, reason)) = &state.login_failure {
            if let Some(wait) = LOGIN_RETRY_DELAY.checked_sub(failed_at.elapsed()) {
                anyhow::bail!(
                    "{reason} (a new login can be started in {}s)",
                    wait.as_secs() + 1
                );
            }
        }
        let client = match state.client_credentials.clone() {
            Some(client) => client,
            None => self.client_credentials(metadata).await?,
        };

        match self.authorize(metadata, &client).await {
            Ok(tokens) => {
                state.login_failure = None;
                state.last_login = Some(Instant::now());
                Ok(tokens)
            }
            Err(error) => {
                // The login page never came back. If the server no longer knows our registered
                // client it can only say so in the browser, so register again next time.
                if error.is::<LoginTimedOut>() && self.config.client_id.is_none() {
                    state.client_credentials = None;
                    self.forget(metadata, "client").await;
                }
                state.login_failure = Some((Instant::now(), format!("{error:#}")));
                Err(error)
            }
        }
    }
}

#[async_trait]
impl AuthStrategy for OAuthAuth {
    async fn get_auth_headers(&self) -> Result<Vec<(String, String)>> {
        let token = match self.inner.cached_token().await {
            Some(token) => token,
            None => {
                // Run detached: MCP clients give up long before a person has finished logging in,
                // and that must not close the callback listener under them.
                let inner = self.inner.clone();
                tokio::spawn(async move { inner.renew_token().await })
                    .await
                    .context("OAuth task failed")??
            }
        };
        Ok(vec![(
            self.inner.header_name.clone(),
            format!("Bearer {token}"),
        )])
    }

    async fn handle_unauthorized(&self, rejected: &[(String, String)]) -> Result<()> {
        let mut state = self.inner.state.write().await;
        // Another request may already have replaced the rejected token.
        let is_current = state.access_token.as_ref().is_some_and(|token| {
            let value = format!("Bearer {}", token.value);
            rejected.iter().any(|(_, rejected)| *rejected == value)
        });
        if !is_current {
            return Ok(());
        }
        debug!("upstream returned 401 — clearing cached OAuth token");
        state.access_token = None;
        if state
            .last_login
            .is_some_and(|login| login.elapsed() < FRESH_LOGIN)
        {
            state.login_failure = Some((
                Instant::now(),
                "the upstream rejected the token from a login that just completed — check that \
                 this account has access, and the configured scopes"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn login_url(&self) -> Option<String> {
        self.inner.login_url.lock().unwrap().clone()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("OAuth login was not completed in the browser within {}s", .0.as_secs())]
struct LoginTimedOut(Duration);

/// Publishes the login URL for as long as the login is waiting.
struct LoginUrlGuard<'a>(&'a StdMutex<Option<String>>);

impl<'a> LoginUrlGuard<'a> {
    fn show(slot: &'a StdMutex<Option<String>>, url: &str) -> Self {
        *slot.lock().unwrap() = Some(url.to_string());
        Self(slot)
    }
}

impl Drop for LoginUrlGuard<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap() = None;
    }
}

/// Wait for the browser to come back from this login. Anything else that connects to the port
/// (favicon requests, idle preconnects, tabs from an earlier attempt) is answered and ignored.
async fn wait_for_callback(
    listener: TcpListener,
    expected_state: &str,
) -> Result<(CallbackResponse, TcpStream)> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("failed to accept OAuth callback connection")?;
                let tx = tx.clone();
                tokio::spawn(async move {
                    let read = tokio::time::timeout(Duration::from_secs(10), read_callback(stream));
                    if let Ok(Some(callback)) = read.await {
                        let _ = tx.send(callback).await;
                    }
                });
            }
            Some((callback, stream)) = rx.recv() => {
                let matches = match callback.state.as_deref() {
                    Some(state) => state == expected_state,
                    // Some servers leave out the state when reporting an error.
                    None => callback.error.is_some(),
                };
                if matches {
                    return Ok((callback, stream));
                }
                warn!("ignoring an OAuth callback that does not belong to the current login");
                respond(
                    stream,
                    "400 Bad Request",
                    "Outdated login page",
                    "This page belongs to an earlier login attempt. Please use the newest one.",
                )
                .await;
            }
        }
    }
}

/// Read one HTTP request; returns `None` (after answering) if it is not an OAuth callback.
async fn read_callback(mut stream: TcpStream) -> Option<(CallbackResponse, TcpStream)> {
    use tokio::io::AsyncReadExt;

    let mut request = Vec::new();
    let mut chunk = [0u8; 4096];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 || request.len() > 64 * 1024 {
            return None;
        }
        request.extend_from_slice(&chunk[..n]);
    }

    let request = String::from_utf8_lossy(&request);
    let mut parts = request.lines().next()?.split_whitespace();
    let (method, path) = (parts.next()?, parts.next()?);
    let url = url::Url::parse(&format!("http://127.0.0.1{path}")).ok();
    let Some(url) = url.filter(|url| method == "GET" && url.path() == "/callback") else {
        respond(stream, "404 Not Found", "Not found", "").await;
        return None;
    };

    let mut callback = CallbackResponse::default();
    for (key, value) in url.query_pairs() {
        let value = Some(value.into_owned());
        match key.as_ref() {
            "code" => callback.code = value,
            "state" => callback.state = value,
            "iss" => callback.iss = value,
            "error" => callback.error = value,
            "error_description" => callback.error_description = value,
            _ => {}
        }
    }
    Some((callback, stream))
}

/// Answer the browser. Never put text from the authorization server into this HTML.
async fn respond(mut stream: TcpStream, status: &str, title: &str, message: &str) {
    use tokio::io::AsyncWriteExt;

    let body = format!(
        "<!DOCTYPE html><html><head><title>{title}</title></head>\
         <body style=\"font-family:sans-serif;margin:3em\"><h1>{title}</h1><p>{message}</p></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Validate a callback whose state already matched, and return the authorization code.
fn check_callback(metadata: &ServerMetadata, callback: CallbackResponse) -> Result<String> {
    if let Some(issuer) = callback.iss.as_deref() {
        if issuer != metadata.issuer {
            anyhow::bail!(
                "OAuth authorization response issuer mismatch: expected '{}', got '{issuer}'",
                metadata.issuer
            );
        }
    } else if metadata.authorization_response_iss_parameter_supported == Some(true) {
        anyhow::bail!("OAuth authorization response omitted the required 'iss' parameter");
    }
    if let Some(error) = callback.error {
        match callback.error_description {
            Some(description) => {
                anyhow::bail!("the OAuth server refused the login: {error} ({description})")
            }
            None => anyhow::bail!("the OAuth server refused the login: {error}"),
        }
    }
    callback
        .code
        .ok_or_else(|| anyhow::anyhow!("OAuth callback missing 'code' parameter"))
}

/// HTTPS, or HTTP to this machine.
fn is_secure_url(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" => match url.host() {
            Some(url::Host::Domain(domain)) => domain == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

fn canonical_resource_url(resource_url: &str) -> Result<String> {
    let parsed = url::Url::parse(resource_url).context("invalid OAuth resource URL")?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("OAuth resource URL must not contain a query or fragment");
    }
    if !is_secure_url(&parsed) {
        anyhow::bail!("OAuth resource URL must use HTTPS, except for a loopback HTTP URL");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("OAuth resource URL must include a host");
    }

    let mut canonical = parsed.to_string();
    if canonical.ends_with('/') {
        canonical.pop();
    }
    Ok(canonical)
}

fn validate_metadata_url(metadata_url: &str) -> Result<String> {
    let parsed =
        url::Url::parse(metadata_url).context("invalid protected resource metadata URL")?;
    if parsed.fragment().is_some() || parsed.host_str().is_none() {
        anyhow::bail!(
            "protected resource metadata URL must be absolute and must not include a fragment"
        );
    }
    if !is_secure_url(&parsed) {
        anyhow::bail!(
            "protected resource metadata URL must use HTTPS, except for a loopback HTTP URL"
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("protected resource metadata URL must not contain credentials");
    }
    Ok(parsed.to_string())
}

fn authorization_metadata_urls(issuer: &str) -> Result<Vec<String>> {
    let parsed = url::Url::parse(issuer).context("invalid OAuth authorization server issuer")?;
    if parsed.query().is_some() || parsed.fragment().is_some() || parsed.host_str().is_none() {
        anyhow::bail!("OAuth issuer must be an absolute URL without query or fragment");
    }
    if !is_secure_url(&parsed) {
        anyhow::bail!("OAuth issuer must use HTTPS, except for a loopback HTTP URL");
    }

    let origin = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed.host_str().unwrap(),
        parsed
            .port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default()
    );
    let issuer_path = parsed.path().trim_matches('/');
    let mut urls = Vec::new();
    if issuer_path.is_empty() {
        urls.push(format!("{origin}/.well-known/oauth-authorization-server"));
        urls.push(format!("{origin}/.well-known/openid-configuration"));
    } else {
        urls.push(format!(
            "{origin}/.well-known/oauth-authorization-server/{issuer_path}"
        ));
        urls.push(format!(
            "{origin}/.well-known/openid-configuration/{issuer_path}"
        ));
        urls.push(format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        ));
    }
    Ok(urls)
}

fn protected_resource_metadata_urls(resource_url: &str) -> Result<Vec<String>> {
    let parsed = url::Url::parse(resource_url).context("invalid OAuth resource URL")?;
    let origin = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("OAuth resource URL must include a host"))?,
        parsed
            .port()
            .map(|port| format!(":{port}"))
            .unwrap_or_default()
    );
    let resource_path = parsed.path().trim_matches('/');
    let mut urls = Vec::new();
    if !resource_path.is_empty() {
        urls.push(format!(
            "{origin}/.well-known/oauth-protected-resource/{resource_path}"
        ));
    }
    urls.push(format!("{origin}/.well-known/oauth-protected-resource"));
    Ok(urls)
}

fn resource_is_same_or_parent(target: &str, declared_resource: &str) -> Result<bool> {
    let target = url::Url::parse(target).context("invalid configured OAuth resource URL")?;
    let declared = url::Url::parse(declared_resource)
        .context("invalid resource identifier in protected resource metadata")?;
    if target.scheme() != declared.scheme()
        || target.host_str() != declared.host_str()
        || target.port_or_known_default() != declared.port_or_known_default()
    {
        return Ok(false);
    }

    let target_path = target.path().trim_end_matches('/');
    let declared_path = declared.path().trim_end_matches('/');
    Ok(declared_path.is_empty()
        || target_path == declared_path
        || target_path.starts_with(&format!("{declared_path}/")))
}

fn parse_bearer_challenge(
    headers: &reqwest::header::HeaderMap,
) -> (Option<String>, Option<Vec<String>>) {
    let mut metadata_url = None;
    let mut scopes = None;

    for header in headers.get_all(reqwest::header::WWW_AUTHENTICATE).iter() {
        let Ok(header) = header.to_str() else {
            continue;
        };
        let mut in_bearer_challenge = false;
        for segment in split_auth_header_parameters(header) {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }

            let Some((left, value)) = segment.split_once('=') else {
                in_bearer_challenge = segment.eq_ignore_ascii_case("Bearer");
                continue;
            };
            let left = left.trim();
            if let Some((scheme, parameter)) = left.split_once(char::is_whitespace) {
                in_bearer_challenge = scheme.eq_ignore_ascii_case("Bearer");
                if !in_bearer_challenge {
                    continue;
                }
                if let Some(value) = parse_auth_parameter_value(value) {
                    store_challenge_parameter(
                        parameter.trim(),
                        value,
                        &mut metadata_url,
                        &mut scopes,
                    );
                }
                continue;
            }

            if !in_bearer_challenge {
                continue;
            }
            if let Some(value) = parse_auth_parameter_value(value) {
                store_challenge_parameter(left, value, &mut metadata_url, &mut scopes);
            }
        }
    }

    (metadata_url, scopes)
}

fn split_auth_header_parameters(header: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, character) in header.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' && in_quotes {
            escaped = true;
        } else if character == '"' {
            in_quotes = !in_quotes;
        } else if character == ',' && !in_quotes {
            segments.push(&header[start..index]);
            start = index + character.len_utf8();
        }
    }
    segments.push(&header[start..]);
    segments
}

fn parse_auth_parameter_value(value: &str) -> Option<String> {
    let value = value.trim();
    if value.starts_with('"') && value.ends_with('"') && value.len() >= 2 {
        let value = &value[1..value.len() - 1];
        let mut unescaped = String::with_capacity(value.len());
        let mut characters = value.chars();
        while let Some(character) = characters.next() {
            if character == '\\' {
                unescaped.push(characters.next()?);
            } else {
                unescaped.push(character);
            }
        }
        Some(unescaped)
    } else if !value.is_empty() {
        Some(value.to_string())
    } else {
        None
    }
}

fn store_challenge_parameter(
    key: &str,
    value: String,
    metadata_url: &mut Option<String>,
    scopes: &mut Option<Vec<String>>,
) {
    match key.to_ascii_lowercase().as_str() {
        "resource_metadata" => *metadata_url = Some(value),
        "scope" => {
            let parsed_scopes = value
                .split_ascii_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>();
            if !parsed_scopes.is_empty() {
                *scopes = Some(parsed_scopes);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderMap, HeaderValue, WWW_AUTHENTICATE};

    use super::*;

    #[test]
    fn parses_resource_metadata_and_scopes_from_bearer_challenge() {
        let mut headers = HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(
                "Basic realm=legacy, Bearer realm=api, resource_metadata=\"https://mcp.example/.well-known/oauth-protected-resource\", scope=\"files:read files:write\"",
            ),
        );

        let (metadata_url, scopes) = parse_bearer_challenge(&headers);
        assert_eq!(
            metadata_url.as_deref(),
            Some("https://mcp.example/.well-known/oauth-protected-resource")
        );
        assert_eq!(
            scopes,
            Some(vec!["files:read".into(), "files:write".into()])
        );
    }

    #[test]
    fn ignores_parameters_from_non_bearer_challenges() {
        let mut headers = HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"resource_metadata=not-a-bearer-challenge\""),
        );

        assert_eq!(parse_bearer_challenge(&headers), (None, None));
    }

    // ── Login flow against a mock authorization server ──

    use axum::extract::{Form, State};
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use std::sync::atomic::AtomicUsize;

    struct NoSecrets;

    #[async_trait]
    impl CredentialProvider for NoSecrets {
        async fn resolve(&self, _: &str) -> Result<String> {
            anyhow::bail!("not used")
        }
    }

    #[derive(Default)]
    struct MemoryStorage(StdMutex<HashMap<String, String>>);

    impl MemoryStorage {
        fn has(&self, suffix: &str) -> bool {
            self.0.lock().unwrap().keys().any(|key| key.ends_with(suffix))
        }
    }

    #[async_trait]
    impl TokenStorage for MemoryStorage {
        async fn get(&self, key: &str) -> Result<Option<String>> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        async fn set(&self, key: &str, value: &str) -> Result<()> {
            self.0.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    /// What the mock server should answer to token refreshes and code exchanges.
    struct MockServer {
        refresh: StdMutex<(u16, Value)>,
        exchange: StdMutex<(u16, Value)>,
        registrations: AtomicUsize,
    }

    type Reply = (StatusCode, Json<Value>);

    fn reply(slot: &StdMutex<(u16, Value)>) -> Reply {
        let (status, body) = slot.lock().unwrap().clone();
        (StatusCode::from_u16(status).unwrap(), Json(body))
    }

    async fn mock_server() -> (String, Arc<MockServer>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let token = json!({ "access_token": "first", "token_type": "bearer", "refresh_token": "r1" });
        let server = Arc::new(MockServer {
            refresh: StdMutex::new((200, json!({ "access_token": "second", "token_type": "bearer" }))),
            exchange: StdMutex::new((200, token)),
            registrations: AtomicUsize::new(0),
        });
        let resource = json!({ "resource": url, "authorization_servers": [url] });
        let metadata = json!({
            "issuer": url,
            "authorization_endpoint": format!("{url}/authorize"),
            "token_endpoint": format!("{url}/token"),
            "registration_endpoint": format!("{url}/register"),
        });
        let app = Router::new()
            .route("/.well-known/oauth-protected-resource", get(|| async { Json(resource) }))
            .route("/.well-known/oauth-authorization-server", get(|| async { Json(metadata) }))
            .route(
                "/register",
                post(|State(server): State<Arc<MockServer>>| async move {
                    let n = server.registrations.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "client_id": format!("client-{n}") }))
                }),
            )
            .route(
                "/token",
                post(
                    |State(server): State<Arc<MockServer>>,
                     Form(form): Form<HashMap<String, String>>| async move {
                        match form["grant_type"].as_str() {
                            "refresh_token" => reply(&server.refresh),
                            _ => reply(&server.exchange),
                        }
                    },
                ),
            )
            .with_state(server.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, server)
    }

    /// What the user's browser shows after a login.
    type Pages = Arc<StdMutex<Vec<String>>>;

    /// Create the strategy with a "browser" that requests `callback` (with `{state}` filled in)
    /// after `delay`. Every browser tab leaves one entry in the returned pages.
    async fn strategy(
        url: &str,
        storage: Arc<MemoryStorage>,
        callback: &'static str,
        delay: Duration,
    ) -> (Arc<OAuthAuth>, Pages) {
        let redirect_port = {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap().port()
        };
        let config: OAuthConfig = serde_json::from_value(json!({
            "server_url": url, "redirect_port": redirect_port,
        }))
        .unwrap();
        let mut auth = OAuthAuth::new(
            "test".into(),
            "Authorization".into(),
            &config,
            url.into(),
            Arc::new(NoSecrets),
            storage,
        )
        .unwrap();
        let pages = Pages::default();
        let shown = pages.clone();
        let inner = Arc::get_mut(&mut auth.inner).unwrap();
        inner.login_timeout = Duration::from_secs(1);
        inner.open_browser = Arc::new(move |login_url: &str| {
            let login_url = url::Url::parse(login_url).unwrap();
            let query: HashMap<_, _> = login_url.query_pairs().into_owned().collect();
            let base = query["redirect_uri"].clone();
            let target = format!("{base}{}", callback.replace("{state}", &query["state"]));
            let shown = shown.clone();
            tokio::spawn(async move {
                // Browsers open idle connections and ask for icons.
                let idle = TcpStream::connect(("127.0.0.1", redirect_port)).await;
                let icon = base.replace("/callback", "/favicon.ico");
                assert_eq!(reqwest::get(icon).await.unwrap().status(), 404);
                let stale = reqwest::get(format!("{base}?code=x&state=stale")).await.unwrap();
                assert!(stale.text().await.unwrap().contains("Outdated login page"));
                if callback.is_empty() {
                    shown.lock().unwrap().push("abandoned".into());
                    return;
                }
                tokio::time::sleep(delay).await;
                let page = reqwest::get(target).await.unwrap().text().await.unwrap();
                shown.lock().unwrap().push(page);
                drop(idle);
            });
        });
        (Arc::new(auth), pages)
    }

    async fn token(auth: &OAuthAuth) -> Result<String> {
        Ok(auth.get_auth_headers().await?.remove(0).1)
    }

    const LOGIN: &str = "?code=c&state={state}";

    async fn wait_until(condition: impl Fn() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition was not met in time");
    }

    #[tokio::test]
    async fn login_then_refresh() {
        let (url, _server) = mock_server().await;
        let storage = Arc::new(MemoryStorage::default());
        let (auth, pages) = strategy(&url, storage.clone(), LOGIN, Duration::ZERO).await;

        assert_eq!(token(&auth).await.unwrap(), "Bearer first");
        assert!(auth.login_url().is_none());
        assert!(storage.has("refresh_token") && storage.has("client"));
        wait_until(|| pages.lock().unwrap().len() == 1).await;
        assert!(pages.lock().unwrap()[0].contains("Login complete"));

        // A late 401 for some other token must not discard the current one.
        auth.handle_unauthorized(&[("Authorization".into(), "Bearer old".into())])
            .await
            .unwrap();
        assert_eq!(token(&auth).await.unwrap(), "Bearer first");
        auth.handle_unauthorized(&[("Authorization".into(), "Bearer first".into())])
            .await
            .unwrap();
        assert_eq!(token(&auth).await.unwrap(), "Bearer second");
        assert_eq!(pages.lock().unwrap().len(), 1, "no second login");
    }

    #[tokio::test]
    async fn login_survives_a_client_that_gives_up() {
        let (url, _server) = mock_server().await;
        let delay = Duration::from_millis(400);
        let (auth, pages) = strategy(&url, Default::default(), LOGIN, delay).await;

        let request = tokio::time::timeout(Duration::from_millis(200), token(&auth)).await;
        assert!(request.is_err());
        assert!(auth.login_url().unwrap().contains("/authorize?"));
        wait_until(|| pages.lock().unwrap().len() == 1).await;
        assert_eq!(token(&auth).await.unwrap(), "Bearer first");
    }

    #[tokio::test]
    async fn refused_login_is_explained_and_not_repeated_at_once() {
        let (url, _server) = mock_server().await;
        let callback = "?error=access_denied&error_description=not+a+member&state={state}";
        let (auth, pages) = strategy(&url, Default::default(), callback, Duration::ZERO).await;

        for _ in 0..2 {
            let error = format!("{:#}", token(&auth).await.unwrap_err());
            assert!(error.contains("access_denied (not a member)"), "{error}");
        }
        wait_until(|| pages.lock().unwrap().len() == 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let pages = pages.lock().unwrap();
        assert_eq!(pages.len(), 1, "only one browser tab");
        assert!(pages[0].contains("Login failed"));
        assert!(!pages[0].contains("not a member"), "server text must not reach the page");
    }

    #[tokio::test]
    async fn browser_is_told_when_the_token_exchange_fails() {
        let (url, server) = mock_server().await;
        *server.exchange.lock().unwrap() = (400, json!({ "error": "invalid_grant" }));
        let (auth, pages) = strategy(&url, Default::default(), LOGIN, Duration::ZERO).await;
        let error = format!("{:#}", token(&auth).await.unwrap_err());
        assert!(error.contains("invalid_grant"), "{error}");
        wait_until(|| pages.lock().unwrap().len() == 1).await;
        assert!(pages.lock().unwrap()[0].contains("Login failed"));
    }

    #[tokio::test]
    async fn abandoned_login_times_out_and_registers_a_new_client_next_time() {
        let (url, _server) = mock_server().await;
        let storage = Arc::new(MemoryStorage::default());
        let (auth, _) = strategy(&url, storage.clone(), "", Duration::ZERO).await;
        let error = format!("{:#}", token(&auth).await.unwrap_err());
        assert!(error.contains("not completed in the browser within 1s"), "{error}");
        assert!(auth.login_url().is_none());
        assert!(!storage.has("client"));
    }

    #[tokio::test]
    async fn refresh_token_survives_an_outage_but_not_a_refusal() {
        let (url, server) = mock_server().await;
        let storage = Arc::new(MemoryStorage::default());
        let (auth, pages) = strategy(&url, storage.clone(), LOGIN, Duration::ZERO).await;
        token(&auth).await.unwrap();
        auth.inner.state.write().await.last_login = None;
        let expire = || async { auth.inner.state.write().await.access_token = None };

        *server.refresh.lock().unwrap() = (503, json!({ "error": "down" }));
        expire().await;
        let error = format!("{:#}", token(&auth).await.unwrap_err());
        assert!(error.contains("your login is kept"), "{error}");
        assert!(storage.has("refresh_token"));
        wait_until(|| pages.lock().unwrap().len() == 1).await;

        *server.refresh.lock().unwrap() = (400, json!({ "error": "invalid_client" }));
        assert_eq!(token(&auth).await.unwrap(), "Bearer first");
        wait_until(|| pages.lock().unwrap().len() == 2).await;
        assert_eq!(server.registrations.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn only_https_and_loopback_urls_are_secure() {
        let secure = |url: &str| is_secure_url(&url::Url::parse(url).unwrap());
        for url in ["https://x/", "http://localhost:1/", "http://127.0.0.1/", "http://[::1]:1/"] {
            assert!(secure(url), "{url}");
        }
        for url in ["http://x/", "file:///etc/passwd", "javascript:alert(1)"] {
            assert!(!secure(url), "{url}");
        }
    }
}
