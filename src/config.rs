use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    /// May be empty: servers can also be added through the settings UI.
    #[serde(default, rename = "upstream")]
    pub upstreams: Vec<UpstreamConfig>,
    pub credential_provider: CredentialProviderConfig,
    #[serde(default)]
    pub token_storage: TokenStorageConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Extra host names clients may use to reach the proxy (e.g. "proxy.lan").
    /// Loopback names, IP addresses and `host` itself are always accepted.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    3100
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    pub name: String,
    pub path_prefix: String,
    #[serde(default = "default_transport")]
    pub transport: TransportType,
    #[serde(default)]
    pub log_mcp_traffic: bool,
    /// How long to wait for the upstream to answer a request.
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// URL for HTTP upstream
    pub url: Option<String>,
    /// Command for stdio upstream
    pub command: Option<String>,
    /// Arguments for stdio upstream command
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment variables for stdio upstream
    #[serde(default)]
    pub env: std::collections::HashMap<String, String>,
    pub auth: AuthConfig,
}

pub fn default_request_timeout_secs() -> u64 {
    300
}

fn default_transport() -> TransportType {
    TransportType::Http
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum TransportType {
    Http,
    Stdio,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub method: AuthMethod,
    /// HTTP header name for token injection (default: "Authorization")
    #[serde(default = "default_auth_header")]
    pub header: String,
    /// Prefix prepended to the token value (e.g. "Bearer")
    pub prefix: Option<String>,
    /// Credential reference resolved via the credential provider (for static auth)
    pub credential_ref: Option<String>,
    /// Environment variable that receives the credential (stdio upstreams only)
    pub env_var: Option<String>,
    /// OAuth configuration (for oauth auth)
    pub oauth: Option<OAuthConfig>,
    /// Additional headers to inject, each resolved via the credential provider
    #[serde(default)]
    pub extra_headers: Vec<ExtraHeader>,
}

/// An additional header to inject, resolved via the credential provider.
#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct ExtraHeader {
    pub header: String,
    #[serde(default)]
    pub prefix: Option<String>,
    pub credential_ref: String,
}

fn default_auth_header() -> String {
    "Authorization".to_string()
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Static,
    OAuth,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    /// The OAuth authorization server URL (used for discovery)
    pub server_url: String,
    /// Existing OAuth client ID, for authorization servers without DCR.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Credential-provider reference for a confidential client's secret.
    #[serde(default)]
    pub client_secret_ref: Option<String>,
    /// Token endpoint auth method for a pre-registered client.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Local port for the OAuth callback listener
    #[serde(default = "default_redirect_port")]
    pub redirect_port: u16,
    /// Client name for DCR
    #[serde(default = "default_client_name")]
    pub client_name: String,
}

fn default_redirect_port() -> u16 {
    8765
}

fn default_client_name() -> String {
    "mcp-auth-proxy".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum CredentialProviderConfig {
    #[serde(rename = "onepassword")]
    OnePassword {},
    Bitwarden {},
    #[serde(rename = "keepass")]
    KeePass {
        database_path: PathBuf,
        /// Environment variable name containing the master password
        #[serde(default = "default_keepass_password_env")]
        password_env: String,
        key_file: Option<PathBuf>,
    },
    #[serde(rename = "aws_secrets_manager")]
    AwsSecretsManager {
        /// Optional AWS region override. Falls back to the standard AWS region chain.
        region: Option<String>,
        /// Optional AWS profile override. Falls back to the standard AWS profile chain.
        profile: Option<String>,
    },
}

fn default_keepass_password_env() -> String {
    "KEEPASS_PASSWORD".to_string()
}

// OnePassword, Bitwarden, and AWS Secrets Manager are configured via external auth flows:
// - 1Password: OP_SERVICE_ACCOUNT_TOKEN or interactive `op` CLI
// - Bitwarden: BW_SESSION / BW_CLIENTID + BW_CLIENTSECRET env vars
// - AWS Secrets Manager: default AWS credential chain (env, profile, SSO/OIDC, web identity, etc.)

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenStorageConfig {
    #[serde(default = "default_storage_type")]
    #[serde(rename = "type")]
    pub storage_type: StorageType,
    /// Fallback storage type if primary is unavailable
    pub fallback: Option<StorageType>,
    pub encrypted_file: Option<EncryptedFileConfig>,
}

impl Default for TokenStorageConfig {
    fn default() -> Self {
        Self {
            storage_type: StorageType::Keychain,
            fallback: Some(StorageType::EncryptedFile),
            encrypted_file: None,
        }
    }
}

fn default_storage_type() -> StorageType {
    StorageType::Keychain
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum StorageType {
    Keychain,
    EncryptedFile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedFileConfig {
    pub path: Option<PathBuf>,
}

/// Check a name used as the first path segment of a route.
pub fn validate_route_name(name: &str) -> Result<(), String> {
    if name == "settings" {
        return Err("the name 'settings' is reserved".to_string());
    }
    let valid_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if name.is_empty() || !valid_chars || name.chars().all(|c| c == '.') {
        return Err(format!(
            "invalid name '{name}': use only letters, digits, '-', '_' and '.' (no slashes or spaces)"
        ));
    }
    Ok(())
}

/// Check an HTTP upstream URL.
pub fn validate_upstream_url(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("invalid URL '{url}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(format!(
            "invalid URL '{url}': it must start with http:// or https://"
        ));
    }
    Ok(())
}

/// Check an HTTP header name used for credential injection.
pub fn validate_header_name(name: &str) -> Result<(), String> {
    http::HeaderName::from_bytes(name.as_bytes())
        .map(|_| ())
        .map_err(|_| format!("invalid HTTP header name '{name}'"))
}

/// Expand a leading `~/` to the user's home directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), dirs::home_dir()) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => path.to_path_buf(),
    }
}

impl UpstreamConfig {
    /// The path segment under which this upstream is served.
    pub fn route_name(&self) -> &str {
        self.path_prefix.trim_matches('/')
    }

    fn validate(&self) -> Result<(), String> {
        if !self.path_prefix.starts_with('/') {
            return Err("path_prefix must start with '/'".to_string());
        }
        validate_route_name(self.route_name())
            .map_err(|e| format!("path_prefix '{}': {e}", self.path_prefix))?;
        if self.request_timeout_secs == 0 {
            return Err("request_timeout_secs must be greater than 0".to_string());
        }
        match self.transport {
            TransportType::Http => {
                let url = self
                    .url
                    .as_deref()
                    .ok_or("HTTP transport requires 'url' field")?;
                validate_upstream_url(url)?;
                if self.auth.env_var.is_some() {
                    return Err("auth.env_var only applies to stdio transport".to_string());
                }
            }
            TransportType::Stdio => {
                if self.command.is_none() {
                    return Err("stdio transport requires 'command' field".to_string());
                }
                if let Some(name) = self.auth.env_var.as_deref() {
                    if name.is_empty() || name.contains(['=', '\0']) {
                        return Err(format!("invalid auth.env_var '{name}'"));
                    }
                }
            }
        }
        validate_header_name(&self.auth.header)?;
        for extra in &self.auth.extra_headers {
            validate_header_name(&extra.header)?;
        }
        match self.auth.method {
            AuthMethod::Static => {
                if self.auth.credential_ref.is_none() {
                    return Err("static auth requires 'credential_ref'".to_string());
                }
            }
            AuthMethod::OAuth => {
                if self.transport != TransportType::Http {
                    return Err("OAuth authorization requires HTTP transport".to_string());
                }
                let oauth = self
                    .auth
                    .oauth
                    .as_ref()
                    .ok_or("oauth auth requires [upstream.auth.oauth] section")?;
                if oauth.client_id.is_none()
                    && (oauth.client_secret_ref.is_some()
                        || oauth.token_endpoint_auth_method.is_some())
                {
                    return Err(
                        "client_secret_ref and token_endpoint_auth_method require an OAuth client_id"
                            .to_string(),
                    );
                }
                if let Some(method) = oauth.token_endpoint_auth_method.as_deref() {
                    if !matches!(method, "none" | "client_secret_basic" | "client_secret_post") {
                        return Err(format!(
                            "unsupported OAuth token_endpoint_auth_method '{method}'"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Config {
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut names = std::collections::HashSet::new();
        for upstream in &self.upstreams {
            upstream
                .validate()
                .map_err(|e| anyhow::anyhow!("upstream '{}': {e}", upstream.name))?;
            if !names.insert(upstream.route_name()) {
                anyhow::bail!(
                    "duplicate path_prefix '{}' in upstream '{}'",
                    upstream.path_prefix,
                    upstream.name
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &str) -> anyhow::Result<Config> {
        let text =
            format!("[server]\n{body}\n[credential_provider]\ntype = \"onepassword\"\n");
        let config: Config = toml::from_str(&text)?;
        config.validate()?;
        Ok(config)
    }

    fn upstream(prefix: &str, url: &str, extra: &str) -> String {
        format!(
            "[[upstream]]\nname = \"u\"\npath_prefix = \"{prefix}\"\nurl = \"{url}\"\n{extra}\n\
             [upstream.auth]\nmethod = \"static\"\ncredential_ref = \"op://v/i/f\"\n"
        )
    }

    #[test]
    fn accepts_config_without_upstreams() {
        assert!(parse("").unwrap().upstreams.is_empty());
    }

    #[test]
    fn example_config_is_valid() {
        let config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn names_misspelled_keys() {
        let error = parse(&upstream("/a", "https://x/mcp", "log_mcp_trafic = true")).unwrap_err();
        assert!(format!("{error:#}").contains("log_mcp_trafic"), "{error:#}");

        let text = "[server]\n[credential_provider]\ntype = \"keepass\"\ndatabase_path = \"x\"\nkeyfile = \"y\"\n";
        let error = toml::from_str::<Config>(text).unwrap_err();
        assert!(error.to_string().contains("keyfile"), "{error}");
    }

    #[test]
    fn rejects_unroutable_prefixes_and_bad_urls() {
        for prefix in ["/", "/a/b", "/settings", "/..", "a"] {
            assert!(parse(&upstream(prefix, "https://x/mcp", "")).is_err(), "{prefix}");
        }
        for url in ["not a url", "ftp://x/", "file:///etc/passwd"] {
            assert!(parse(&upstream("/a", url, "")).is_err(), "{url}");
        }
        let both = upstream("/a", "https://x", "") + &upstream("/a/", "https://y", "");
        assert!(parse(&both).is_err());
    }

    #[test]
    fn expands_only_a_leading_tilde() {
        let home = dirs::home_dir().unwrap();
        assert_eq!(expand_tilde(Path::new("~/a/b")), home.join("a/b"));
        assert_eq!(expand_tilde(Path::new("/a/~/b")), PathBuf::from("/a/~/b"));
        assert_eq!(expand_tilde(Path::new("~other/b")), PathBuf::from("~other/b"));
    }
}
