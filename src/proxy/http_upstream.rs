use std::time::Duration;

use anyhow::{Context, Result};
use axum::{body::Body, response::Response};
use bytes::Bytes;
use futures_util::StreamExt;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method};
use reqwest::Client;
use serde_json::Value;
use tracing::{debug, warn};
use url::Url;

use crate::mcp_logging;
use crate::mcp_protocol::{
    latest_legacy_version, modern_request, supported_versions, LATEST_LEGACY_PROTOCOL_VERSION,
    MODERN_PROTOCOL_VERSION,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Limit for each request the proxy itself makes to list tools.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on tools/list pages, in case a server never stops returning cursors.
const MAX_TOOL_PAGES: usize = 100;

/// Request headers that stay between the client and the proxy.
const DROPPED_REQUEST_HEADERS: [HeaderName; 13] = [
    // Set by the HTTP client for the new connection.
    header::HOST,
    header::CONTENT_LENGTH,
    // Hop-by-hop.
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    // The client's own credentials are for the proxy; the upstream gets the injected ones.
    header::AUTHORIZATION,
    header::COOKIE,
    // The proxy reads and filters responses, so they must not be compressed.
    header::ACCEPT_ENCODING,
];

const DROPPED_RESPONSE_HEADERS: [HeaderName; 7] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    // The proxy holds the credentials. Passing the challenge on would make the client start a
    // login of its own.
    header::WWW_AUTHENTICATE,
];

/// The upstream answered 401. Holds the beginning of the response.
#[derive(Debug, thiserror::Error)]
#[error("the upstream rejected the credential (HTTP 401): {0}")]
pub struct CredentialRejected(pub String);

/// The client request to forward. Cheap to clone, so it can be sent again after a 401.
#[derive(Clone)]
pub struct ProxyRequest {
    pub method: Method,
    /// Path below the upstream's prefix; empty if the request was for the prefix itself.
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// HTTP upstream transport — forwards requests to an HTTP MCP server.
pub struct HttpUpstream {
    client: Client,
    base_url: Url,
    upstream_name: String,
    log_mcp_traffic: bool,
    request_timeout: Duration,
}

impl HttpUpstream {
    pub fn new(
        upstream_name: String,
        base_url: &str,
        log_mcp_traffic: bool,
        request_timeout: Duration,
    ) -> Result<Self> {
        let client = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::custom(follow_same_host))
            .build()
            .context("failed to create HTTP client for upstream")?;
        let base_url =
            Url::parse(base_url).with_context(|| format!("invalid upstream URL '{base_url}'"))?;

        Ok(Self {
            client,
            base_url,
            upstream_name,
            log_mcp_traffic,
            request_timeout,
        })
    }

    /// The configured URL.
    pub fn url(&self) -> &str {
        self.base_url.as_str()
    }

    /// The configured URL without parts that may hold secrets, for messages.
    pub fn display_url(&self) -> String {
        let mut url = self.base_url.clone();
        url.set_query(None);
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.to_string()
    }

    /// The upstream URL for a request below the prefix. A request for the prefix itself goes to
    /// exactly the configured URL.
    fn request_url(&self, path: &str, query: Option<&str>) -> Url {
        let mut url = self.base_url.clone();
        if !path.is_empty() {
            let joined = format!("{}{}", url.path().trim_end_matches('/'), path);
            url.set_path(&joined);
        }
        if let Some(query) = query {
            let combined = match url.query() {
                Some(base) => format!("{base}&{query}"),
                None => query.to_string(),
            };
            url.set_query(Some(&combined));
        }
        url
    }

    pub async fn forward(
        &self,
        request: ProxyRequest,
        auth_headers: &[(String, String)],
    ) -> Result<Response> {
        let url = self.request_url(&request.path, request.query.as_deref());
        debug!(upstream = %self.upstream_name, method = %request.method, path = %url.path(), "forwarding to HTTP upstream");

        let mut headers = request.headers;
        for name in &DROPPED_REQUEST_HEADERS {
            headers.remove(name);
        }
        insert_auth_headers(&mut headers, auth_headers)?;

        if self.log_mcp_traffic {
            mcp_logging::log_request(&self.upstream_name, "http", &request.body);
        }

        // A GET opens a listening stream, which may stay silent for as long as it likes.
        let timeout = (request.method != Method::GET).then_some(self.request_timeout);
        let mut upstream_req = self.client.request(request.method, url).headers(headers);
        if !request.body.is_empty() {
            upstream_req = upstream_req.body(request.body);
        }

        let upstream_resp = with_timeout(timeout, upstream_req.send()).await?;

        let status = upstream_resp.status();
        let mut response = Response::builder().status(status);
        for (name, value) in upstream_resp.headers() {
            if !DROPPED_RESPONSE_HEADERS.contains(name) {
                response = response.header(name, value);
            }
        }

        let content_type = upstream_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let body = if content_type.is_some_and(|ct| ct.contains("text/event-stream")) {
            debug!("streaming SSE response from upstream");
            if self.log_mcp_traffic {
                mcp_logging::log_streaming_response(
                    &self.upstream_name,
                    "http",
                    status.as_u16(),
                    content_type,
                );
            }
            Body::from_stream(
                upstream_resp
                    .bytes_stream()
                    .map(|result| result.map_err(|e| std::io::Error::other(e.without_url()))),
            )
        } else {
            let bytes = with_timeout(timeout, upstream_resp.bytes())
                .await
                .context("failed to read the response")?;
            if self.log_mcp_traffic {
                mcp_logging::log_response(
                    &self.upstream_name,
                    "http",
                    Some(status.as_u16()),
                    &bytes,
                );
            }
            Body::from(bytes)
        };
        response.body(body).context("invalid upstream response")
    }
}

/// Await an HTTP operation with an optional time limit. URLs are removed from errors because
/// they may contain secrets.
async fn with_timeout<T>(
    timeout: Option<Duration>,
    operation: impl std::future::Future<Output = reqwest::Result<T>>,
) -> Result<T> {
    let result = match timeout {
        Some(limit) => tokio::time::timeout(limit, operation).await.map_err(|_| {
            anyhow::anyhow!("no response within {}s", limit.as_secs())
        })?,
        None => operation.await,
    };
    result.map_err(|e| {
        let connect = e.is_connect();
        let error = anyhow::Error::new(e.without_url());
        if connect {
            error.context("could not connect")
        } else {
            error
        }
    })
}

/// Set the injected headers, replacing any value the client sent under the same name.
fn insert_auth_headers(headers: &mut HeaderMap, auth: &[(String, String)]) -> Result<()> {
    for (name, value) in auth {
        let header = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid HTTP header name '{name}'"))?;
        let mut value = HeaderValue::from_str(value).map_err(|_| {
            anyhow::anyhow!(
                "the credential for header '{name}' contains characters that are not allowed in \
                 HTTP headers, such as a line break"
            )
        })?;
        value.set_sensitive(true);
        headers.insert(header, value);
    }
    Ok(())
}

/// Injected credentials follow redirects, so only follow them within the same server
/// (or to HTTPS on the same host).
fn follow_same_host(attempt: reqwest::redirect::Attempt<'_>) -> reqwest::redirect::Action {
    let next = attempt.url();
    let trusted = attempt.previous().last().is_some_and(|previous| {
        next.host_str() == previous.host_str()
            && ((next.scheme() == previous.scheme()
                && next.port_or_known_default() == previous.port_or_known_default())
                || (previous.scheme() == "http" && next.scheme() == "https"))
    });
    if trusted && attempt.previous().len() < 10 {
        attempt.follow()
    } else {
        attempt.stop()
    }
}

impl HttpUpstream {
    /// Fetch tools using the modern protocol first, then fall back to the legacy handshake.
    pub async fn fetch_tools(&self, auth_headers: &[(String, String)]) -> Result<Vec<Value>> {
        let discover = modern_request(
            "server/discover",
            serde_json::json!("discover-1"),
            MODERN_PROTOCOL_VERSION,
        );
        let reply = self
            .post_jsonrpc(&discover, auth_headers, Some(MODERN_PROTOCOL_VERSION), None)
            .await?;

        let response = parse_jsonrpc_response(&reply).ok();
        let method_not_found = response
            .as_ref()
            .and_then(|value| value.pointer("/error/code"))
            .and_then(Value::as_i64)
            == Some(-32601);
        if reply.status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(anyhow::Error::new(CredentialRejected(excerpt(&reply.body))));
        }
        if reply.status == reqwest::StatusCode::FORBIDDEN {
            anyhow::bail!(
                "the credential does not allow access (HTTP 403): {}",
                excerpt(&reply.body)
            );
        }

        if let Some(response) = response {
            if let Some(error) = response.get("error") {
                let error_code = error.get("code").and_then(Value::as_i64);
                if error_code == Some(-32022) {
                    let versions = supported_versions(&response);
                    if let Some(legacy_version) =
                        latest_legacy_version(versions.iter().map(String::as_str))
                    {
                        return self.fetch_legacy_tools(auth_headers, legacy_version).await;
                    }
                    anyhow::bail!(
                        "upstream does not support MCP protocol version {}; supported versions: {}",
                        MODERN_PROTOCOL_VERSION,
                        versions.join(", ")
                    );
                }

                if error_code.is_some_and(|code| (-32099..=-32020).contains(&code)) {
                    anyhow::bail!("MCP discovery failed: {error}");
                }

                if reply.status.is_success() && error_code != Some(-32601) {
                    anyhow::bail!("MCP discovery failed: {error}");
                }
            } else if reply.status.is_success() {
                let versions = supported_versions(&response);
                if versions.iter().any(|v| v == MODERN_PROTOCOL_VERSION) {
                    if response.pointer("/result/capabilities/tools").is_some() {
                        return self
                            .fetch_modern_tools(auth_headers, MODERN_PROTOCOL_VERSION)
                            .await;
                    }
                    return Ok(Vec::new());
                }

                if let Some(legacy_version) =
                    latest_legacy_version(versions.iter().map(String::as_str))
                {
                    return self.fetch_legacy_tools(auth_headers, legacy_version).await;
                }

                anyhow::bail!(
                    "MCP discovery returned no supported protocol version compatible with this proxy"
                );
            }
        }

        if !reply.status.is_client_error() && !(reply.status.is_success() && method_not_found) {
            anyhow::bail!(
                "MCP discovery failed with HTTP {}: {}",
                reply.status,
                excerpt(&reply.body)
            );
        }

        // A legacy server generally rejects server/discover with 4xx or -32601. Per the
        // Streamable HTTP compatibility rules, retry using the initialize handshake.
        self.fetch_legacy_tools(auth_headers, LATEST_LEGACY_PROTOCOL_VERSION)
            .await
    }

    async fn fetch_modern_tools(
        &self,
        auth_headers: &[(String, String)],
        version: &str,
    ) -> Result<Vec<Value>> {
        let request = modern_request("tools/list", serde_json::json!("tools-1"), version);
        self.fetch_tool_pages(request, auth_headers, Some(version), None)
            .await
    }

    /// Send a tools/list request and follow its cursors until the list is complete.
    async fn fetch_tool_pages(
        &self,
        mut request: Value,
        auth_headers: &[(String, String)],
        protocol_version: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<Value>> {
        let mut tools = Vec::new();
        for _ in 0..MAX_TOOL_PAGES {
            let reply = self
                .post_jsonrpc(&request, auth_headers, protocol_version, session_id)
                .await?;
            let response = parse_jsonrpc_response(&reply).with_context(|| {
                format!(
                    "failed to parse tools/list response (HTTP {})",
                    reply.status
                )
            })?;
            ensure_success(&reply, &response, "tools/list")?;
            match append_tool_page(&mut tools, &response) {
                Some(cursor) => request["params"]["cursor"] = cursor,
                None => return Ok(tools),
            }
        }
        anyhow::bail!("tools/list did not finish after {MAX_TOOL_PAGES} pages")
    }

    async fn fetch_legacy_tools(
        &self,
        auth_headers: &[(String, String)],
        version: &str,
    ) -> Result<Vec<Value>> {
        let init_body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 1,
            "params": {
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {
                    "name": "mcp-auth-proxy",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }
        });
        let init_reply = self
            .post_jsonrpc(&init_body, auth_headers, None, None)
            .await?;
        let init_result = parse_jsonrpc_response(&init_reply).with_context(|| {
            format!(
                "failed to parse initialize response (HTTP {})",
                init_reply.status
            )
        })?;
        ensure_success(&init_reply, &init_result, "initialize")?;

        let session_id = init_reply.session_id.as_deref();
        debug!(session_id = ?session_id, version, "legacy MCP session initialized for tool discovery");

        let negotiated_version = init_result
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(version);
        let legacy_version_header =
            (negotiated_version >= "2025-06-18").then_some(negotiated_version);

        let notif_body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let notif_reply = self
            .post_jsonrpc(&notif_body, auth_headers, legacy_version_header, session_id)
            .await?;
        if !notif_reply.status.is_success() {
            warn!(status = %notif_reply.status, "initialized notification returned non-success status");
        }

        let tools_body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "tools/list",
            "id": 2,
            "params": {},
        });
        self.fetch_tool_pages(tools_body, auth_headers, legacy_version_header, session_id)
            .await
    }

    async fn post_jsonrpc(
        &self,
        message: &Value,
        auth_headers: &[(String, String)],
        protocol_version: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<HttpRpcReply> {
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();

        if self.log_mcp_traffic {
            let payload = serde_json::to_vec(message).context("failed to serialize MCP request")?;
            mcp_logging::log_request(&self.upstream_name, "http", &payload);
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Some(version) = protocol_version {
            headers.insert("mcp-protocol-version", HeaderValue::from_str(version)?);
            if message.pointer("/params/_meta").is_some() {
                headers.insert("mcp-method", HeaderValue::from_str(method)?);
            }
        }
        if let Some(session_id) = session_id {
            headers.insert("mcp-session-id", HeaderValue::from_str(session_id)?);
        }
        insert_auth_headers(&mut headers, auth_headers)?;

        let reply = async {
            let mut response = self
                .client
                .post(self.base_url.clone())
                .headers(headers)
                .json(message)
                .send()
                .await?;
            let header_text = |name: &str| {
                let value = response.headers().get(name)?;
                value.to_str().ok().map(str::to_owned)
            };
            let mut reply = HttpRpcReply {
                status: response.status(),
                session_id: header_text("mcp-session-id"),
                content_type: header_text("content-type"),
                body: Vec::new(),
            };
            while let Some(chunk) = response.chunk().await? {
                reply.body.extend_from_slice(&chunk);
                // Servers may keep an event stream open after the answer has arrived.
                if reply.is_sse() && chunk.ends_with(b"\n") && parse_jsonrpc_response(&reply).is_ok()
                {
                    break;
                }
            }
            Ok(reply)
        };
        let reply = with_timeout(Some(DISCOVERY_TIMEOUT), reply)
            .await
            .with_context(|| format!("MCP request '{method}' failed"))?;

        if self.log_mcp_traffic {
            mcp_logging::log_response(
                &self.upstream_name,
                "http",
                Some(reply.status.as_u16()),
                &reply.body,
            );
        }

        Ok(reply)
    }
}

/// Collect the tools of one tools/list page and return the cursor of the next, if any.
pub fn append_tool_page(tools: &mut Vec<Value>, response: &Value) -> Option<Value> {
    if let Some(page) = response.pointer("/result/tools").and_then(Value::as_array) {
        tools.extend(page.iter().cloned());
    }
    response
        .pointer("/result/nextCursor")
        .filter(|cursor| cursor.is_string())
        .cloned()
}

struct HttpRpcReply {
    status: reqwest::StatusCode,
    session_id: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl HttpRpcReply {
    fn is_sse(&self) -> bool {
        self.content_type
            .as_deref()
            .is_some_and(|content_type| content_type.contains("text/event-stream"))
    }
}

fn parse_jsonrpc_response(reply: &HttpRpcReply) -> Result<Value> {
    if !reply.is_sse() {
        return serde_json::from_slice(&reply.body)
            .with_context(|| format!("expected JSON, got: {}", excerpt(&reply.body)));
    }

    let text = String::from_utf8_lossy(&reply.body);
    let mut data_lines = Vec::new();
    for line in text.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if !data_lines.is_empty() {
                let data = data_lines.join("\n");
                data_lines.clear();
                if let Ok(value) = serde_json::from_str::<Value>(&data) {
                    if value.get("result").is_some() || value.get("error").is_some() {
                        return Ok(value);
                    }
                }
            }
        } else if let Some(data) = line.strip_prefix("data:") {
            data_lines.push(data.strip_prefix(' ').unwrap_or(data).to_string());
        }
    }

    anyhow::bail!("SSE response did not contain a JSON-RPC response")
}

fn ensure_success(reply: &HttpRpcReply, response: &Value, method: &str) -> Result<()> {
    if !reply.status.is_success() || response.get("error").is_some() {
        let detail = response
            .get("error")
            .map(Value::to_string)
            .unwrap_or_else(|| excerpt(&reply.body));
        anyhow::bail!("{} failed with HTTP {}: {}", method, reply.status, detail);
    }
    Ok(())
}

/// The beginning of a response body, for error messages.
pub fn excerpt(body: &[u8]) -> String {
    const MAX_CHARS: usize = 300;
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    if text.is_empty() {
        return "<empty response>".to_string();
    }
    let mut excerpt: String = text.chars().take(MAX_CHARS).collect();
    if excerpt.len() < text.len() {
        excerpt.push('…');
    }
    excerpt
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream(url: &str) -> HttpUpstream {
        HttpUpstream::new("u".into(), url, false, Duration::from_secs(1)).unwrap()
    }

    #[test]
    fn builds_request_urls() {
        let url = |base, path, query| upstream(base).request_url(path, query).to_string();
        assert_eq!(url("https://x/mcp", "", None), "https://x/mcp");
        assert_eq!(url("https://x/mcp/", "", None), "https://x/mcp/");
        assert_eq!(url("https://x/mcp/", "/a/", None), "https://x/mcp/a/");
        assert_eq!(url("https://x", "/a", Some("b=1")), "https://x/a?b=1");
        assert_eq!(url("https://x/mcp?k=1", "/a%20b", Some("c=2")), "https://x/mcp/a%20b?k=1&c=2");
    }

    #[test]
    fn display_url_hides_secrets() {
        let upstream = upstream("https://user:pw@x/mcp?key=secret");
        assert_eq!(upstream.display_url(), "https://x/mcp");
    }

    #[test]
    fn rejects_credentials_with_line_breaks_without_printing_them() {
        let auth = [("X-Key".to_string(), "se\ncret".to_string())];
        let error = insert_auth_headers(&mut HeaderMap::new(), &auth).unwrap_err();
        assert!(error.to_string().contains("X-Key"));
        assert!(!format!("{error:?}").contains("cret\""));
    }
}
