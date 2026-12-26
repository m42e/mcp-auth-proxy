mod host_guard;
mod http_upstream;
mod settings_api;
mod stdio_upstream;
#[cfg(test)]
mod tests;
mod upstream;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use axum::{
    body::{Body, Bytes},
    extract::{Request, State},
    response::{IntoResponse, Response},
    Json, Router,
};
use http::{header, StatusCode};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, error, warn};

pub use host_guard::{is_loopback, AllowedHosts};
pub use upstream::UpstreamState;

use crate::credential::CredentialProvider;
use crate::settings::{McpServerStore, Profile, ProfileStore};
use crate::storage::TokenStorage;
use http_upstream::ProxyRequest;

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Shared application state.
pub struct AppState {
    pub upstreams: RwLock<HashMap<String, Arc<UpstreamState>>>,
    pub profile_store: ProfileStore,
    pub mcp_server_store: McpServerStore,
    pub credential_provider: Arc<dyn CredentialProvider>,
    pub token_storage: Arc<dyn TokenStorage>,
    /// Held while a settings change is checked and applied, so two changes cannot interleave.
    pub settings_lock: Mutex<()>,
}

impl AppState {
    // Both return owned handles: holding the map's lock during a request would block settings
    // changes, and through them all other requests.
    async fn upstream(&self, name: &str) -> Option<Arc<UpstreamState>> {
        self.upstreams.read().await.get(name).cloned()
    }

    async fn sorted_upstreams(&self) -> Vec<Arc<UpstreamState>> {
        let mut upstreams: Vec<_> = self.upstreams.read().await.values().cloned().collect();
        upstreams.sort_by(|a, b| a.name.cmp(&b.name));
        upstreams
    }
}

/// Build the axum router with path-prefix routing, settings API, and profile support.
pub fn build_router(state: Arc<AppState>, allowed_hosts: AllowedHosts) -> Router {
    settings_api::routes()
        // Everything else goes through the main router
        .fallback(root_handler)
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(allowed_hosts),
            host_guard::guard,
        ))
}

/// List an upstream's tools in the background; the result shows up in its status.
pub fn spawn_refresh(upstream: Arc<UpstreamState>) {
    tokio::spawn(async move {
        if let Err(e) = upstream.refresh_tools().await {
            warn!(upstream = %upstream.name, error = %format!("{e:#}"), "failed to list tools");
        }
    });
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

// ── Proxy routing ──────────────────────────────────────────────────

/// Split "/first/rest" into "first" and "/rest". A lone trailing slash counts as no rest.
fn split_first_segment(path: &str) -> (&str, &str) {
    let path = path.trim_start_matches('/');
    let (first, rest) = path.split_at(path.find('/').unwrap_or(path.len()));
    (first, if rest == "/" { "" } else { rest })
}

async fn root_handler(State(state): State<Arc<AppState>>, request: Request<Body>) -> Response {
    let path = request.uri().path().to_string();
    let (first, rest) = split_first_segment(&path);

    // The first segment is a profile or an upstream
    if let Some(profile) = state.profile_store.get(first).await {
        let (name, rest) = split_first_segment(rest);
        return match state.upstream(name).await {
            Some(upstream) => proxy_request(upstream, request, rest, Some(profile)).await,
            None => not_found(&state, name, &format!("/{first}/")).await,
        };
    }
    match state.upstream(first).await {
        Some(upstream) => proxy_request(upstream, request, rest, None).await,
        None => not_found(&state, first, "/").await,
    }
}

async fn not_found(state: &AppState, name: &str, prefix: &str) -> Response {
    let known: Vec<_> = state
        .sorted_upstreams()
        .await
        .iter()
        .map(|upstream| format!("{prefix}{}", upstream.name))
        .collect();
    let problem = if name.is_empty() {
        format!("the path '{prefix}' does not name an MCP server")
    } else {
        format!("there is no MCP server at '{prefix}{name}'")
    };
    let available = if known.is_empty() {
        "no servers are configured".to_string()
    } else {
        format!("available: {}", known.join(", "))
    };
    (
        StatusCode::NOT_FOUND,
        format!("mcp-auth-proxy: {problem}; {available}. Open /settings to manage servers."),
    )
        .into_response()
}

/// The individual messages of a request or response body, which may be a batch.
fn messages(body: &Value) -> &[Value] {
    match body {
        Value::Array(batch) => batch,
        single => std::slice::from_ref(single),
    }
}

fn has_method(message: &Value, method: &str) -> bool {
    message.get("method").and_then(Value::as_str) == Some(method)
}

/// Check tool calls against a profile. If any is not allowed, returns the answer to send instead
/// of forwarding the request.
fn deny_by_profile(body: &Value, profile: &Profile, allowed: &[String]) -> Option<Value> {
    let denied = messages(body)
        .iter()
        .filter(|message| has_method(message, "tools/call"))
        .find_map(|message| match message.pointer("/params/name") {
            Some(Value::String(name)) if allowed.contains(name) => None,
            Some(Value::String(name)) => Some(name.clone()),
            _ => Some("<unnamed>".to_string()),
        })?;
    let reason = format!("tool '{denied}' is not allowed in profile '{}'", profile.name);
    let answer = |message: &Value| {
        let id = message.get("id").cloned().unwrap_or_default();
        rpc_error(id, -32601, &reason)
    };
    Some(match body {
        Value::Array(batch) => batch
            .iter()
            .filter(|message| message.get("id").is_some())
            .map(answer)
            .collect(),
        single => answer(single),
    })
}

async fn proxy_request(
    upstream: Arc<UpstreamState>,
    request: Request<Body>,
    path: &str,
    profile: Option<Profile>,
) -> Response {
    let (parts, body) = request.into_parts();

    debug!(
        upstream = %upstream.name,
        method = %parts.method,
        path,
        profile = profile.as_ref().map(|p| p.name.as_str()),
        "routing request"
    );

    let mut body_bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            let error = rpc_error(Value::Null, -32600, &format!("failed to read body: {e}"));
            return (StatusCode::BAD_REQUEST, Json(error)).into_response();
        }
    };
    let message = serde_json::from_slice::<Value>(&body_bytes);

    let allowed = profile.as_ref().map(|profile| {
        let tools = profile.allowed_tools.get(&upstream.name);
        tools.cloned().unwrap_or_default()
    });
    if let (Some(profile), Some(allowed), false) = (&profile, &allowed, body_bytes.is_empty()) {
        match &message {
            Ok(message) => {
                if let Some(answer) = deny_by_profile(message, profile, allowed) {
                    return Json(answer).into_response();
                }
                // Forward what was checked, not what was received: the upstream might read an
                // ambiguous body (such as one with duplicate keys) differently.
                body_bytes = Bytes::from(message.to_string());
            }
            Err(e) => {
                let error =
                    rpc_error(Value::Null, -32700, &format!("request body is not valid JSON: {e}"));
                return (StatusCode::BAD_REQUEST, Json(error)).into_response();
            }
        }
    }
    let message = message.unwrap_or_default();
    let tool_lists: Vec<_> = messages(&message)
        .iter()
        .filter(|message| has_method(message, "tools/list"))
        .collect();

    let forwarded = upstream
        .forward(ProxyRequest {
            method: parts.method,
            path: path.to_string(),
            query: parts.uri.query().map(String::from),
            headers: parts.headers,
            body: body_bytes,
        })
        .await;
    let result = match forwarded {
        Ok(response) if !tool_lists.is_empty() => {
            let is_first_page = tool_lists
                .iter()
                .all(|message| message.pointer("/params/cursor").is_none());
            handle_tools_list(&upstream, response, is_first_page, allowed.as_deref()).await
        }
        other => other,
    };

    match result {
        Ok(response) => {
            if response.status().is_success() {
                upstream.status.request_succeeded();
            }
            response
        }
        Err(e) => {
            let reason = format!("{e:#}");
            error!(upstream = %upstream.name, error = %reason, "proxy error");
            upstream.status.request_failed(reason.clone());
            let id = messages(&message)
                .iter()
                .find_map(|message| message.get("id").cloned())
                .unwrap_or_default();
            let text = format!(
                "mcp-auth-proxy: {}: {reason}. Open /settings on the proxy for details.",
                upstream.describe()
            );
            (StatusCode::BAD_GATEWAY, Json(rpc_error(id, -32000, &text))).into_response()
        }
    }
}

/// Remember the tools in a tools/list response and, for a profile, remove those not allowed.
async fn handle_tools_list(
    upstream: &UpstreamState,
    response: Response,
    is_first_page: bool,
    allowed: Option<&[String]>,
) -> Result<Response> {
    if !response.status().is_success() {
        return Ok(response);
    }
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let is_sse = content_type.contains("text/event-stream");
    if !is_sse && !content_type.contains("application/json") && allowed.is_none() {
        return Ok(response);
    }

    let (mut parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|e| anyhow::anyhow!("failed to read the tools/list response: {e}"))?;

    let visit = |message: &mut Value| -> bool {
        remember_tools(upstream, message, is_first_page);
        allowed.is_some_and(|allowed| filter_tools_in_message(message, allowed))
    };
    let rewritten = if is_sse {
        rewrite_sse(&body, visit)
    } else {
        rewrite_json(&body, visit)
    };
    let body = match rewritten {
        Ok(Some(rewritten)) => {
            parts.headers.remove(header::CONTENT_LENGTH);
            Bytes::from(rewritten)
        }
        Ok(None) => body,
        // Without a profile there is nothing to enforce, so pass on what the upstream sent.
        Err(_) if allowed.is_none() => body,
        Err(e) => anyhow::bail!("cannot apply the profile to the tools/list response: {e}"),
    };
    Ok(Response::from_parts(parts, Body::from(body)))
}

fn remember_tools(upstream: &UpstreamState, body: &Value, is_first_page: bool) {
    for message in messages(body) {
        let Some(tools) = message.pointer("/result/tools").and_then(Value::as_array) else {
            continue;
        };
        let is_complete = message
            .pointer("/result/nextCursor")
            .is_none_or(Value::is_null);
        if is_first_page && is_complete {
            upstream.status.check_succeeded(&upstream.name, tools.clone());
        } else {
            upstream.status.merge_tools(tools.clone());
        }
    }
}

/// Remove tools that are not allowed. Returns whether anything changed.
fn filter_tools_in_message(message: &mut Value, allowed: &[String]) -> bool {
    if let Value::Array(batch) = message {
        let mut changed = false;
        for message in batch {
            changed |= filter_tools_in_message(message, allowed);
        }
        return changed;
    }
    let Some(tools) = message
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let original_len = tools.len();
    tools.retain(|tool| {
        tool.get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| allowed.iter().any(|allowed| allowed == name))
    });
    tools.len() != original_len
}

/// Let `visit` change a JSON body. Returns the new body if it did.
fn rewrite_json(
    body: &[u8],
    mut visit: impl FnMut(&mut Value) -> bool,
) -> serde_json::Result<Option<String>> {
    let mut message = serde_json::from_slice(body)?;
    Ok(visit(&mut message).then(|| message.to_string()))
}

/// Let `visit` change the messages of an event stream. Returns the new stream if it did.
fn rewrite_sse(
    body: &[u8],
    mut visit: impl FnMut(&mut Value) -> bool,
) -> serde_json::Result<Option<String>> {
    let text = String::from_utf8_lossy(body)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut changed = false;
    let mut events = Vec::new();
    for event in text.split("\n\n") {
        let data = event
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|line| line.strip_prefix(' ').unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n");
        if data.trim().is_empty() {
            events.push(event.to_string());
            continue;
        }
        let mut message = serde_json::from_str(&data)?;
        if !visit(&mut message) {
            events.push(event.to_string());
            continue;
        }
        changed = true;
        let mut lines: Vec<String> = event
            .lines()
            .filter(|line| !line.starts_with("data:"))
            .map(str::to_string)
            .collect();
        lines.push(format!("data: {message}"));
        events.push(lines.join("\n"));
    }
    Ok(changed.then(|| events.join("\n\n")))
}
