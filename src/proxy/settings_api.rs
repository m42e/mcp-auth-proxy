use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use http::{header, StatusCode};
use serde::Serialize;
use serde_json::{json, Value};
use tracing::{error, info, warn};

use super::upstream::{Transport, UpstreamState};
use super::AppState;
use crate::config::{validate_header_name, validate_route_name, validate_upstream_url};
use crate::settings::{McpServerConfig, Profile};
use crate::upstream_status::{StatusSnapshot, UpstreamStatus};

type ApiError = (StatusCode, String);

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Web UI
        .route("/settings", get(settings_ui))
        .route("/settings/app.js", get(settings_script))
        // Upstreams and their tools
        .route("/settings/status", get(list_status))
        .route("/settings/upstreams", get(list_upstreams))
        .route("/settings/tools", get(list_cached_tools))
        .route(
            "/settings/tools/{upstream}/refresh",
            post(refresh_upstream_tools),
        )
        // Profiles
        .route("/settings/profiles", get(list_profiles).post(create_profile))
        .route(
            "/settings/profiles/{name}",
            get(get_profile).put(update_profile).delete(delete_profile),
        )
        // MCP servers
        .route("/settings/servers", get(list_servers).post(create_server))
        .route(
            "/settings/servers/{name}",
            get(get_server).put(update_server).delete(delete_server),
        )
        .route("/settings/test-server", post(test_server))
}

fn api_error(status: StatusCode, message: impl Into<String>) -> ApiError {
    (status, message.into())
}

fn internal_error(error: anyhow::Error) -> ApiError {
    error!(error = %format!("{error:#}"), "settings change failed");
    api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
}

// ── Web UI ─────────────────────────────────────────────────────────

async fn settings_ui() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; \
                 connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Html(include_str!("../web/settings.html")),
    )
}

async fn settings_script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../web/settings.js"),
    )
}

// ── Upstreams ──────────────────────────────────────────────────────

#[derive(Serialize)]
struct UpstreamInfo {
    name: String,
    transport: &'static str,
    url: String,
    from_config: bool,
    auth_header: String,
    auth_prefix: Option<String>,
    credential_ref: Option<String>,
    log_mcp_traffic: bool,
}

#[derive(Serialize)]
struct UpstreamStatusInfo {
    #[serde(flatten)]
    info: UpstreamInfo,
    #[serde(flatten)]
    status: StatusSnapshot,
    /// The user has to visit this page to finish logging in.
    login_url: Option<String>,
    warning: Option<String>,
}

fn upstream_info(upstream: &UpstreamState) -> UpstreamInfo {
    let (transport, url) = match &upstream.transport {
        Transport::Http { http, .. } => ("http", http.url().to_string()),
        Transport::Stdio(_) => ("stdio", String::new()),
    };
    UpstreamInfo {
        name: upstream.name.clone(),
        transport,
        url,
        from_config: upstream.from_config,
        auth_header: upstream.auth_header.clone(),
        auth_prefix: upstream.auth_prefix.clone(),
        credential_ref: upstream.credential_ref.clone(),
        log_mcp_traffic: upstream.log_mcp_traffic,
    }
}

/// Saved servers that could not be put into service, with the reason. They have to stay visible,
/// or nobody could repair them.
async fn broken_servers(state: &AppState) -> Vec<(UpstreamInfo, String)> {
    let mut broken = Vec::new();
    for server in state.mcp_server_store.list().await {
        if state.upstream(&server.name).await.is_some() {
            continue;
        }
        let reason = match build_server(state, &server) {
            Ok(_) => "not active; save it again or restart the proxy".to_string(),
            Err((_, reason)) => reason,
        };
        let info = UpstreamInfo {
            name: server.name,
            transport: "http",
            url: server.url,
            from_config: false,
            auth_header: server.auth_header,
            auth_prefix: server.auth_prefix,
            credential_ref: Some(server.credential_ref),
            log_mcp_traffic: server.log_mcp_traffic,
        };
        broken.push((info, reason));
    }
    broken
}

/// Every configured upstream, including those that do not work.
async fn list_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut status: Vec<_> = state
        .sorted_upstreams()
        .await
        .iter()
        .map(|upstream| UpstreamStatusInfo {
            info: upstream_info(upstream),
            status: upstream.status.snapshot(),
            login_url: upstream.login_url(),
            warning: upstream.warning.clone(),
        })
        .collect();
    for (info, reason) in broken_servers(&state).await {
        let broken = UpstreamStatus::default();
        broken.check_failed(reason);
        status.push(UpstreamStatusInfo {
            info,
            status: broken.snapshot(),
            login_url: None,
            warning: None,
        });
    }
    status.sort_by(|a, b| a.info.name.cmp(&b.info.name));
    Json(status)
}

async fn list_upstreams(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let upstreams = state.sorted_upstreams().await;
    Json(upstreams.iter().map(|u| u.name.clone()).collect::<Vec<_>>())
}

async fn list_cached_tools(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let upstreams = state.sorted_upstreams().await;
    let tools: BTreeMap<_, _> = upstreams
        .iter()
        .filter_map(|u| Some((u.name.clone(), u.status.tools()?)))
        .collect();
    Json(tools)
}

async fn refresh_upstream_tools(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    let upstream = state.upstream(&name).await.ok_or_else(|| {
        api_error(StatusCode::NOT_FOUND, format!("upstream '{name}' not found"))
    })?;
    match upstream.refresh_tools().await {
        Ok(tools) => Ok(Json(json!({ "upstream": name, "tools": tools })).into_response()),
        Err(e) => {
            warn!(upstream = %name, error = %format!("{e:#}"), "failed to list tools");
            Err(api_error(StatusCode::BAD_GATEWAY, format!("{e:#}")))
        }
    }
}

// ── Profiles ───────────────────────────────────────────────────────

async fn list_profiles(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.profile_store.list().await)
}

fn profile_not_found(name: &str) -> ApiError {
    api_error(StatusCode::NOT_FOUND, format!("profile '{name}' not found"))
}

async fn get_profile(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<Profile>, ApiError> {
    let profile = state.profile_store.get(&name).await;
    profile.map(Json).ok_or_else(|| profile_not_found(&name))
}

async fn create_profile(
    State(state): State<Arc<AppState>>,
    Json(profile): Json<Profile>,
) -> Result<Response, ApiError> {
    let _changing = state.settings_lock.lock().await;
    check_new_name(&state, &profile.name).await?;
    let saved = state.profile_store.upsert(profile.clone()).await;
    saved.map_err(internal_error)?;
    info!(profile = %profile.name, "created profile");
    Ok((StatusCode::CREATED, Json(profile)).into_response())
}

async fn update_profile(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(mut profile): Json<Profile>,
) -> Result<Json<Profile>, ApiError> {
    let _changing = state.settings_lock.lock().await;
    if state.profile_store.get(&name).await.is_none() {
        return Err(profile_not_found(&name));
    }
    profile.name = name;
    let saved = state.profile_store.upsert(profile.clone()).await;
    saved.map_err(internal_error)?;
    Ok(Json(profile))
}

async fn delete_profile(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _changing = state.settings_lock.lock().await;
    let deleted = state.profile_store.delete(&name).await;
    if deleted.map_err(internal_error)? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(profile_not_found(&name))
    }
}

/// Upstreams and profiles share the first path segment, so their names must differ.
async fn check_new_name(state: &AppState, name: &str) -> Result<(), ApiError> {
    validate_route_name(name).map_err(|e| api_error(StatusCode::BAD_REQUEST, e))?;
    let taken_by = if state.upstream(name).await.is_some() {
        "an MCP server"
    } else if state.profile_store.get(name).await.is_some() {
        "a profile"
    } else {
        return Ok(());
    };
    Err(api_error(
        StatusCode::CONFLICT,
        format!("the name '{name}' is already used by {taken_by}"),
    ))
}

// ── MCP servers ────────────────────────────────────────────────────

async fn list_servers(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let upstreams = state.sorted_upstreams().await;
    let mut servers: Vec<_> = upstreams.iter().map(|u| upstream_info(u)).collect();
    servers.extend(broken_servers(&state).await.into_iter().map(|(info, _)| info));
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    Json(servers)
}

async fn get_server(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    match state.upstream(&name).await {
        Some(upstream) if upstream.from_config => Ok(Json(upstream_info(&upstream)).into_response()),
        _ => match state.mcp_server_store.get(&name).await {
            Some(server) => Ok(Json(server).into_response()),
            None => Err(server_not_found(&name)),
        },
    }
}

fn server_not_found(name: &str) -> ApiError {
    api_error(StatusCode::NOT_FOUND, format!("server '{name}' not found"))
}

/// Read and check a server definition. `extra_headers` cannot be edited in the UI; if they are
/// missing, the ones of the server being edited are kept.
async fn parse_server(state: &AppState, mut body: Value) -> Result<McpServerConfig, ApiError> {
    let bad_request = |message: String| api_error(StatusCode::BAD_REQUEST, message);

    if body.get("extra_headers").is_none() {
        let name = body.get("name").and_then(Value::as_str).unwrap_or_default();
        if let Some(existing) = state.mcp_server_store.get(name).await {
            body["extra_headers"] = json!(existing.extra_headers);
        }
    }
    let server: McpServerConfig = serde_json::from_value(body)
        .map_err(|e| bad_request(format!("invalid server definition: {e}")))?;

    validate_upstream_url(&server.url).map_err(bad_request)?;
    validate_header_name(&server.auth_header).map_err(bad_request)?;
    for extra in &server.extra_headers {
        validate_header_name(&extra.header).map_err(bad_request)?;
    }
    if server.credential_ref.trim().is_empty() {
        return Err(bad_request("credential_ref must not be empty".to_string()));
    }
    Ok(server)
}

fn build_server(state: &AppState, server: &McpServerConfig) -> Result<Arc<UpstreamState>, ApiError> {
    UpstreamState::from_server(
        server,
        state.credential_provider.clone(),
        state.token_storage.clone(),
    )
    .map(Arc::new)
    .map_err(|e| api_error(StatusCode::BAD_REQUEST, format!("{e:#}")))
}

/// Save a server, put it into service, and check it in the background.
async fn activate_server(
    state: &AppState,
    server: &McpServerConfig,
    upstream: Arc<UpstreamState>,
) -> Result<(), ApiError> {
    let saved = state.mcp_server_store.upsert(server.clone()).await;
    saved.map_err(internal_error)?;
    state
        .upstreams
        .write()
        .await
        .insert(server.name.clone(), upstream.clone());
    super::spawn_refresh(upstream);
    Ok(())
}

async fn create_server(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let _changing = state.settings_lock.lock().await;
    let name = body.get("name").and_then(Value::as_str).unwrap_or_default();
    check_new_name(&state, name).await?;
    let server = parse_server(&state, body).await?;
    let upstream = build_server(&state, &server)?;
    activate_server(&state, &server, upstream).await?;
    info!(server = %server.name, "created MCP server");
    Ok((StatusCode::CREATED, Json(server)).into_response())
}

/// Servers from the config file cannot be changed here.
async fn check_editable(state: &AppState, name: &str) -> Result<(), ApiError> {
    if state.upstream(name).await.is_some_and(|u| u.from_config) {
        return Err(api_error(
            StatusCode::CONFLICT,
            format!("server '{name}' is defined in the config file; change it there and restart"),
        ));
    }
    if state.mcp_server_store.get(name).await.is_none() {
        return Err(server_not_found(name));
    }
    Ok(())
}

async fn update_server(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(mut body): Json<Value>,
) -> Result<Json<McpServerConfig>, ApiError> {
    let _changing = state.settings_lock.lock().await;
    check_editable(&state, &name).await?;
    if !body.is_object() {
        return Err(api_error(StatusCode::BAD_REQUEST, "expected a JSON object"));
    }
    body["name"] = json!(name);
    let server = parse_server(&state, body).await?;
    let upstream = build_server(&state, &server)?;
    activate_server(&state, &server, upstream).await?;
    info!(server = %server.name, "updated MCP server");
    Ok(Json(server))
}

async fn delete_server(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _changing = state.settings_lock.lock().await;
    check_editable(&state, &name).await?;
    let deleted = state.mcp_server_store.delete(&name).await;
    deleted.map_err(internal_error)?;
    state.upstreams.write().await.remove(&name);
    info!(server = %name, "deleted MCP server");
    Ok(StatusCode::NO_CONTENT)
}

/// Try a server definition without saving it.
async fn test_server(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let server = parse_server(&state, body).await?;
    let upstream = build_server(&state, &server)?;
    let tools = upstream
        .refresh_tools()
        .await
        .map_err(|e| api_error(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    Ok(Json(json!({ "tools": tools })).into_response())
}
