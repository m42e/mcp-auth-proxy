use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http::{Method, StatusCode};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, error, info, warn};

use super::http_upstream::{append_tool_page, ProxyRequest};
use super::rpc_error;
use crate::auth::AuthStrategy;
use crate::mcp_logging;
use crate::mcp_protocol::{
    latest_legacy_version, modern_request, supported_versions, LATEST_LEGACY_PROTOCOL_VERSION,
    MODERN_PROTOCOL_VERSION,
};

/// How many of the child's last stderr lines to keep for error messages.
const STDERR_LINES: usize = 5;
/// Upper bound on tools/list pages, in case a server never stops returning cursors.
const MAX_TOOL_PAGES: usize = 100;

/// Stdio upstream transport — bridges HTTP to a child process speaking JSON-RPC over stdio.
pub struct StdioUpstream {
    upstream_name: String,
    command: String,
    args: Vec<String>,
    env: HashMap<String, String>,
    /// Supplies extra (name, value) environment variables holding credentials.
    credential_env: Option<Arc<dyn AuthStrategy>>,
    log_mcp_traffic: bool,
    request_timeout: Duration,
    process: Arc<Mutex<Option<ManagedProcess>>>,
    next_request_id: AtomicU64,
}

struct ManagedProcess {
    child: Child,
    stdin: tokio::io::BufWriter<tokio::process::ChildStdin>,
    pending: Arc<RwLock<HashMap<Value, PendingRequest>>>,
    output: Arc<ChildOutput>,
}

/// What the reader tasks know about a child process.
#[derive(Default)]
struct ChildOutput {
    /// stdout has ended, so no response can arrive any more. Changed only while `pending` is
    /// locked for writing.
    closed: AtomicBool,
    stderr: StdMutex<VecDeque<String>>,
}

impl ChildOutput {
    /// Why a request was dropped without a response.
    fn dropped_request_error(&self, command: &str) -> anyhow::Error {
        if !self.closed.load(Ordering::Acquire) {
            return anyhow::anyhow!("the request was cancelled");
        }
        let stderr = self.stderr.lock().unwrap();
        if stderr.is_empty() {
            anyhow::anyhow!("the process '{command}' exited without answering")
        } else {
            let lines = stderr.iter().cloned().collect::<Vec<_>>().join("\n");
            anyhow::anyhow!("the process '{command}' exited without answering; its last output was:\n{lines}")
        }
    }
}

struct PendingRequest {
    sender: tokio::sync::mpsc::UnboundedSender<Value>,
    source_id: Value,
    progress_token: Option<Value>,
    source_progress_token: Option<Value>,
}

/// Withdraws a request from the child if nobody is waiting for the response any more.
struct StdioCancelGuard {
    process: Arc<Mutex<Option<ManagedProcess>>>,
    request_id: Value,
    /// MCP does not allow cancelling `initialize`.
    notify_child: bool,
    completed: Arc<AtomicBool>,
}

impl Drop for StdioCancelGuard {
    fn drop(&mut self) {
        if self.completed.load(Ordering::Acquire) {
            return;
        }

        let process = self.process.clone();
        let request_id = self.request_id.clone();
        let notify_child = self.notify_child;
        let cancel = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {
                "requestId": request_id.clone(),
                "reason": "the client disconnected or the request timed out",
            }
        });

        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let mut process = process.lock().await;
                if let Some(managed) = process.as_mut() {
                    let was_pending = managed.pending.write().await.remove(&request_id).is_some();
                    if was_pending && notify_child {
                        let _ = managed.write_message(&cancel).await;
                    }
                }
            });
        }
    }
}

impl ManagedProcess {
    async fn write_message(&mut self, message: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(message).context("failed to serialize message")?;
        bytes.push(b'\n');
        let written = async {
            self.stdin.write_all(&bytes).await?;
            self.stdin.flush().await
        };
        written
            .await
            .context("failed to write to the process's stdin")
    }

    /// Register a request that expects a response. Fails if the child can no longer answer.
    async fn register(&self, id: Value, request: PendingRequest) -> bool {
        let mut pending = self.pending.write().await;
        if self.output.closed.load(Ordering::Acquire) {
            return false;
        }
        pending.insert(id, request);
        true
    }
}

/// The proxy offers no client features, so it answers the child's own requests itself.
async fn answer_child_request(process: Weak<Mutex<Option<ManagedProcess>>>, request: Value) {
    let method = request.get("method").and_then(Value::as_str);
    let id = request.get("id").cloned().unwrap_or_default();
    let reply = if method == Some("ping") {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {} })
    } else {
        warn!(method, "stdio upstream sent a request the proxy does not support");
        rpc_error(
            id,
            -32601,
            "mcp-auth-proxy does not support requests from server to client",
        )
    };
    if let Some(process) = process.upgrade() {
        if let Some(managed) = process.lock().await.as_mut() {
            let _ = managed.write_message(&reply).await;
        }
    }
}

impl StdioUpstream {
    pub fn new(
        upstream_name: String,
        command: String,
        args: Vec<String>,
        env: HashMap<String, String>,
        credential_env: Option<Arc<dyn AuthStrategy>>,
        log_mcp_traffic: bool,
        request_timeout: Duration,
    ) -> Self {
        Self {
            upstream_name,
            command,
            args,
            env,
            credential_env,
            log_mcp_traffic,
            request_timeout,
            process: Arc::new(Mutex::new(None)),
            next_request_id: AtomicU64::new(1),
        }
    }

    fn next_request_id(&self) -> Value {
        // HTTP clients choose IDs independently; remap them before multiplexing onto one stdio channel.
        Value::from(self.next_request_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Ensure the child process is running, spawning it if needed.
    async fn ensure_process(&self) -> Result<()> {
        let mut proc_guard = self.process.lock().await;
        if proc_guard.is_some() {
            // Check if still alive
            if let Some(ref mut managed) = *proc_guard {
                match managed.child.try_wait() {
                    Ok(Some(status)) => {
                        warn!(status = %status, "stdio child process exited — restarting");
                        *proc_guard = None;
                    }
                    Ok(None) if managed.output.closed.load(Ordering::Acquire) => {
                        warn!("stdio child process closed its output — restarting");
                        *proc_guard = None;
                    }
                    Ok(None) => return Ok(()), // Still running
                    Err(e) => {
                        warn!(error = %e, "failed to check child process status — restarting");
                        *proc_guard = None;
                    }
                }
            }
        }

        let credentials = match &self.credential_env {
            Some(auth) => auth.get_auth_headers().await?,
            None => Vec::new(),
        };

        info!(upstream = %self.upstream_name, command = %self.command, "spawning stdio upstream process");

        let mut cmd = Command::new(&self.command);
        cmd.args(&self.args);
        cmd.envs(&self.env);
        cmd.stdin(std::process::Stdio::piped());
        cmd.stdout(std::process::Stdio::piped());
        cmd.envs(credentials);
        cmd.stderr(std::process::Stdio::piped());
        cmd.kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to start '{}'", self.command))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("failed to capture child stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("failed to capture child stdout"))?;

        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow::anyhow!("failed to capture child stderr"))?;

        let output = Arc::new(ChildOutput::default());
        let output_clone = output.clone();
        let upstream_name = self.upstream_name.clone();
        let stderr_task = tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut line = Vec::new();
            while matches!(reader.read_until(b'\n', &mut line).await, Ok(n) if n > 0) {
                let text = String::from_utf8_lossy(&line).trim_end().to_string();
                line.clear();
                if text.is_empty() {
                    continue;
                }
                info!(upstream = %upstream_name, "stderr: {text}");
                let mut lines = output_clone.stderr.lock().unwrap();
                if lines.len() == STDERR_LINES {
                    lines.pop_front();
                }
                lines.push_back(text);
            }
        });

        let stdin = tokio::io::BufWriter::new(stdin);
        let pending: Arc<RwLock<HashMap<Value, PendingRequest>>> =
            Arc::new(RwLock::new(HashMap::new()));

        // Spawn reader task
        let pending_clone = pending.clone();
        let upstream_name = self.upstream_name.clone();
        let log_mcp_traffic = self.log_mcp_traffic;
        let output_clone = output.clone();
        let process = Arc::downgrade(&self.process);
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();

            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => {
                        debug!("stdio upstream stdout closed");
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }

                        match serde_json::from_str::<Value>(trimmed) {
                            Ok(msg) => {
                                if log_mcp_traffic {
                                    mcp_logging::log_response(
                                        &upstream_name,
                                        "stdio",
                                        Some(200),
                                        trimmed.as_bytes(),
                                    );
                                }
                                if msg.get("id").is_some() && msg.get("method").is_some() {
                                    // A request from the child, whose ids are unrelated to ours.
                                    // Answered in a task: the child may not read its input until
                                    // this loop has drained its output.
                                    tokio::spawn(answer_child_request(process.clone(), msg));
                                } else if let Some(id) = msg.get("id") {
                                    let mut pending = pending_clone.write().await;
                                    if let Some(request) = pending.remove(id) {
                                        let mut response = msg;
                                        response["id"] = request.source_id;
                                        let _ = request.sender.send(response);
                                    } else {
                                        debug!(id = %id, "received response for unknown request id");
                                    }
                                } else {
                                    let pending = pending_clone.read().await;
                                    let subscription_id = msg
                                        .pointer(
                                            "/params/_meta/io.modelcontextprotocol~1subscriptionId",
                                        )
                                        .cloned();
                                    let progress_token =
                                        msg.pointer("/params/progressToken").cloned();
                                    let subscription_request = if let Some(id) = subscription_id {
                                        pending.get(&id).map(|request| {
                                            (
                                                request.sender.clone(),
                                                request.source_id.clone(),
                                                request.source_progress_token.clone(),
                                            )
                                        })
                                    } else if let Some(token) = progress_token {
                                        pending
                                            .values()
                                            .find(|request| {
                                                request.progress_token.as_ref() == Some(&token)
                                            })
                                            .map(|request| {
                                                (
                                                    request.sender.clone(),
                                                    request.source_id.clone(),
                                                    request.source_progress_token.clone(),
                                                )
                                            })
                                    } else {
                                        None
                                    };

                                    if let Some((sender, source_id, source_progress_token)) =
                                        subscription_request
                                    {
                                        let mut notification = msg;
                                        if notification
                                            .pointer("/params/_meta/io.modelcontextprotocol~1subscriptionId")
                                            .is_some()
                                        {
                                            notification["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"] = source_id;
                                        }
                                        if let Some(source_token) = source_progress_token {
                                            if notification
                                                .pointer("/params/progressToken")
                                                .is_some()
                                            {
                                                notification["params"]["progressToken"] =
                                                    source_token;
                                            }
                                        }
                                        let _ = sender.send(notification);
                                    } else {
                                        debug!(
                                            method = msg
                                                .get("method")
                                                .and_then(|m| m.as_str())
                                                .unwrap_or("unknown"),
                                            "received uncorrelated notification from stdio upstream"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(error = %e, line = %trimmed, "failed to parse JSON from stdio upstream");
                            }
                        }
                    }
                    Err(e) => {
                        error!(error = %e, "error reading from stdio upstream");
                        break;
                    }
                }
            }

            // The reason for an exit is usually on stderr; give it a moment to arrive.
            let _ = tokio::time::timeout(Duration::from_millis(500), stderr_task).await;
            // Wake in-flight HTTP requests if the subprocess exits or its stdout closes.
            let mut pending = pending_clone.write().await;
            output_clone.closed.store(true, Ordering::Release);
            pending.clear();
        });

        *proc_guard = Some(ManagedProcess {
            child,
            stdin,
            pending,
            output,
        });

        Ok(())
    }

    pub async fn forward(&self, request: ProxyRequest) -> Result<Response> {
        // Stateless bridge: no listening stream (GET) and no session to end (DELETE).
        if request.method != Method::POST {
            return Ok((
                StatusCode::METHOD_NOT_ALLOWED,
                [(http::header::ALLOW, "POST")],
                "this server only accepts POST requests",
            )
                .into_response());
        }

        let accept_sse = request
            .headers
            .get(http::header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.contains("text/event-stream"))
            .unwrap_or(false);

        let bad_request = |code, message: &str| {
            let body = rpc_error(Value::Null, code, message);
            Ok((StatusCode::BAD_REQUEST, axum::Json(body)).into_response())
        };
        let mut msg: Value = match serde_json::from_slice(&request.body) {
            Ok(msg) => msg,
            Err(e) => return bad_request(-32700, &format!("request body is not valid JSON: {e}")),
        };
        if msg.is_array() {
            return bad_request(-32600, "JSON-RPC batches are not supported by stdio servers");
        }
        if !msg.is_object() {
            return bad_request(-32600, "request body is not a JSON-RPC message");
        }

        if self.log_mcp_traffic {
            mcp_logging::log_request(&self.upstream_name, "stdio", &request.body);
        }

        if msg.get("method").is_none() {
            // A response to a request from the server; the proxy has already answered those.
            return Ok(StatusCode::ACCEPTED.into_response());
        }

        self.ensure_process().await?;

        let is_notification = msg.get("id").is_none();
        let request_id = msg.get("id").cloned();
        let upstream_request_id = request_id.as_ref().map(|_| self.next_request_id());
        let source_progress_token = msg.pointer("/params/_meta/progressToken").cloned();
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cancelled_request_id = (method == "notifications/cancelled")
            .then(|| msg.pointer("/params/requestId").cloned())
            .flatten();
        let log_level = msg.pointer("/params/_meta/io.modelcontextprotocol~1logLevel");
        let stream_response = accept_sse
            && method != "initialize"
            && (method == "subscriptions/listen"
                || source_progress_token.is_some()
                || log_level.is_some());

        // Send to child process
        let mut proc_guard = self.process.lock().await;
        let managed = proc_guard
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("stdio process not available"))?;
        let output = managed.output.clone();

        if let Some(cancelled_id) = cancelled_request_id {
            let mut pending = managed.pending.write().await;
            if let Some(upstream_id) = pending
                .iter()
                .find(|(_, request)| request.source_id == cancelled_id)
                .map(|(upstream_id, _)| upstream_id.clone())
            {
                let _ = pending.remove(&upstream_id);
                msg["params"]["requestId"] = upstream_id;
            }
        }

        let rx = if let (Some(source_id), Some(upstream_id)) =
            (request_id.as_ref(), upstream_request_id.as_ref())
        {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            msg["id"] = upstream_id.clone();
            if source_progress_token.is_some() {
                msg["params"]["_meta"]["progressToken"] = upstream_id.clone();
            }
            let request = PendingRequest {
                sender: tx,
                source_id: source_id.clone(),
                progress_token: source_progress_token.as_ref().map(|_| upstream_id.clone()),
                source_progress_token,
            };
            if !managed.register(upstream_id.clone(), request).await {
                return Err(output.dropped_request_error(&self.command));
            }
            Some(rx)
        } else {
            None
        };
        let completed = Arc::new(AtomicBool::new(false));
        let cancel_guard = upstream_request_id.map(|request_id| StdioCancelGuard {
            process: self.process.clone(),
            request_id,
            notify_child: msg["method"] != "initialize",
            completed: completed.clone(),
        });

        managed.write_message(&msg).await?;

        drop(proc_guard); // Release lock while waiting for response

        if is_notification {
            // Notifications don't expect a response
            if self.log_mcp_traffic {
                mcp_logging::log_notification_ack(&self.upstream_name, "stdio");
            }
            return Ok((StatusCode::ACCEPTED, "").into_response());
        }

        let mut rx = rx.unwrap();
        let source_request_id = request_id.unwrap();

        if stream_response {
            // Surface immediate protocol errors with their required HTTP status before opening SSE.
            let first_message =
                match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
                    Ok(Some(message)) if message.get("id") == Some(&source_request_id) => {
                        completed.store(true, Ordering::Release);
                        let status = streamable_http_status(&msg, &message);
                        let body = serde_json::to_vec(&message)
                            .context("failed to serialize stdio response")?;
                        return Ok(Response::builder()
                            .status(status)
                            .header("Content-Type", "application/json")
                            .body(Body::from(body))
                            .unwrap()
                            .into_response());
                    }
                    Ok(Some(message)) => Some(message),
                    Ok(None) => return Err(output.dropped_request_error(&self.command)),
                    Err(_) => None,
                };

            let mut keepalive = tokio::time::interval(Duration::from_secs(15));
            keepalive.tick().await;
            let stream = futures_util::stream::unfold(
                (
                    rx,
                    cancel_guard,
                    source_request_id,
                    completed,
                    keepalive,
                    first_message,
                ),
                |(
                    mut rx,
                    cancel_guard,
                    source_request_id,
                    completed,
                    mut keepalive,
                    mut first_message,
                )| async move {
                    let message = if let Some(message) = first_message.take() {
                        message
                    } else {
                        let next = tokio::select! {
                            _ = keepalive.tick() => None,
                            message = rx.recv() => Some(message),
                        };
                        match next {
                            None => {
                                return Some((
                                    Ok::<Bytes, std::io::Error>(Bytes::from(":\n\n")),
                                    (
                                        rx,
                                        cancel_guard,
                                        source_request_id,
                                        completed,
                                        keepalive,
                                        first_message,
                                    ),
                                ));
                            }
                            Some(Some(message)) => message,
                            Some(None) => return None,
                        }
                    };
                    if message.get("id") == Some(&source_request_id) {
                        completed.store(true, Ordering::Release);
                    }
                    let data = match serde_json::to_string(&message) {
                        Ok(data) => data,
                        Err(error) => {
                            return Some((
                                Err(std::io::Error::other(error.to_string())),
                                (
                                    rx,
                                    cancel_guard,
                                    source_request_id,
                                    completed,
                                    keepalive,
                                    first_message,
                                ),
                            ));
                        }
                    };
                    Some((
                        Ok::<Bytes, std::io::Error>(Bytes::from(format!("data: {data}\n\n"))),
                        (
                            rx,
                            cancel_guard,
                            source_request_id,
                            completed,
                            keepalive,
                            first_message,
                        ),
                    ))
                },
            );

            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "text/event-stream")
                .header("Cache-Control", "no-cache")
                .header("X-Accel-Buffering", "no")
                .body(Body::from_stream(stream))
                .unwrap()
                .into_response());
        }

        let response_msg = tokio::time::timeout(self.request_timeout, async {
            loop {
                let message = rx
                    .recv()
                    .await
                    .ok_or_else(|| output.dropped_request_error(&self.command))?;
                if message.get("id") == Some(&source_request_id) {
                    return Ok::<Value, anyhow::Error>(message);
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("no response within {}s", self.request_timeout.as_secs()))??;
        completed.store(true, Ordering::Release);
        drop(cancel_guard);

        let response_body =
            serde_json::to_vec(&response_msg).context("failed to serialize response")?;

        Ok(Response::builder()
            .status(streamable_http_status(&msg, &response_msg))
            .header("Content-Type", "application/json")
            .body(Body::from(response_body))
            .unwrap()
            .into_response())
    }
}

fn streamable_http_status(request: &Value, response: &Value) -> StatusCode {
    let protocol_version = request
        .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if protocol_version < MODERN_PROTOCOL_VERSION {
        return StatusCode::OK;
    }

    let error_code = response.pointer("/error/code").and_then(Value::as_i64);
    if error_code.is_some_and(|code| (-32099..=-32020).contains(&code)) {
        return StatusCode::BAD_REQUEST;
    }
    if error_code == Some(-32601) {
        if request.get("method").and_then(Value::as_str) == Some("server/discover") {
            // A legacy backend's unknown-method error is the modern-probe fallback signal.
            return StatusCode::BAD_REQUEST;
        }
        return StatusCode::NOT_FOUND;
    }

    StatusCode::OK
}

impl Drop for StdioUpstream {
    fn drop(&mut self) {
        // Best-effort process cleanup
        if let Some(process) = Arc::get_mut(&mut self.process) {
            if let Some(mut managed) = process.get_mut().take() {
                let _ = managed.child.start_kill();
            }
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let process = self.process.clone();
            runtime.spawn(async move {
                if let Some(mut managed) = process.lock().await.take() {
                    let _ = managed.child.start_kill();
                }
            });
        }
    }
}

impl StdioUpstream {
    /// Send a JSON-RPC message and wait for the response.
    pub async fn send_jsonrpc(&self, msg: &Value) -> Result<Value> {
        self.send_jsonrpc_with_timeout(msg, Duration::from_secs(30))
            .await
    }

    async fn send_jsonrpc_with_timeout(
        &self,
        msg: &Value,
        timeout: Duration,
    ) -> Result<Value> {
        self.ensure_process().await?;

        let source_request_id = msg
            .get("id")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("JSON-RPC message must have an id"))?;
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let cancellable = !matches!(method, "initialize" | "server/discover");
        let method = method.to_string();
        let upstream_request_id = self.next_request_id();
        let source_progress_token = msg.pointer("/params/_meta/progressToken").cloned();
        let mut outgoing = msg.clone();
        outgoing["id"] = upstream_request_id.clone();
        if source_progress_token.is_some() {
            outgoing["params"]["_meta"]["progressToken"] = upstream_request_id.clone();
        }

        let mut proc_guard = self.process.lock().await;
        let managed = proc_guard
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("stdio process not available"))?;

        let output = managed.output.clone();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let request = PendingRequest {
            sender: tx,
            source_id: source_request_id.clone(),
            progress_token: source_progress_token
                .as_ref()
                .map(|_| upstream_request_id.clone()),
            source_progress_token,
        };
        if !managed.register(upstream_request_id.clone(), request).await {
            return Err(output.dropped_request_error(&self.command));
        }

        managed.write_message(&outgoing).await?;

        drop(proc_guard);

        let response_result = tokio::time::timeout(timeout, async {
            loop {
                let response = rx
                    .recv()
                    .await
                    .ok_or_else(|| output.dropped_request_error(&self.command))?;
                if response.get("id") == Some(&source_request_id) {
                    return Ok::<Value, anyhow::Error>(response);
                }
            }
        })
        .await;

        let response = match response_result {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                let mut proc_guard = self.process.lock().await;
                if let Some(managed) = proc_guard.as_mut() {
                    let _ = managed.pending.write().await.remove(&upstream_request_id);
                    if cancellable {
                        let cancel = serde_json::json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": { "requestId": upstream_request_id }
                        });
                        let _ = managed.write_message(&cancel).await;
                    }
                }
                anyhow::bail!("no response to '{method}' within {}s", timeout.as_secs())
            }
        };

        Ok(response)
    }

    /// Fetch tools using modern discovery, with a legacy initialize fallback for older servers.
    pub async fn fetch_tools(&self) -> Result<Vec<Value>> {
        // Keep cache discovery isolated: a legacy initialize handshake must not consume the
        // long-lived stdio process used to forward client requests.
        let discovery_process = StdioUpstream::new(
            self.upstream_name.clone(),
            self.command.clone(),
            self.args.clone(),
            self.env.clone(),
            self.credential_env.clone(),
            self.log_mcp_traffic,
            self.request_timeout,
        );
        discovery_process.fetch_tools_on_process().await
    }

    async fn fetch_tools_on_process(&self) -> Result<Vec<Value>> {
        let discover = modern_request(
            "server/discover",
            serde_json::json!("discover-1000000"),
            MODERN_PROTOCOL_VERSION,
        );
        if self.log_mcp_traffic {
            let payload = serde_json::to_vec(&discover)
                .context("failed to serialize server/discover request")?;
            mcp_logging::log_request(&self.upstream_name, "stdio", &payload);
        }
        let discovery = match self
            .send_jsonrpc_with_timeout(&discover, Duration::from_secs(3))
            .await
        {
            Ok(response) => Some(response),
            Err(error) => {
                warn!(upstream = %self.upstream_name, error = %format!("{error:#}"), "modern MCP discovery failed; trying legacy initialization");
                None
            }
        };

        if let Some(response) = discovery.as_ref() {
            let versions = supported_versions(response);
            if response.get("error").is_some()
                && response.pointer("/error/code").and_then(Value::as_i64) == Some(-32022)
            {
                if versions.iter().any(|v| v == MODERN_PROTOCOL_VERSION) {
                    return self.fetch_modern_tools(MODERN_PROTOCOL_VERSION).await;
                }
                if let Some(version) = latest_legacy_version(versions.iter().map(String::as_str)) {
                    return self.fetch_legacy_tools(version).await;
                }
                anyhow::bail!(
                    "upstream does not support MCP protocol version {}; supported versions: {}",
                    MODERN_PROTOCOL_VERSION,
                    versions.join(", ")
                );
            }

            if response.get("error").is_none() {
                if response
                    .pointer("/result/supportedVersions")
                    .and_then(Value::as_array)
                    .is_some()
                {
                    if versions.iter().any(|v| v == MODERN_PROTOCOL_VERSION) {
                        if response.pointer("/result/capabilities/tools").is_some() {
                            return self.fetch_modern_tools(MODERN_PROTOCOL_VERSION).await;
                        }
                        return Ok(Vec::new());
                    }
                    if let Some(version) =
                        latest_legacy_version(versions.iter().map(String::as_str))
                    {
                        return self.fetch_legacy_tools(version).await;
                    }
                    anyhow::bail!(
                        "MCP discovery returned no protocol version compatible with this proxy"
                    );
                }
            }
        }

        self.fetch_legacy_tools(LATEST_LEGACY_PROTOCOL_VERSION)
            .await
    }

    async fn fetch_modern_tools(&self, version: &str) -> Result<Vec<Value>> {
        let tools_request =
            modern_request("tools/list", serde_json::json!("tools-1000002"), version);
        self.fetch_tool_pages(tools_request).await
    }

    /// Send a tools/list request and follow its cursors until the list is complete.
    async fn fetch_tool_pages(&self, mut request: Value) -> Result<Vec<Value>> {
        let mut tools = Vec::new();
        for _ in 0..MAX_TOOL_PAGES {
            if self.log_mcp_traffic {
                let payload = serde_json::to_vec(&request)
                    .context("failed to serialize tools/list request")?;
                mcp_logging::log_request(&self.upstream_name, "stdio", &payload);
            }
            let response = self.send_jsonrpc(&request).await?;
            if let Some(error) = response.get("error") {
                anyhow::bail!("tools/list failed: {error}");
            }
            match append_tool_page(&mut tools, &response) {
                Some(cursor) => request["params"]["cursor"] = cursor,
                None => return Ok(tools),
            }
        }
        anyhow::bail!("tools/list did not finish after {MAX_TOOL_PAGES} pages")
    }

    async fn fetch_legacy_tools(&self, version: &str) -> Result<Vec<Value>> {
        let init_msg = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 1000001,
            "params": {
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {
                    "name": "mcp-auth-proxy",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });

        if self.log_mcp_traffic {
            let payload =
                serde_json::to_vec(&init_msg).context("failed to serialize initialize request")?;
            mcp_logging::log_request(&self.upstream_name, "stdio", &payload);
        }

        let init_resp = self.send_jsonrpc(&init_msg).await?;
        if init_resp.get("error").is_some() {
            anyhow::bail!("initialize failed: {}", init_resp.get("error").unwrap());
        }

        // Step 2: notifications/initialized (no id → notification)
        // We must send this directly since send_jsonrpc expects an id.
        self.ensure_process().await?;
        {
            let mut proc_guard = self.process.lock().await;
            let managed = proc_guard
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("stdio process not available"))?;

            let notif = serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            });
            if self.log_mcp_traffic {
                let payload = serde_json::to_vec(&notif)
                    .context("failed to serialize initialized notification")?;
                mcp_logging::log_request(&self.upstream_name, "stdio", &payload);
            }
            managed.write_message(&notif).await?;
        }

        if self.log_mcp_traffic {
            mcp_logging::log_notification_ack(&self.upstream_name, "stdio");
        }

        // Step 3: tools/list
        let tools_msg = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "tools/list",
            "id": 1000002,
            "params": {}
        });
        self.fetch_tool_pages(tools_msg).await
    }
}
