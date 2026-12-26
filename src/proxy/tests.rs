//! End-to-end tests: a real proxy in front of a mock upstream, both on loopback ports.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json, Router,
};
use serde_json::{json, Value};

use super::{build_router, spawn_refresh, AllowedHosts, AppState, UpstreamState};
use crate::config::Config;
use crate::credential::CredentialProvider;
use crate::settings::{McpServerStore, ProfileStore};
use crate::storage::encrypted_file::EncryptedFileStorage;
use crate::test_util::temp_dir;

/// Resolves references from a map that tests can change.
#[derive(Default)]
struct Secrets(StdMutex<HashMap<String, String>>);

impl Secrets {
    fn set(&self, reference: &str, value: &str) {
        let mut secrets = self.0.lock().unwrap();
        secrets.insert(reference.to_string(), value.to_string());
    }
}

#[async_trait]
impl CredentialProvider for Secrets {
    async fn resolve(&self, reference: &str) -> anyhow::Result<String> {
        let secrets = self.0.lock().unwrap();
        let secret = secrets.get(reference).cloned();
        secret.ok_or_else(|| anyhow::anyhow!("no secret '{reference}'"))
    }
}

type Seen = Arc<StdMutex<Vec<(Uri, HeaderMap, Value)>>>;

/// An MCP server that accepts the key "good" and lists three tools on two pages.
async fn mock_upstream() -> (String, Seen) {
    let seen = Seen::default();
    let log = seen.clone();
    let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap, body: Bytes| async move {
        let message: Value = serde_json::from_slice(&body).unwrap_or_default();
        log.lock().unwrap().push((uri.clone(), headers.clone(), message.clone()));
        if headers.get("authorization").is_none_or(|v| v != "good") {
            let challenge = [("www-authenticate", "Bearer realm=\"x\"")];
            return (StatusCode::UNAUTHORIZED, challenge, "bad key").into_response();
        }
        mock_reply(uri.path(), &message)
    });
    (serve(app).await, seen)
}

fn mock_reply(path: &str, message: &Value) -> Response {
    let result = |result: Value| json!({ "jsonrpc": "2.0", "id": message["id"], "result": result });
    let reply = match message["method"].as_str() {
        Some("server/discover") => {
            json!({ "jsonrpc": "2.0", "id": message["id"], "error": { "code": -32601, "message": "?" } })
        }
        Some("tools/list") if message["params"]["cursor"] == "p2" => {
            result(json!({ "tools": [{ "name": "third" }] }))
        }
        Some("tools/list") => {
            result(json!({ "tools": [{ "name": "safe" }, { "name": "danger" }], "nextCursor": "p2" }))
        }
        _ => result(json!({ "protocolVersion": "2025-11-25" })),
    };
    match path {
        "/sse" => {
            let event = format!("event: message\ndata: {reply}\n\n");
            ([("content-type", "text/event-stream")], event).into_response()
        }
        "/html" => ([("content-type", "text/html")], "<p>hi</p>").into_response(),
        _ => Json(reply).into_response(),
    }
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

struct Proxy {
    url: String,
    secrets: Arc<Secrets>,
    client: reqwest::Client,
}

impl Proxy {
    /// Start a proxy for `[[upstream]]` sections; "op://good" resolves to the accepted key.
    async fn start(upstreams: &str) -> Self {
        let text = format!("[server]\n{upstreams}\n[credential_provider]\ntype = \"onepassword\"");
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();

        let dir = temp_dir();
        let secrets = Arc::new(Secrets::default());
        secrets.set("op://good", "good");
        let storage = Arc::new(EncryptedFileStorage::new(dir.join("tokens.enc")).unwrap());
        let upstreams: HashMap<_, _> = config
            .upstreams
            .iter()
            .map(|c| UpstreamState::from_config(c, secrets.clone(), storage.clone()).unwrap())
            .map(|upstream| (upstream.name.clone(), Arc::new(upstream)))
            .collect();
        upstreams.values().cloned().for_each(spawn_refresh);
        let state = AppState {
            upstreams: upstreams.into(),
            profile_store: ProfileStore::load(dir.join("data/profiles.json")).unwrap(),
            mcp_server_store: McpServerStore::load(dir.join("data/servers.json")).unwrap(),
            credential_provider: secrets.clone(),
            token_storage: storage,
            settings_lock: Default::default(),
        };
        let router = build_router(Arc::new(state), AllowedHosts::new("127.0.0.1", &[]));
        Self {
            url: serve(router).await,
            secrets,
            client: reqwest::Client::new(),
        }
    }

    async fn send(&self, method: &str, path: &str, body: Value) -> (u16, String) {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let request = self.client.request(method, format!("{}{path}", self.url));
        let response = request.json(&body).send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let (status, text) = self.send("POST", path, body).await;
        let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, json)
    }

    /// The status of an upstream once its background check is done.
    async fn status(&self, name: &str) -> Value {
        for _ in 0..200 {
            let response = self.client.get(format!("{}/settings/status", self.url)).send();
            let all: Vec<Value> = response.await.unwrap().json().await.unwrap();
            match all.into_iter().find(|status| status["name"] == name) {
                Some(status) if matches!(status["state"].as_str(), Some("ok" | "error")) => {
                    return status
                }
                Some(_) => tokio::time::sleep(Duration::from_millis(25)).await,
                None => return Value::Null,
            }
        }
        panic!("check of '{name}' did not finish");
    }
}

fn http_upstream(name: &str, url: &str, credential_ref: &str) -> String {
    format!(
        "[[upstream]]\nname = \"{name}\"\npath_prefix = \"/{name}\"\nurl = \"{url}\"\n\
         [upstream.auth]\nmethod = \"static\"\ncredential_ref = \"{credential_ref}\"\n"
    )
}

fn request(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params })
}

fn tool_names(tools: &Value) -> Vec<&str> {
    let tools = tools.as_array().unwrap();
    tools.iter().map(|t| t["name"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn forwards_to_the_exact_url_with_only_the_injected_credential() {
    let (url, seen) = mock_upstream().await;
    let proxy = Proxy::start(&http_upstream("up", &format!("{url}/mcp"), "op://good")).await;
    proxy.status("up").await;
    seen.lock().unwrap().clear();

    for path in ["/up", "/up/", "/up/sub?a=1"] {
        let response = proxy
            .client
            .post(format!("{}{path}", proxy.url))
            .header("authorization", "client-secret")
            .header("cookie", "session=1")
            .header("accept-encoding", "gzip")
            .json(&request("x", json!({})))
            .send();
        assert_eq!(response.await.unwrap().status(), 200);
    }

    let seen = seen.lock().unwrap();
    let uris: Vec<_> = seen.iter().map(|(uri, ..)| uri.to_string()).collect();
    assert_eq!(uris, ["/mcp", "/mcp", "/mcp/sub?a=1"]);
    for (_, headers, _) in seen.iter() {
        let auth: Vec<_> = headers.get_all("authorization").iter().collect();
        assert_eq!(auth, ["good"]);
        assert!(!headers.contains_key("cookie"));
        assert!(!headers.contains_key("accept-encoding"));
    }
}

#[tokio::test]
async fn status_lists_all_tool_pages_and_failing_upstreams() {
    let (url, _) = mock_upstream().await;
    let config = http_upstream("up", &url, "op://good")
        + &http_upstream("sse", &format!("{url}/sse"), "op://good")
        + &http_upstream("down", "http://127.0.0.1:1/mcp?key=hidden", "op://good")
        + &http_upstream("nosecret", &url, "op://missing");
    let proxy = Proxy::start(&config).await;

    for name in ["up", "sse"] {
        let status = proxy.status(name).await;
        assert_eq!(tool_names(&status["tools"]), ["safe", "danger", "third"], "{status}");
    }
    let down = proxy.status("down").await;
    let message = down["last_error"]["message"].as_str().unwrap();
    assert!(message.contains("could not connect"), "{message}");
    assert!(message.to_lowercase().contains("refused") || cfg!(windows), "{message}");
    let message = proxy.status("nosecret").await["last_error"]["message"].to_string();
    assert!(message.contains("no secret 'op://missing'"), "{message}");
}

#[tokio::test]
async fn proxy_errors_are_jsonrpc_with_the_cause() {
    let config = http_upstream("down", "http://127.0.0.1:1/mcp?key=hidden", "op://good");
    let proxy = Proxy::start(&config).await;

    let (status, body) = proxy.post("/down", request("x", json!({}))).await;
    assert_eq!(status, 502);
    assert_eq!(body["id"], 7);
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("'down' (http://127.0.0.1:1/mcp)"), "{message}");
    assert!(message.contains("could not connect"), "{message}");
    assert!(message.contains("/settings"), "{message}");
    assert!(!message.contains("hidden"), "{message}");

    let (status, body) = proxy.post("/nope", json!({})).await;
    assert_eq!(status, 404);
    assert!(body.as_str().unwrap().contains("available: /down"), "{body}");
}

#[tokio::test]
async fn renews_a_rejected_credential_and_retries() {
    let (url, seen) = mock_upstream().await;
    let proxy = Proxy::start(&http_upstream("up", &url, "op://key")).await;
    proxy.secrets.set("op://key", "old");

    // Rejected for good: an error of the proxy, without a challenge that would make the client
    // start its own login.
    proxy.status("up").await;
    let response = proxy
        .client
        .post(format!("{}/up", proxy.url))
        .json(&request("x", json!({})))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    assert!(!response.headers().contains_key("www-authenticate"));
    let text = response.text().await.unwrap();
    assert!(text.contains("rejected the credential (HTTP 401): bad key"), "{text}");

    // Rotated: the first request already succeeds, although the old value is still cached.
    proxy.secrets.set("op://key", "good");
    seen.lock().unwrap().clear();
    assert_eq!(proxy.post("/up", request("x", json!({}))).await.0, 200);
    assert!(seen.lock().unwrap().len() <= 2);
}

#[tokio::test]
async fn checking_an_upstream_uses_a_rotated_credential() {
    let (url, _) = mock_upstream().await;
    let proxy = Proxy::start(&http_upstream("up", &url, "op://key")).await;
    proxy.secrets.set("op://key", "old");
    let refresh = "/settings/tools/up/refresh";
    let (status, text) = proxy.post(refresh, json!({})).await;
    assert_eq!(status, 502, "{text}");
    proxy.secrets.set("op://key", "good");
    assert_eq!(proxy.post(refresh, json!({})).await.0, 200);
    assert_eq!(proxy.status("up").await["state"], "ok");
}

#[tokio::test]
async fn profiles_cannot_be_bypassed() {
    let (url, seen) = mock_upstream().await;
    let config = http_upstream("up", &url, "op://good")
        + &http_upstream("sse", &format!("{url}/sse"), "op://good")
        + &http_upstream("html", &format!("{url}/html"), "op://good");
    let proxy = Proxy::start(&config).await;
    for name in ["up", "sse", "html"] {
        proxy.status(name).await;
    }
    let profile = json!({ "name": "ro", "allowed_tools": { "up": ["safe"], "sse": ["safe"] } });
    assert_eq!(proxy.post("/settings/profiles", profile).await.0, 201);
    seen.lock().unwrap().clear();

    let safe = request("tools/call", json!({ "name": "safe" }));
    let danger = request("tools/call", json!({ "name": "danger" }));
    for body in [danger.clone(), request("tools/call", json!({}))] {
        let (_, answer) = proxy.post("/ro/up", body).await;
        assert_eq!(answer["error"]["code"], -32601, "{answer}");
    }
    let (_, answer) = proxy.post("/ro/up", json!([safe, danger])).await;
    assert_eq!(answer.as_array().unwrap().len(), 2);
    assert_eq!(answer[0]["error"]["code"], -32601);
    // Not listed in the profile at all
    let (_, answer) = proxy.post("/ro/html", safe.clone()).await;
    assert_eq!(answer["error"]["code"], -32601);
    let send_raw = |body: &'static str| {
        let request = proxy.client.post(format!("{}/ro/up", proxy.url)).body(body);
        async move { request.send().await.unwrap() }
    };
    assert_eq!(send_raw("{oops").await.status(), 400);
    assert!(seen.lock().unwrap().is_empty(), "nothing may reach the upstream");

    // The upstream must get the same reading of duplicate keys as the check.
    send_raw(r#"{"id":1,"method":"tools/call","params":{"name":"danger"},"method":"ping"}"#).await;
    assert_eq!(seen.lock().unwrap().pop().unwrap().2["method"], "ping");

    assert_eq!(proxy.post("/ro/up", safe).await.0, 200);
    let list = request("tools/list", json!({}));
    let (_, answer) = proxy.post("/ro/up", list.clone()).await;
    assert_eq!(tool_names(&answer["result"]["tools"]), ["safe"]);
    let (_, answer) = proxy.post("/ro/sse", list.clone()).await;
    let answer = answer.as_str().unwrap();
    assert!(answer.contains("safe") && !answer.contains("danger"), "{answer}");
    assert!(answer.starts_with("event: message\ndata: "), "{answer}");
    // A list that cannot be filtered is not passed on
    let (status, answer) = proxy.post("/ro/html", list.clone()).await;
    assert_eq!(status, 502, "{answer}");

    // Neither the filtered nor the partial list replaced what is known about the upstream
    let tools = proxy.status("up").await["tools"].clone();
    assert_eq!(tool_names(&tools), ["safe", "danger", "third"]);
}

#[tokio::test]
async fn web_pages_from_elsewhere_are_rejected() {
    let (url, _) = mock_upstream().await;
    let proxy = Proxy::start(&http_upstream("up", &url, "op://good")).await;
    let get = |path: &str, header: &'static str, value: &'static str| {
        let request = proxy.client.get(format!("{}{path}", proxy.url));
        async move { request.header(header, value).send().await.unwrap().status() }
    };
    assert_eq!(get("/settings/servers", "host", "evil.example").await, 403);
    assert_eq!(get("/up", "host", "evil.example").await, 403);
    assert_eq!(get("/up", "origin", "https://evil.example").await, 403);
    assert_eq!(get("/settings/servers", "origin", "http://localhost:3000").await, 403);
    assert_eq!(get("/settings/servers", "host", "localhost").await, 200);
}

#[tokio::test]
async fn servers_can_be_managed_without_side_effects() {
    let (url, _) = mock_upstream().await;
    let proxy = Proxy::start(&http_upstream("fixed", &url, "op://good")).await;
    let servers = "/settings/servers";
    let server = |name: &str, url: &str| json!({ "name": name, "url": url, "credential_ref": "op://good" });

    // Invalid or conflicting definitions
    assert_eq!(proxy.post(servers, server("a", "not a url")).await.0, 400);
    assert_eq!(proxy.post(servers, server("a/b", &url)).await.0, 400);
    assert_eq!(proxy.post(servers, server("settings", &url)).await.0, 400);
    assert_eq!(proxy.post(servers, server("fixed", &url)).await.0, 409);
    let profile = json!({ "name": "prof", "allowed_tools": {} });
    assert_eq!(proxy.post("/settings/profiles", profile.clone()).await.0, 201);
    assert_eq!(proxy.post("/settings/profiles", profile).await.0, 409);
    assert_eq!(proxy.post(servers, server("prof", &url)).await.0, 409);

    // The config file's servers are read-only, and PUT does not create
    let (status, text) = proxy.send("PUT", "/settings/servers/fixed", server("fixed", &url)).await;
    assert_eq!(status, 409);
    assert!(text.contains("config file"), "{text}");
    assert_eq!(proxy.send("DELETE", "/settings/servers/fixed", json!({})).await.0, 409);
    assert_eq!(proxy.send("PUT", "/settings/servers/new", server("new", &url)).await.0, 404);

    // Testing does not save
    let (status, body) = proxy.post("/settings/test-server", server("new", &url)).await;
    assert_eq!((status, body["tools"].as_array().unwrap().len()), (200, 3));
    let (status, body) = proxy.post("/settings/test-server", server("new", "http://127.0.0.1:1")).await;
    assert_eq!(status, 502, "{body}");
    assert!(proxy.status("new").await.is_null());

    // Editing in the UI, which does not know extra_headers, keeps them
    let mut with_extra = server("new", &url);
    with_extra["extra_headers"] = json!([{ "header": "X-Extra", "credential_ref": "op://good" }]);
    assert_eq!(proxy.post(servers, with_extra).await.0, 201);
    assert_eq!(proxy.status("new").await["state"], "ok");
    let (status, text) = proxy.send("PUT", "/settings/servers/new", server("new", &url)).await;
    assert_eq!(status, 200);
    assert!(text.contains("X-Extra"), "{text}");

    assert_eq!(proxy.send("DELETE", "/settings/servers/new", json!({})).await.0, 204);
    assert!(proxy.status("new").await.is_null());
    let (_, tools) = proxy.send("GET", "/settings/tools", json!({})).await;
    assert!(!tools.contains("\"new\""), "{tools}");
}

#[tokio::test]
async fn settings_stay_usable_during_a_slow_request() {
    let app = Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let url = serve(app).await;
    let proxy = Arc::new(Proxy::start(&http_upstream("slow", &url, "op://good")).await);
    let slow = proxy.clone();
    let slow = tokio::spawn(async move { slow.post("/slow", request("x", json!({}))).await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let server = json!({ "name": "a", "url": url, "credential_ref": "op://good" });
    let create = proxy.post("/settings/servers", server);
    let (status, _) = tokio::time::timeout(Duration::from_secs(5), create).await.unwrap();
    assert_eq!(status, 201);
    slow.abort();
}

#[tokio::test]
async fn gives_up_on_an_upstream_that_does_not_answer() {
    let app = Router::new().fallback(|| async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let config = http_upstream("slow", &serve(app).await, "op://good")
        .replace("path_prefix", "request_timeout_secs = 1\npath_prefix");
    let proxy = Proxy::start(&config).await;
    let (status, body) = proxy.post("/slow", request("x", json!({}))).await;
    assert_eq!(status, 502);
    assert!(body.to_string().contains("no response within 1s"), "{body}");
}

#[cfg(unix)]
mod stdio {
    use super::*;

    /// An MCP server in shell. Before answering "ask" it sends a request of its own under the
    /// same id, and checks that this request is answered.
    const CHILD: &str = r#"
while read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"server/discover"'*) echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32601,\"message\":\"?\"}}" ;;
    *'"method":"tools/list"'*) echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"t\"}]}}" ;;
    *'"method":"key"'*) echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":\"$API_KEY\"}" ;;
    *'"method":"ask"'*)
      echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"method\":\"ping\"}"
      read -r answer
      case "$answer" in *'"result":{}'*) echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":\"asked\"}" ;; esac ;;
    *'"method":"die"'*) echo "fatal: no licence" >&2; exit 3 ;;
    *'"method":"hang"'*) ;;
    *'"id"'*) echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{}}" ;;
  esac
done
"#;

    async fn start(auth: &str) -> Proxy {
        let script = temp_dir().join("child.sh");
        std::fs::write(&script, CHILD).unwrap();
        let config = format!(
            "[[upstream]]\nname = \"io\"\npath_prefix = \"/io\"\ntransport = \"stdio\"\n\
             request_timeout_secs = 1\ncommand = \"sh\"\nargs = [\"{}\"]\n\
             [upstream.auth]\nmethod = \"static\"\ncredential_ref = \"op://good\"\n{auth}\n",
            script.display()
        );
        Proxy::start(&config).await
    }

    #[tokio::test]
    async fn passes_the_credential_and_keeps_requests_apart() {
        let proxy = start("env_var = \"API_KEY\"\nprefix = \"Key\"").await;
        let status = proxy.status("io").await;
        assert_eq!(tool_names(&status["tools"]), ["t"], "{status}");
        assert!(status["warning"].is_null());

        let (_, answer) = proxy.post("/io", request("key", json!({}))).await;
        assert_eq!(answer["result"], "Key good");
        let (_, answer) = proxy.post("/io", request("ask", json!({}))).await;
        assert_eq!(answer, json!({ "jsonrpc": "2.0", "id": 7, "result": "asked" }));
    }

    #[tokio::test]
    async fn explains_what_went_wrong() {
        let proxy = start("").await;
        let status = proxy.status("io").await;
        assert!(status["warning"].as_str().unwrap().contains("env_var"), "{status}");

        let (status, answer) = proxy.post("/io", request("die", json!({}))).await;
        assert_eq!(status, 502);
        assert!(answer.to_string().contains("fatal: no licence"), "{answer}");
        // It is restarted for the next request
        assert_eq!(proxy.post("/io", request("x", json!({}))).await.0, 200);
        let (_, answer) = proxy.post("/io", request("hang", json!({}))).await;
        assert!(answer.to_string().contains("no response within 1s"), "{answer}");

        let get = proxy.client.get(format!("{}/io", proxy.url)).send().await.unwrap();
        assert_eq!(get.status(), 405);
        let post = proxy.client.post(format!("{}/io", proxy.url)).body("{oops");
        let post = post.send().await.unwrap();
        assert_eq!(post.status(), 400);
        assert_eq!(post.json::<Value>().await.unwrap()["error"]["code"], -32700);
    }

    #[tokio::test]
    async fn reports_a_command_that_does_not_exist() {
        let config = "[[upstream]]\nname = \"io\"\npath_prefix = \"/io\"\ntransport = \"stdio\"\n\
                      command = \"/no/such/command\"\n\
                      [upstream.auth]\nmethod = \"static\"\ncredential_ref = \"op://good\"\n";
        let status = Proxy::start(config).await.status("io").await;
        let message = status["last_error"]["message"].as_str().unwrap();
        assert!(message.contains("/no/such/command"), "{message}");
        assert!(message.contains("No such file"), "{message}");
    }
}
