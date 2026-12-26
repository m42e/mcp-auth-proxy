//! Rejects requests that a web page tricked a browser into sending.
//!
//! The proxy has no login of its own: whoever can talk to it can use every credential it holds.
//! Being bound to loopback keeps other machines out, but not web pages in a local browser. Two
//! checks do: `Host` must not be an unknown DNS name (DNS rebinding), and `Origin`, which
//! browsers attach to cross-site requests, must be local or explicitly allowed.

use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::{header, uri::Authority, HeaderMap, StatusCode};
use tracing::warn;

/// Host names accepted in addition to loopback names and IP addresses.
pub struct AllowedHosts(Vec<String>);

impl AllowedHosts {
    pub fn new(bind_host: &str, extra: &[String]) -> Self {
        Self(
            std::iter::once(bind_host)
                .chain(extra.iter().map(String::as_str))
                .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
        )
    }

    fn contains(&self, host: &str) -> bool {
        self.0.iter().any(|allowed| allowed == host)
    }

    fn check(&self, authority: Option<&str>, headers: &HeaderMap, path: &str) -> Result<(), String> {
        const HINT: &str = "add it to allowed_hosts in the [server] section of the config";

        let authority = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .or(authority)
            .ok_or("missing Host header")?;
        let host = host_of(authority).ok_or_else(|| format!("invalid Host '{authority}'"))?;
        // An IP address cannot be the result of DNS rebinding.
        if !is_loopback(&host) && ip_of(&host).is_none() && !self.contains(&host) {
            return Err(format!(
                "host name '{host}' is not allowed; if you use it on purpose, {HINT}"
            ));
        }

        let Some(origin) = headers.get(header::ORIGIN) else {
            return Ok(());
        };
        let origin = origin.to_str().unwrap_or("?");
        let origin_authority = origin.split_once("://").map(|(_, rest)| rest);
        if origin_authority.is_some_and(|origin| origin.eq_ignore_ascii_case(authority)) {
            return Ok(());
        }
        // Nothing but the settings page itself has a reason to call the settings API.
        if path == "/settings" || path.starts_with("/settings/") {
            return Err(format!("the settings API cannot be used from '{origin}'"));
        }
        match origin_authority.and_then(host_of) {
            Some(host) if is_loopback(&host) || self.contains(&host) => Ok(()),
            _ => Err(format!(
                "requests from web pages at '{origin}' are not allowed; if you want this, {HINT}"
            )),
        }
    }
}

fn host_of(authority: &str) -> Option<String> {
    let authority: Authority = authority.parse().ok()?;
    Some(authority.host().trim_end_matches('.').to_ascii_lowercase())
}

fn ip_of(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

pub fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || ip_of(host).is_some_and(|ip| ip.is_loopback())
}

pub async fn guard(
    State(allowed): State<Arc<AllowedHosts>>,
    request: Request,
    next: Next,
) -> Response {
    let authority = request.uri().authority().map(|a| a.as_str());
    match allowed.check(authority, request.headers(), request.uri().path()) {
        Ok(()) => next.run(request).await,
        Err(reason) => {
            warn!(path = %request.uri().path(), %reason, "rejected request");
            (StatusCode::FORBIDDEN, format!("mcp-auth-proxy: {reason}")).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(host: &str, origin: Option<&str>, path: &str) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, host.parse().unwrap());
        if let Some(origin) = origin {
            headers.insert(header::ORIGIN, origin.parse().unwrap());
        }
        AllowedHosts::new("127.0.0.1", &["Proxy.lan".to_string()])
            .check(None, &headers, path)
            .is_ok()
    }

    #[test]
    fn checks_host() {
        for host in ["127.0.0.1:3100", "localhost:3100", "[::1]:3100", "192.168.1.5:3100", "proxy.lan"] {
            assert!(check(host, None, "/x"), "{host}");
        }
        for host in ["evil.example:3100", "localhost.evil.example", "127.0.0.1.evil.example"] {
            assert!(!check(host, None, "/x"), "{host}");
        }
    }

    #[test]
    fn checks_origin() {
        let host = "127.0.0.1:3100";
        for origin in ["http://localhost:6274", "http://127.0.0.1:3100", "https://proxy.lan"] {
            assert!(check(host, Some(origin), "/x"), "{origin}");
        }
        for origin in ["https://evil.example", "http://6.6.6.6", "null", "http://localhost@evil.example"] {
            assert!(!check(host, Some(origin), "/x"), "{origin}");
        }
        // Rebinding: Host and Origin agree, but the name is unknown.
        assert!(!check("evil.example", Some("http://evil.example"), "/x"));
    }

    #[test]
    fn settings_only_accept_their_own_page() {
        let host = "127.0.0.1:3100";
        assert!(check(host, Some("http://127.0.0.1:3100"), "/settings/servers"));
        assert!(!check(host, Some("http://localhost:6274"), "/settings/servers"));
        assert!(check(host, Some("http://localhost:6274"), "/settings-server"));
    }
}
