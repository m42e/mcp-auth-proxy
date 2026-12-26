use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use tracing::info;

/// What the proxy knows about one upstream: its tools and whether it works.
#[derive(Default)]
pub struct UpstreamStatus {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// `None` until the tools have been listed once.
    tools: Option<Vec<Value>>,
    checks_running: usize,
    last_checked: Option<DateTime<Utc>>,
    last_error: Option<StatusError>,
}

#[derive(Clone, Serialize)]
pub struct StatusError {
    pub message: String,
    pub at: DateTime<Utc>,
    /// The error came from a client request, not from listing tools.
    from_request: bool,
}

#[derive(Serialize)]
pub struct StatusSnapshot {
    /// "ok", "error", "checking" or "unknown"
    pub state: &'static str,
    pub tools: Option<Vec<Value>>,
    pub last_checked: Option<DateTime<Utc>>,
    pub last_error: Option<StatusError>,
}

impl UpstreamStatus {
    /// Mark a check as running until the returned guard is dropped.
    pub fn start_check(&self) -> CheckGuard<'_> {
        self.inner.lock().unwrap().checks_running += 1;
        CheckGuard(self)
    }

    pub fn check_succeeded(&self, name: &str, tools: Vec<Value>) {
        info!(upstream = %name, count = tools.len(), "cached tools");
        let mut inner = self.inner.lock().unwrap();
        inner.tools = Some(tools);
        inner.last_checked = Some(Utc::now());
        inner.last_error = None;
    }

    /// Add tools from a partial listing, replacing those with the same name.
    pub fn merge_tools(&self, page: Vec<Value>) {
        let mut inner = self.inner.lock().unwrap();
        let tools = inner.tools.get_or_insert_with(Vec::new);
        for tool in page {
            match tools.iter_mut().find(|known| known["name"] == tool["name"]) {
                Some(known) => *known = tool,
                None => tools.push(tool),
            }
        }
    }

    pub fn check_failed(&self, message: String) {
        let mut inner = self.inner.lock().unwrap();
        inner.last_checked = Some(Utc::now());
        inner.last_error = Some(StatusError {
            message,
            at: Utc::now(),
            from_request: false,
        });
    }

    pub fn request_failed(&self, message: String) {
        self.inner.lock().unwrap().last_error = Some(StatusError {
            message,
            at: Utc::now(),
            from_request: true,
        });
    }

    /// A client request worked, so an error from an earlier request is out of date.
    pub fn request_succeeded(&self) {
        let mut inner = self.inner.lock().unwrap();
        if inner.last_error.as_ref().is_some_and(|e| e.from_request) {
            inner.last_error = None;
        }
    }

    pub fn tools(&self) -> Option<Vec<Value>> {
        self.inner.lock().unwrap().tools.clone()
    }

    pub fn snapshot(&self) -> StatusSnapshot {
        let inner = self.inner.lock().unwrap();
        StatusSnapshot {
            state: if inner.checks_running > 0 {
                "checking"
            } else if inner.last_error.is_some() {
                "error"
            } else if inner.tools.is_some() {
                "ok"
            } else {
                "unknown"
            },
            tools: inner.tools.clone(),
            last_checked: inner.last_checked,
            last_error: inner.last_error.clone(),
        }
    }
}

pub struct CheckGuard<'a>(&'a UpstreamStatus);

impl Drop for CheckGuard<'_> {
    fn drop(&mut self) {
        self.0.inner.lock().unwrap().checks_running -= 1;
    }
}
