use serde_json::Value;
use tracing::info;

const MAX_LOG_BYTES: usize = 16 * 1024;

pub fn log_request(upstream: &str, transport: &str, payload: &[u8]) {
    info!(
        upstream = %upstream,
        transport = %transport,
        direction = "request",
        payload = %format_payload(payload),
        "logged MCP traffic"
    );
}

pub fn log_response(upstream: &str, transport: &str, status: Option<u16>, payload: &[u8]) {
    info!(
        upstream = %upstream,
        transport = %transport,
        direction = "response",
        status,
        payload = %format_payload(payload),
        "logged MCP traffic"
    );
}

pub fn log_streaming_response(
    upstream: &str,
    transport: &str,
    status: u16,
    content_type: Option<&str>,
) {
    info!(
        upstream = %upstream,
        transport = %transport,
        direction = "response",
        status,
        content_type = content_type.unwrap_or("unknown"),
        payload = "<streaming response body not captured>",
        "logged MCP traffic"
    );
}

pub fn log_notification_ack(upstream: &str, transport: &str) {
    info!(
        upstream = %upstream,
        transport = %transport,
        direction = "response",
        payload = "<notification forwarded; no response expected>",
        "logged MCP traffic"
    );
}

fn format_payload(payload: &[u8]) -> String {
    if payload.is_empty() {
        return "<empty>".to_string();
    }

    let formatted = match serde_json::from_slice::<Value>(payload) {
        Ok(value) => serde_json::to_string_pretty(&value)
            .unwrap_or_else(|_| String::from_utf8_lossy(payload).into_owned()),
        Err(_) => String::from_utf8_lossy(payload).into_owned(),
    };

    truncate(formatted)
}

fn truncate(mut text: String) -> String {
    if text.len() <= MAX_LOG_BYTES {
        return text;
    }

    // String::truncate panics unless the cut lands on a character boundary.
    let mut end = MAX_LOG_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let omitted = text.len() - end;
    text.truncate(end);
    text.push_str(&format!("\n... <truncated {} bytes>", omitted));
    text
}

#[cfg(test)]
mod tests {
    use super::{truncate, MAX_LOG_BYTES};

    #[test]
    fn truncates_multibyte_text_at_any_offset() {
        for offset in 0..4 {
            let text = "a".repeat(offset) + &"€".repeat(MAX_LOG_BYTES);
            let truncated = truncate(text);
            assert!(truncated.contains("<truncated"));
        }
    }
}