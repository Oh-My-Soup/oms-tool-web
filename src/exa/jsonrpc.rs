//! `JSON-RPC 2.0` and `SSE` (`text/event-stream`) response decoding and bounded schema
//! sanitization helpers for [`crate::exa::mcp::ExaMcpClient`].

use serde_json::{Map, Value};

use crate::exa::error::{ExaError, sanitize_and_scrub_bounded};

/// Hard cap on `SSE` events scanned in one `MCP` response (`CS-37`).
pub const MAX_SSE_EVENTS: usize = 1_024;

pub(super) fn parse_json_rpc_body(body: &[u8], expected_id: &str) -> Result<Value, ExaError> {
    let payload: Value = serde_json::from_slice(body)
        .map_err(|err| ExaError::malformed_response(format!("invalid JSON-RPC body: {err}")))?;
    let mut saw_unmatched = false;
    match select_json_rpc_response(&payload, expected_id, &mut saw_unmatched)? {
        Some(matched) => Ok(matched),
        None if saw_unmatched => Err(ExaError::malformed_response(
            "MCP response ID did not match request ID",
        )),
        None => Err(ExaError::malformed_response(
            "MCP response did not include a result or error",
        )),
    }
}

pub(super) fn parse_sse_json_rpc_response(
    body: &[u8],
    expected_id: &str,
) -> Result<Value, ExaError> {
    let text = std::str::from_utf8(body)
        .map_err(|err| ExaError::malformed_response(format!("MCP SSE body is not UTF-8: {err}")))?;
    let mut saw_unmatched = false;
    let mut events_seen: usize = 0;
    let mut current_data = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !current_data.is_empty() {
                events_seen = events_seen
                    .checked_add(1)
                    .ok_or_else(|| ExaError::capacity_exceeded("SSE event counter overflow"))?;
                if events_seen > MAX_SSE_EVENTS {
                    return Err(ExaError::capacity_exceeded(format!(
                        "MCP SSE stream exceeded {MAX_SSE_EVENTS} events"
                    )));
                }
                let joined = current_data.join("\n");
                current_data.clear();
                let trimmed = joined.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed == "[DONE]" {
                    break;
                }
                let payload: Value = serde_json::from_str(trimmed).map_err(|err| {
                    ExaError::malformed_response(format!("invalid JSON in MCP SSE event: {err}"))
                })?;
                if let Some(matched) =
                    select_json_rpc_response(&payload, expected_id, &mut saw_unmatched)?
                {
                    return Ok(matched);
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            current_data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }

    if !current_data.is_empty() {
        events_seen = events_seen
            .checked_add(1)
            .ok_or_else(|| ExaError::capacity_exceeded("SSE event counter overflow"))?;
        if events_seen > MAX_SSE_EVENTS {
            return Err(ExaError::capacity_exceeded(format!(
                "MCP SSE stream exceeded {MAX_SSE_EVENTS} events"
            )));
        }
        let joined = current_data.join("\n");
        let trimmed = joined.trim();
        if !trimmed.is_empty() && trimmed != "[DONE]" {
            let payload: Value = serde_json::from_str(trimmed).map_err(|err| {
                ExaError::malformed_response(format!("invalid JSON in MCP SSE event: {err}"))
            })?;
            if let Some(matched) =
                select_json_rpc_response(&payload, expected_id, &mut saw_unmatched)?
            {
                return Ok(matched);
            }
        }
    }

    if saw_unmatched {
        Err(ExaError::malformed_response(
            "MCP response ID did not match request ID",
        ))
    } else {
        Err(ExaError::malformed_response(
            "MCP SSE response did not include a result or error",
        ))
    }
}

pub(super) fn extract_mcp_error_text(result: &Value) -> String {
    if let Some(content) = result.get("content").and_then(Value::as_array) {
        let mut parts = Vec::new();
        for entry in content {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let is_text = obj
                .get("type")
                .and_then(Value::as_str)
                .is_none_or(|kind| kind == "text");
            if !is_text {
                continue;
            }
            if let Some(text) = obj.get("text").and_then(Value::as_str) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    parts.push(trimmed);
                }
            }
        }
        if !parts.is_empty() {
            return parts.join("\n");
        }
    }
    if let Some(msg) = result
        .get("message")
        .or_else(|| result.get("error"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        return msg.to_owned();
    }
    "MCP tool reported isError=true".to_owned()
}

pub(super) fn sanitize_schema_value(
    value: &Value,
    depth: usize,
    budget: &mut usize,
) -> Option<Value> {
    if depth >= 16 || *budget == 0 {
        return None;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Some(value.clone()),
        Value::String(raw) => {
            let cap = (*budget).min(1_024);
            let (clean, _) = sanitize_and_scrub_bounded(raw, cap);
            *budget = budget.saturating_sub(clean.len());
            Some(Value::String(clean))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len().min(64));
            for entry in items.iter().take(64) {
                if let Some(clean) = sanitize_schema_value(entry, depth.saturating_add(1), budget) {
                    out.push(clean);
                }
            }
            Some(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len().min(64));
            for (key, val) in map.iter().take(64) {
                let cap = (*budget).min(128);
                let (clean_key, _) = sanitize_and_scrub_bounded(key, cap);
                *budget = budget.saturating_sub(clean_key.len());
                if clean_key.is_empty() {
                    continue;
                }
                if let Some(clean_val) = sanitize_schema_value(val, depth.saturating_add(1), budget)
                {
                    out.insert(clean_key, clean_val);
                }
            }
            Some(Value::Object(out))
        }
    }
}

fn select_json_rpc_response(
    payload: &Value,
    expected_id: &str,
    saw_unmatched: &mut bool,
) -> Result<Option<Value>, ExaError> {
    if let Some(batch) = payload.as_array() {
        if batch.len() > MAX_SSE_EVENTS {
            return Err(ExaError::capacity_exceeded(format!(
                "JSON-RPC batch exceeded {MAX_SSE_EVENTS} messages"
            )));
        }
        for message in batch {
            if let Some(matched) = decode_single_json_rpc(message, expected_id, saw_unmatched)? {
                return Ok(Some(matched));
            }
        }
        return Ok(None);
    }
    decode_single_json_rpc(payload, expected_id, saw_unmatched)
}

fn decode_single_json_rpc(
    message: &Value,
    expected_id: &str,
    saw_unmatched: &mut bool,
) -> Result<Option<Value>, ExaError> {
    let Some(obj) = message.as_object() else {
        return Err(ExaError::malformed_response(
            "JSON-RPC message must be a JSON object",
        ));
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(ExaError::malformed_response(
            "JSON-RPC message must declare `jsonrpc: \"2.0\"`",
        ));
    }

    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");

    if let Some(method_val) = obj.get("method") {
        if !method_val.is_string() || has_result || has_error {
            return Err(ExaError::malformed_response(
                "malformed JSON-RPC notification or request",
            ));
        }
        return Ok(None);
    }

    if has_result == has_error {
        return Err(ExaError::malformed_response(
            "JSON-RPC response must contain exactly one of `result` or `error`",
        ));
    }

    let Some(id_val) = obj.get("id") else {
        return Err(ExaError::malformed_response(
            "JSON-RPC response is missing `id`",
        ));
    };
    let matches_id = match id_val {
        Value::String(id_str) => id_str == expected_id,
        Value::Number(num) => num.to_string() == expected_id,
        _ => {
            return Err(ExaError::malformed_response(
                "JSON-RPC response `id` must be string or number",
            ));
        }
    };
    if !matches_id {
        *saw_unmatched = true;
        return Ok(None);
    }

    if let Some(err_val) = obj.get("error") {
        let Some(err_obj) = err_val.as_object() else {
            return Err(ExaError::malformed_response(
                "JSON-RPC `error` field must be an object",
            ));
        };
        let Some(code) = err_obj.get("code").and_then(Value::as_i64) else {
            return Err(ExaError::malformed_response(
                "JSON-RPC `error.code` must be an integer",
            ));
        };
        let Some(message) = err_obj.get("message").and_then(Value::as_str) else {
            return Err(ExaError::malformed_response(
                "JSON-RPC `error.message` must be a string",
            ));
        };
        return Err(ExaError::json_rpc(code, message));
    }

    Ok(obj.get("result").cloned())
}
