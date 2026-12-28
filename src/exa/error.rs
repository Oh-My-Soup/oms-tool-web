//! Typed error definitions, secret scrubbing, and terminal sanitization helpers for `Exa`
//! `MCP` and `Websets` integrations (`CS-37`, `CS-54`, `CS-55`).

use std::io;

use oms_provider_support::REDACTED_CREDENTIAL;
use oms_sdk::{SdkError, sanitize_terminal_text};
use oms_wire::WireError;
use percent_encoding::percent_decode_str;
use serde::Serialize;
use thiserror::Error;
use url::Url;

use crate::error::{SsrfViolationKind, WebToolError};

/// Hard maximum diagnostic bytes preserved in scrubbed `Exa` error messages (`CS-37`, `CS-55`).
pub const MAX_ERROR_DIAGNOSTIC_BYTES: usize = 512;

/// Hard maximum raw upstream error bytes scanned before scrubbing and truncating (`CS-37`).
pub const MAX_ERROR_SCAN_BYTES: usize = 16 * 1024;

/// Token prefixes scrubbed across `Exa` responses and diagnostics, paired with minimum suffix
/// length so ordinary prose is never over-redacted.
const EXA_SECRET_PREFIXES: &[(&[u8], usize)] = &[
    (b"sk-", 1),
    (b"sk_live_", 4),
    (b"sk_test_", 4),
    (b"AIza", 1),
    (b"ya29.", 1),
    (b"eyJ", 16),
    (b"xai-", 16),
    (b"xoxb-", 4),
    (b"xoxp-", 4),
    (b"glpat-", 4),
    (b"tvly-", 1),
    (b"pplx-", 1),
    (b"fc-", 1),
    (b"jina_", 1),
    (b"BSA", 4),
    (b"exa_", 4),
    (b"ghp_", 8),
    (b"gho_", 8),
    (b"github_pat_", 8),
    (b"AKIA", 12),
];

/// Query/fragment parameter keys treated as secret values when scrubbing URLs.
pub(super) const SENSITIVE_URL_QUERY_KEYS: &[&str] = &[
    "key",
    "api_key",
    "api-key",
    "apikey",
    "exaapikey",
    "exa_api_key",
    "exa-api-key",
    "token",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "auth",
    "auth_token",
    "auth-token",
    "authorization",
    "secret",
    "client_secret",
    "client-secret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "x-api-key",
    "x-goog-api-key",
    "x-subscription-token",
    "subscription_token",
    "subscription-token",
    "session",
    "session_id",
    "credential",
    "private_key",
    "bearer",
];

/// Typed errors emitted by `Exa` `MCP` and `Websets` clients, transports, and tools.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExaError {
    /// Strict `SSRF` guard rejected a target URL, hostname, IP address, or resolved endpoint.
    #[error("SSRF blocked ({kind}): {detail}")]
    SsrfBlocked {
        kind: SsrfViolationKind,
        detail: String,
    },

    /// Upstream attempted an HTTP redirect or returned a `3xx` status under `RedirectPolicy::DenyAll`.
    #[error("HTTP redirect denied: {0}")]
    RedirectDenied(String),

    /// Caller supplied an invalid configuration, argument, identifier, or cursor.
    #[error("invalid Exa argument: {0}")]
    InvalidArgument(String),

    /// A request, response, header, or payload exceeded a configured resource bound (`CS-37`).
    #[error("Exa capacity limit exceeded: {0}")]
    CapacityExceeded(String),

    /// Bounded pagination finished `max_pages` while a `next_cursor` or `has_more` remained.
    #[error(
        "Exa pagination limit exhausted for `{operation}` after {pages_fetched}/{max_pages} pages with more results remaining"
    )]
    PaginationExhausted {
        operation: &'static str,
        pages_fetched: usize,
        max_pages: usize,
    },

    /// DNS lookup or brokered HTTP dispatch exceeded its configured timeout.
    #[error("Exa request timed out: {0}")]
    TimedOut(String),

    /// Cooperative cancellation was observed before or during execution.
    #[error("Exa operation cancelled: {0}")]
    Cancelled(String),

    /// Upstream server returned a non-2xx HTTP status (scrubbed and terminal-sanitized).
    #[error("Exa HTTP {status}: {detail}")]
    HttpStatus { status: u16, detail: String },

    /// Upstream `JSON-RPC 2.0` endpoint returned a protocol error (scrubbed and terminal-sanitized).
    #[error("Exa JSON-RPC error {code}: {message}")]
    JsonRpc { code: i64, message: String },

    /// Upstream `MCP` tool returned `isError: true` (scrubbed and terminal-sanitized).
    #[error("Exa MCP tool `{tool}` returned error: {message}")]
    ToolError { tool: String, message: String },

    /// Upstream response body violated `JSON-RPC 2.0`, `SSE`, or `Websets` contract invariants.
    #[error("malformed Exa response: {0}")]
    MalformedResponse(String),

    /// Underlying `OMS` SDK or credential broker error (including `SdkError::CapabilityDenied`).
    #[error("SDK error: {0}")]
    Sdk(#[from] SdkError),
}

impl ExaError {
    /// Construct a scrubbed, terminal-sanitized `SSRF` violation error.
    pub fn ssrf(kind: SsrfViolationKind, detail: impl AsRef<str>) -> Self {
        Self::SsrfBlocked {
            kind,
            detail: sanitize_and_scrub_diagnostic(detail.as_ref()),
        }
    }

    /// Construct a scrubbed, terminal-sanitized redirect denial error.
    pub fn redirect_denied(detail: impl AsRef<str>) -> Self {
        Self::RedirectDenied(sanitize_and_scrub_diagnostic(detail.as_ref()))
    }

    /// Construct a scrubbed, terminal-sanitized invalid argument error.
    pub fn invalid_argument(detail: impl AsRef<str>) -> Self {
        Self::InvalidArgument(sanitize_and_scrub_diagnostic(detail.as_ref()))
    }

    /// Construct a scrubbed, terminal-sanitized capacity exceeded error.
    pub fn capacity_exceeded(detail: impl AsRef<str>) -> Self {
        Self::CapacityExceeded(sanitize_and_scrub_diagnostic(detail.as_ref()))
    }

    /// Construct a scrubbed, terminal-sanitized timeout error.
    pub fn timed_out(detail: impl AsRef<str>) -> Self {
        Self::TimedOut(sanitize_and_scrub_diagnostic(detail.as_ref()))
    }

    /// Construct a scrubbed, terminal-sanitized upstream HTTP status error.
    pub fn http_status(status: u16, raw_body: &[u8]) -> Self {
        let scan_len = raw_body.len().min(MAX_ERROR_SCAN_BYTES);
        let raw_text = String::from_utf8_lossy(raw_body.get(..scan_len).unwrap_or_default());
        Self::HttpStatus {
            status,
            detail: sanitize_and_scrub_diagnostic(raw_text.trim()),
        }
    }

    /// Construct a scrubbed, terminal-sanitized `JSON-RPC 2.0` error.
    pub fn json_rpc(code: i64, message: impl AsRef<str>) -> Self {
        Self::JsonRpc {
            code,
            message: sanitize_and_scrub_diagnostic(message.as_ref()),
        }
    }

    /// Construct a scrubbed, terminal-sanitized `MCP` tool-level error (`isError: true`).
    pub fn tool_error(tool: impl AsRef<str>, message: impl AsRef<str>) -> Self {
        Self::ToolError {
            tool: sanitize_and_scrub_diagnostic(tool.as_ref()),
            message: sanitize_and_scrub_diagnostic(message.as_ref()),
        }
    }

    /// Construct a scrubbed, terminal-sanitized malformed response error.
    pub fn malformed_response(detail: impl AsRef<str>) -> Self {
        Self::MalformedResponse(sanitize_and_scrub_diagnostic(detail.as_ref()))
    }

    /// Preserve structured [`SdkError`] variants returned by the credential broker while
    /// sanitizing and scrubbing untrusted diagnostic messages (`CS-55`).
    pub fn from_broker_sdk_error(error: SdkError) -> Self {
        let clean = match error {
            SdkError::CapabilityDenied(detail) => {
                SdkError::CapabilityDenied(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::StaleEpoch(detail) => {
                SdkError::StaleEpoch(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::NotFound(detail) => {
                SdkError::NotFound(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::InvalidArgument(detail) => {
                SdkError::InvalidArgument(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::Cancelled(detail) => {
                SdkError::Cancelled(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::TimedOut(detail) => {
                SdkError::TimedOut(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::FenceConflict(detail) => {
                SdkError::FenceConflict(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::MemoryDeleted(detail) => {
                SdkError::MemoryDeleted(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::ProviderRejected {
                status,
                retryable,
                retry_after,
                context_overflow,
                message,
            } => SdkError::ProviderRejected {
                status,
                retryable,
                retry_after,
                context_overflow,
                message: sanitize_and_scrub_diagnostic(&message),
            },
            SdkError::Internal(detail) => {
                SdkError::Internal(sanitize_and_scrub_diagnostic(&detail))
            }
            SdkError::Wire(wire_err) => SdkError::Wire(sanitize_wire_error(wire_err)),
            SdkError::ConnectionLost(wire_err) => {
                SdkError::ConnectionLost(sanitize_wire_error(wire_err))
            }
            SdkError::Contract(contract_err) => SdkError::Contract(contract_err),
        };
        Self::Sdk(clean)
    }

    /// Returns `true` when this error represents a capability, `SSRF`, or redirect denial.
    pub const fn is_capability_denied(&self) -> bool {
        matches!(
            self,
            Self::Sdk(SdkError::CapabilityDenied(_))
                | Self::SsrfBlocked { .. }
                | Self::RedirectDenied(_)
        )
    }
}

impl From<ExaError> for SdkError {
    fn from(error: ExaError) -> Self {
        match error {
            ExaError::SsrfBlocked { kind, detail } => {
                Self::CapabilityDenied(format!("SSRF blocked ({kind}): {detail}"))
            }
            ExaError::RedirectDenied(detail) => Self::CapabilityDenied(detail),
            ExaError::InvalidArgument(detail) | ExaError::CapacityExceeded(detail) => {
                Self::InvalidArgument(detail)
            }
            ExaError::TimedOut(detail) => Self::TimedOut(detail),
            ExaError::Cancelled(detail) => Self::Cancelled(detail),
            ExaError::Sdk(sdk_err) => sdk_err,
            other => Self::Internal(sanitize_and_scrub_diagnostic(&other.to_string())),
        }
    }
}

impl From<ExaError> for WebToolError {
    fn from(error: ExaError) -> Self {
        match error {
            ExaError::SsrfBlocked { kind, detail } => Self::SsrfBlocked { kind, detail },
            ExaError::RedirectDenied(detail) => Self::RedirectRefused(detail),
            ExaError::InvalidArgument(detail) => Self::InvalidArgument(detail),
            ExaError::TimedOut(detail) => Self::TimedOut(detail),
            ExaError::Cancelled(detail) => Self::Cancelled(detail),
            ExaError::HttpStatus { status, detail } => Self::HttpStatus {
                status,
                detail,
                retry_after_ms: None,
            },
            ExaError::MalformedResponse(detail) | ExaError::CapacityExceeded(detail) => {
                Self::MalformedResponse(detail)
            }
            ExaError::PaginationExhausted { .. }
            | ExaError::JsonRpc { .. }
            | ExaError::ToolError { .. } => {
                Self::search_provider("exa_mcp", None, None, error.to_string())
            }
            ExaError::Sdk(sdk_err) => Self::Sdk(sdk_err),
        }
    }
}

/// Truncate `text` to at most `max_bytes` strictly on a valid `UTF-8` character boundary.
pub fn truncate_utf8_boundary(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default()
}

/// Bounded [`io::Write`] sink that aborts JSON serialization as soon as `max_bytes` would be
/// exceeded, preventing unbounded temporary allocations (`CS-37`).
struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    overflowed: bool,
}

impl BoundedVecWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_bytes.min(4_096)),
            max_bytes,
            overflowed: false,
        }
    }
}

impl io::Write for BoundedVecWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next_len = self
            .buf
            .len()
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::other("JSON payload size overflow"))?;
        if next_len > self.max_bytes {
            self.overflowed = true;
            return Err(io::Error::other("JSON payload exceeded byte limit"));
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialize `value` to JSON into a buffer bounded strictly at `max_bytes` (`CS-37`).
pub(super) fn encode_json_bounded<T: Serialize>(
    value: &T,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, ExaError> {
    let mut writer = BoundedVecWriter::new(max_bytes);
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.buf),
        Err(_) if writer.overflowed => Err(ExaError::capacity_exceeded(format!(
            "{label} exceeded {max_bytes} byte limit"
        ))),
        Err(err) => Err(ExaError::invalid_argument(format!(
            "failed to encode {label}: {err}"
        ))),
    }
}

/// Compute the largest `UTF-8` boundary at or below `max_bytes` that does not split an ASCII
/// secret token mid-way, preventing partial credential survival at truncation boundaries.
fn token_safe_end(text: &str, max_bytes: usize) -> usize {
    if text.len() <= max_bytes {
        return text.len();
    }
    let bytes = text.as_bytes();
    let mut end = truncate_utf8_boundary(text, max_bytes).len();
    if bytes
        .get(end)
        .is_some_and(|&byte| is_secret_token_byte(byte))
    {
        while end > 0
            && bytes
                .get(end.saturating_sub(1))
                .is_some_and(|&byte| is_secret_token_byte(byte))
        {
            end = end.saturating_sub(1);
        }
    }
    end
}

/// Strip terminal escape/bidi sequences, scrub credentials, and bound diagnostic text to
/// [`MAX_ERROR_DIAGNOSTIC_BYTES`] on a token-safe `UTF-8` boundary (`CS-54`, `CS-55`).
pub fn sanitize_and_scrub_diagnostic(raw: &str) -> String {
    let raw_scan_end = token_safe_end(raw, MAX_ERROR_SCAN_BYTES);
    let (head, raw_was_cut) = if raw.len() <= MAX_ERROR_SCAN_BYTES {
        (raw, false)
    } else if raw_scan_end > 0 {
        (raw.get(..raw_scan_end).unwrap_or_default(), true)
    } else {
        (truncate_utf8_boundary(raw, MAX_ERROR_SCAN_BYTES), true)
    };
    let stripped = sanitize_terminal_text(head);
    let scrubbed = scrub_exa_secrets(&stripped);
    let clean = sanitize_terminal_text(&scrubbed);
    let out_end = token_safe_end(&clean, MAX_ERROR_DIAGNOSTIC_BYTES);
    if raw_was_cut || clean.len() > MAX_ERROR_DIAGNOSTIC_BYTES {
        let trimmed_cap = MAX_ERROR_DIAGNOSTIC_BYTES.saturating_sub(3);
        let safe_end = if out_end > 0 {
            out_end.min(trimmed_cap)
        } else {
            trimmed_cap
        };
        let final_head = truncate_utf8_boundary(&clean, safe_end);
        format!("{final_head}...")
    } else {
        clean
    }
}

/// Strip terminal control/bidi sequences, scrub secrets without a 512-byte cap, and truncate
/// strictly on a `UTF-8` character boundary (`CS-37`, `CS-54`, `CS-55`).
///
/// Returns `(sanitized_text, was_truncated)`.
pub fn sanitize_and_scrub_bounded(raw: &str, max_bytes: usize) -> (String, bool) {
    if max_bytes == 0 {
        return (String::new(), !raw.is_empty());
    }
    let scan_cap = max_bytes.saturating_mul(2).clamp(4_096, 256 * 1024);
    let (head, scan_was_cut) = if raw.len() <= scan_cap {
        (raw, false)
    } else {
        let safe_scan = token_safe_end(raw, scan_cap);
        if safe_scan > 0 {
            (raw.get(..safe_scan).unwrap_or_default(), true)
        } else {
            (truncate_utf8_boundary(raw, scan_cap), true)
        }
    };
    let stripped = sanitize_terminal_text(head);
    let scrubbed = scrub_exa_secrets(&stripped);
    let clean = sanitize_terminal_text(&scrubbed);
    let was_cut = scan_was_cut || clean.len() > max_bytes;
    if clean.len() > max_bytes {
        let cut_end = token_safe_end(&clean, max_bytes);
        let bounded = if cut_end == 0 {
            truncate_utf8_boundary(&clean, max_bytes)
        } else {
            clean.get(..cut_end).unwrap_or_default()
        };
        (bounded.to_owned(), true)
    } else {
        (clean, was_cut)
    }
}

/// Sanitize and scrub a URL string by stripping terminal sequences, redacting embedded userinfo
/// and sensitive query/fragment parameters (including `exaApiKey`), and truncating safely on a
/// `UTF-8` boundary (`CS-54`, `CS-55`).
pub fn sanitize_and_scrub_url(raw: &str, max_bytes: usize) -> (String, bool) {
    let stripped = sanitize_terminal_text(raw.trim());
    let scrubbed = if let Ok(parsed) = Url::parse(&stripped) {
        let mut out = String::with_capacity(stripped.len());
        out.push_str(parsed.scheme());
        out.push_str("://");
        if !parsed.username().is_empty() || parsed.password().is_some() {
            out.push_str(REDACTED_CREDENTIAL);
            out.push('@');
        }
        if let Some(host) = parsed.host_str() {
            out.push_str(host);
        }
        if let Some(port) = parsed.port() {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out.push_str(parsed.path());
        if let Some(query) = parsed.query() {
            out.push('?');
            scrub_url_kv_segment(query, &mut out);
        }
        if let Some(fragment) = parsed.fragment() {
            out.push('#');
            scrub_url_kv_segment(fragment, &mut out);
        }
        scrub_exa_secrets(&out)
    } else {
        scrub_exa_secrets(&stripped)
    };
    let clean = sanitize_terminal_text(&scrubbed);
    if clean.len() > max_bytes {
        (truncate_utf8_boundary(&clean, max_bytes).to_owned(), true)
    } else {
        (clean, false)
    }
}

/// Scrub credentials across arbitrary-length text without premature diagnostic truncation.
pub fn scrub_exa_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while let Some(ch) = input.get(pos..).and_then(|rest| rest.chars().next()) {
        let prev = pos
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .copied();
        let at_prefix_boundary = prev.is_none_or(|byte| !byte.is_ascii_alphanumeric());
        let at_word_boundary = at_prefix_boundary && !matches!(prev, Some(b'_' | b'-'));

        let mut secret = match_pem_private_key_block(bytes, pos);
        if secret.is_none() && at_prefix_boundary {
            secret = match_url_userinfo(bytes, pos);
        }
        if secret.is_none() && at_word_boundary {
            secret = match_named_secret(bytes, pos).or_else(|| match_auth_scheme_token(bytes, pos));
        }
        if secret.is_none() && at_prefix_boundary {
            secret = match_prefixed_token(bytes, pos).map(|end| (pos, end));
        }

        if let Some((secret_start, secret_end)) = secret {
            out.push_str(input.get(pos..secret_start).unwrap_or_default());
            out.push_str(REDACTED_CREDENTIAL);
            pos = secret_end;
        } else {
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        }
    }

    out
}

pub(super) fn is_sensitive_url_query_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase();
    SENSITIVE_URL_QUERY_KEYS.contains(&normalized.as_str())
}

fn scrub_url_kv_segment(segment: &str, out: &mut String) {
    for (idx, pair) in segment.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((key, value)) = pair.split_once('=') {
            out.push_str(key);
            out.push('=');
            let decoded_key = percent_decode_str(key).decode_utf8_lossy();
            if is_sensitive_url_query_key(&decoded_key) {
                out.push_str(REDACTED_CREDENTIAL);
            } else {
                out.push_str(&scrub_exa_secrets(value));
            }
        } else {
            out.push_str(&scrub_exa_secrets(pair));
        }
    }
}

fn sanitize_wire_error(err: WireError) -> WireError {
    match err {
        WireError::Decode(msg) => WireError::Decode(sanitize_and_scrub_diagnostic(&msg)),
        WireError::Io(msg) => WireError::Io(sanitize_and_scrub_diagnostic(&msg)),
        WireError::UnauthorizedRequestId { request_id, reason } => {
            WireError::UnauthorizedRequestId {
                request_id,
                reason: sanitize_and_scrub_diagnostic(&reason),
            }
        }
        WireError::Overload(msg) => WireError::Overload(sanitize_and_scrub_diagnostic(&msg)),
        WireError::ProtocolViolation(msg) => {
            WireError::ProtocolViolation(sanitize_and_scrub_diagnostic(&msg))
        }
        WireError::RemoteFault { code, message } => WireError::RemoteFault {
            code,
            message: sanitize_and_scrub_diagnostic(&message),
        },
        WireError::ConnectionClosed(msg) => {
            WireError::ConnectionClosed(sanitize_and_scrub_diagnostic(&msg))
        }
        WireError::PayloadConversion(msg) => {
            WireError::PayloadConversion(sanitize_and_scrub_diagnostic(&msg))
        }
        other => other,
    }
}

fn match_pem_private_key_block(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
    const PRIVATE_KEY_MARKER: &[u8] = b"PRIVATE KEY-----";
    const END_PREFIX: &[u8] = b"-----END ";

    let rest = bytes.get(start..)?;
    if !starts_with_ignore_ascii_case(rest, BEGIN_PREFIX) {
        return None;
    }

    let header_window_len = rest.len().min(96);
    let header_window = rest.get(..header_window_len)?;
    let begin_end_rel = find_subslice_ignore_ascii_case(header_window, PRIVATE_KEY_MARKER)?;
    let body_start = start
        .saturating_add(begin_end_rel)
        .saturating_add(PRIVATE_KEY_MARKER.len());

    // Scan forward for matching `-----END ... PRIVATE KEY-----`; if truncated before footer,
    // redact through the end of the buffer so no private key bytes survive.
    let mut scan = body_start;
    while let Some(tail) = bytes.get(scan..) {
        if starts_with_ignore_ascii_case(tail, END_PREFIX) {
            let footer_window_len = tail.len().min(96);
            if let Some(footer_window) = tail.get(..footer_window_len) {
                if let Some(end_rel) =
                    find_subslice_ignore_ascii_case(footer_window, PRIVATE_KEY_MARKER)
                {
                    let block_end = scan
                        .saturating_add(end_rel)
                        .saturating_add(PRIVATE_KEY_MARKER.len());
                    return Some((start, block_end));
                }
            }
        }
        scan = scan.saturating_add(1);
    }

    Some((start, bytes.len()))
}

fn find_subslice_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let limit = haystack.len().saturating_sub(needle.len());
    (0..=limit).find(|&idx| {
        haystack
            .get(idx..idx.saturating_add(needle.len()))
            .is_some_and(|window| window.eq_ignore_ascii_case(needle))
    })
}

fn is_secret_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_' | b'.' | b'+' | b'/' | b'=' | b'~' | b'*' | b':'
        )
}

fn scan_secret_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while bytes
        .get(end)
        .is_some_and(|&byte| is_secret_token_byte(byte))
    {
        end = end.saturating_add(1);
    }
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .is_some_and(|byte| matches!(byte, b'.' | b',' | b';' | b':'))
    {
        end = end.saturating_sub(1);
    }
    end
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

fn skip_blanks(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos = pos.saturating_add(1);
    }
    pos
}

fn skip_quote(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while bytes.get(pos) == Some(&b'\\') {
        pos = pos.saturating_add(1);
    }
    if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
        pos.saturating_add(1)
    } else {
        start
    }
}

fn match_url_userinfo(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let rest = bytes.get(start..)?;
    let scheme_len = if starts_with_ignore_ascii_case(rest, b"https://") {
        8
    } else if starts_with_ignore_ascii_case(rest, b"http://") {
        7
    } else {
        return None;
    };
    let authority_start = start.saturating_add(scheme_len);
    let mut cursor = authority_start;
    let mut at_pos = None;
    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_whitespace() || matches!(byte, b'/' | b'?' | b'#' | b'"' | b'\'' | b'>') {
            break;
        }
        if byte == b'@' {
            at_pos = Some(cursor);
        }
        cursor = cursor.saturating_add(1);
    }
    let userinfo_end = at_pos?;
    (userinfo_end > authority_start).then_some((authority_start, userinfo_end))
}

fn match_auth_scheme_token(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const SCHEMES: &[&[u8]] = &[b"bearer", b"basic", b"digest", b"bot"];
    let rest = bytes.get(start..)?;
    let scheme = SCHEMES
        .iter()
        .find(|candidate| starts_with_ignore_ascii_case(rest, candidate))?;
    let scheme_end = start.saturating_add(scheme.len());
    let token_start = skip_blanks(bytes, scheme_end);
    let token_end = scan_secret_token_end(bytes, token_start);
    (token_start > scheme_end && token_end > token_start).then_some((token_start, token_end))
}

fn match_named_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const COLON_OR_EQ_KEYS: &[&[u8]] = &[
        b"x-subscription-token",
        b"subscription-token",
        b"subscription_token",
        b"x-goog-api-key",
        b"x-api-key",
        b"exa-api-key",
        b"exa_api_key",
        b"exaapikey",
        b"api_key",
        b"api-key",
        b"apikey",
        b"proxy-authorization",
        b"authorization",
        b"x-amz-security-token",
        b"access_token",
        b"access-token",
        b"refresh_token",
        b"refresh-token",
        b"auth_token",
        b"auth-token",
        b"client_secret",
        b"client-secret",
        b"private_key",
        b"private-key",
        b"credential",
        b"password",
        b"passwd",
        b"pwd",
        b"secret",
        b"token",
    ];
    const COOKIE_KEYS: &[&[u8]] = &[b"set-cookie", b"cookie"];
    const EQ_ONLY_KEYS: &[&[u8]] = &[b"signature", b"sig", b"key"];

    let rest = bytes.get(start..)?;

    if let Some(cookie_key) = COOKIE_KEYS
        .iter()
        .find(|key| starts_with_ignore_ascii_case(rest, key))
    {
        let sep_pos = skip_blanks(
            bytes,
            skip_quote(bytes, start.saturating_add(cookie_key.len())),
        );
        if bytes.get(sep_pos) == Some(&b':') {
            let value_start = skip_quote(bytes, skip_blanks(bytes, sep_pos.saturating_add(1)));
            let is_set_cookie = cookie_key.len() == b"set-cookie".len();
            let mut value_end = value_start;
            while let Some(&byte) = bytes.get(value_end) {
                if matches!(byte, b'\r' | b'\n' | b'"' | b'\'' | b'}' | b']')
                    || (is_set_cookie && byte == b';')
                {
                    break;
                }
                value_end = value_end.saturating_add(1);
            }
            while value_end > value_start
                && bytes
                    .get(value_end.saturating_sub(1))
                    .is_some_and(u8::is_ascii_whitespace)
            {
                value_end = value_end.saturating_sub(1);
            }
            return (value_end > value_start).then_some((value_start, value_end));
        }
    }

    let (key_len, allow_colon) = if let Some(key) = COLON_OR_EQ_KEYS
        .iter()
        .find(|key| starts_with_ignore_ascii_case(rest, key))
    {
        (key.len(), true)
    } else {
        let key = EQ_ONLY_KEYS
            .iter()
            .find(|key| starts_with_ignore_ascii_case(rest, key))?;
        (key.len(), false)
    };

    let sep_pos = skip_blanks(bytes, skip_quote(bytes, start.saturating_add(key_len)));
    let sep = *bytes.get(sep_pos)?;
    if sep != b'=' && !(allow_colon && sep == b':') {
        return None;
    }
    let value_start = skip_quote(bytes, skip_blanks(bytes, sep_pos.saturating_add(1)));
    if let Some(range) = match_auth_scheme_token(bytes, value_start) {
        return Some(range);
    }
    let value_end = scan_secret_token_end(bytes, value_start);
    (value_end > value_start).then_some((value_start, value_end))
}

fn match_prefixed_token(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start..)?;
    if rest.starts_with(b"xai-grok-") {
        return None;
    }
    let (prefix, min_len) = EXA_SECRET_PREFIXES
        .iter()
        .find(|(prefix, _)| rest.starts_with(prefix))?;
    let value_start = start.saturating_add(prefix.len());
    let value_end = scan_secret_token_end(bytes, value_start);
    (value_end.saturating_sub(value_start) >= *min_len).then_some(value_end)
}
