//! Error types and credential-scrubbing helpers for `oms-tool-web`.

use std::fmt;

use oms_contracts::ContractError;
use oms_provider_support::{REDACTED_CREDENTIAL, scrub_error_message, scrub_raw_body_excerpt};
use oms_sdk::SdkError;
use thiserror::Error;
use url::Url;

/// Category of SSRF validation failure enforced fail-closed before any outbound socket connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsrfViolationKind {
    /// Non-HTTP(S) scheme such as `file://`, `ftp://`, `gopher://`, or `data:`.
    DisallowedScheme,
    /// Embedded credentials (`user:pass@host`) inside the URL authority.
    EmbeddedUserinfo,
    /// Missing or syntactically invalid host or port.
    InvalidAuthority,
    /// Blocked internal hostname (e.g., `localhost`, `*.localhost`, cloud metadata hostnames).
    BlockedHostname,
    /// Loopback IP address (`127.0.0.0/8`, `::1`).
    LoopbackAddress,
    /// Private RFC 1918 or IPv6 unique-local/site-local range.
    PrivateAddress,
    /// Link-local or cloud metadata address (`169.254.0.0/16`, `fe80::/10`).
    LinkLocalOrMetadata,
    /// Carrier-grade NAT range (`100.64.0.0/10`, RFC 6598).
    CgnatAddress,
    /// Multicast range (`224.0.0.0/4`, `ff00::/8`).
    MulticastAddress,
    /// Unspecified address (`0.0.0.0/8`, `::`).
    UnspecifiedAddress,
    /// Reserved, broadcast, benchmarking, or documentation address range.
    ReservedAddress,
    /// IPv4-mapped, IPv4-compatible, NAT64, 6to4, or Teredo IPv6 bypass encoding a non-global IPv4.
    Ipv4MappedIpv6Bypass,
    /// DNS resolution returned zero addresses or failed.
    DnsResolutionFailed,
    /// HTTPS-to-HTTP redirect downgrade refused.
    SchemeDowngrade,
}

impl fmt::Display for SsrfViolationKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::DisallowedScheme => "disallowed_scheme",
            Self::EmbeddedUserinfo => "embedded_userinfo",
            Self::InvalidAuthority => "invalid_authority",
            Self::BlockedHostname => "blocked_hostname",
            Self::LoopbackAddress => "loopback_address",
            Self::PrivateAddress => "private_address",
            Self::LinkLocalOrMetadata => "link_local_or_metadata",
            Self::CgnatAddress => "cgnat_address",
            Self::MulticastAddress => "multicast_address",
            Self::UnspecifiedAddress => "unspecified_address",
            Self::ReservedAddress => "reserved_address",
            Self::Ipv4MappedIpv6Bypass => "ipv4_mapped_ipv6_bypass",
            Self::DnsResolutionFailed => "dns_resolution_failed",
            Self::SchemeDowngrade => "scheme_downgrade",
        };
        formatter.write_str(label)
    }
}

/// Typed errors emitted by `oms-tool-web` guards, HTTP transports, fetch readers, and search chains.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebToolError {
    /// SSRF guard blocked a URL, resolved address, or redirect target.
    #[error("SSRF blocked ({kind}): {detail}")]
    SsrfBlocked {
        kind: SsrfViolationKind,
        detail: String,
    },

    /// Redirect policy or hop cap refused a redirect.
    #[error("HTTP redirect refused: {0}")]
    RedirectRefused(String),

    /// Caller supplied an invalid URL, line selector, or tool argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Underlying HTTP transport or connection failure (always credential-scrubbed).
    #[error("HTTP transport error: {0}")]
    Transport(String),

    /// Request exceeded its configured timeout.
    #[error("HTTP request timed out: {0}")]
    TimedOut(String),

    /// Upstream server returned a non-2xx HTTP status.
    #[error("HTTP status {status}: {detail}")]
    HttpStatus {
        status: u16,
        detail: String,
        retry_after_ms: Option<u64>,
    },

    /// Response payload was malformed or exceeded a structural bound.
    #[error("malformed response: {0}")]
    MalformedResponse(String),

    /// Search provider failed or had no available provider in the chain.
    #[error("search provider `{provider}` failed: {detail}")]
    SearchProvider {
        provider: String,
        status: Option<u16>,
        retry_after_ms: Option<u64>,
        detail: String,
    },

    /// Cooperative cancellation was triggered before or during execution.
    #[error("operation cancelled: {0}")]
    Cancelled(String),

    /// Underlying OMS contract error.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// Underlying OMS SDK or credential broker error.
    #[error("SDK broker error: {0}")]
    Sdk(#[from] SdkError),
}

impl WebToolError {
    /// Construct an SSRF rejection error with scrubbed detail text.
    pub fn ssrf(kind: SsrfViolationKind, detail: impl Into<String>) -> Self {
        Self::SsrfBlocked {
            kind,
            detail: scrub_web_error_message(&detail.into()),
        }
    }

    /// Construct a scrubbed transport error.
    pub fn transport(detail: impl Into<String>) -> Self {
        Self::Transport(scrub_web_error_message(&detail.into()))
    }

    /// Construct a scrubbed search provider error.
    pub fn search_provider(
        provider: impl Into<String>,
        status: Option<u16>,
        retry_after_ms: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        Self::SearchProvider {
            provider: provider.into(),
            status,
            retry_after_ms,
            detail: scrub_web_error_message(&detail.into()),
        }
    }

    /// Extract the HTTP status code associated with this error, if any.
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::HttpStatus { status, .. } => Some(*status),
            Self::SearchProvider { status, .. } => *status,
            _ => None,
        }
    }

    /// Extract a `Retry-After` hint in milliseconds, if carried by this error.
    pub const fn retry_after_ms(&self) -> Option<u64> {
        match self {
            Self::HttpStatus { retry_after_ms, .. }
            | Self::SearchProvider { retry_after_ms, .. } => *retry_after_ms,
            _ => None,
        }
    }
}

impl From<WebToolError> for SdkError {
    fn from(error: WebToolError) -> Self {
        match error {
            WebToolError::SsrfBlocked { kind, detail } => {
                Self::CapabilityDenied(format!("SSRF blocked ({kind}): {detail}"))
            }
            WebToolError::RedirectRefused(reason) => Self::CapabilityDenied(reason),
            WebToolError::InvalidArgument(reason) => Self::InvalidArgument(reason),
            WebToolError::TimedOut(reason) => Self::TimedOut(reason),
            WebToolError::Cancelled(reason) => Self::Cancelled(reason),
            WebToolError::Contract(contract_err) => Self::Contract(contract_err),
            WebToolError::Sdk(sdk_err) => sdk_err,
            other => Self::Internal(scrub_web_error_message(&other.to_string())),
        }
    }
}

/// Token prefixes specific to web search providers, each paired with minimum trailing token bytes.
const SEARCH_PROVIDER_TOKEN_PREFIXES: &[(&[u8], usize)] = &[
    (b"tvly-", 1),
    (b"pplx-", 1),
    (b"fc-", 1),
    (b"jina_", 1),
    (b"BSA", 4),
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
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

/// Scrub and bound an error string using `oms-provider-support` plus web/search-provider
/// credential patterns (`x-subscription-token`, `tvly-`, `pplx-`, `fc-`, `jina_`, `BSA...`,
/// cookies, auth headers, and URL userinfo).
pub(crate) fn scrub_web_error_message(raw: &str) -> String {
    let base = scrub_error_message(raw);
    scrub_search_provider_secrets(&base)
}

/// Scrub and bound a raw HTTP error response body using token-boundary-safe truncation from
/// [`oms_provider_support::scrub_raw_body_excerpt`] plus web/search-provider credential patterns.
pub(crate) fn scrub_web_raw_body_excerpt(body: &[u8]) -> String {
    let base = scrub_raw_body_excerpt(body);
    scrub_search_provider_secrets(&base)
}

/// Scrub credentials from a URL before logging, `Debug` output, or progress emission (`CS-54`).
///
/// Strips embedded userinfo (`user:pass@host`), redacts sensitive query/fragment parameters
/// (`?api_key=...`, `#access_token=...`), and scrubs recognized API token prefixes.
pub(crate) fn scrub_url_for_display(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw) else {
        return scrub_web_error_message(raw);
    };

    let mut out = String::with_capacity(raw.len());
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

    if let Some(raw_query) = parsed.query() {
        out.push('?');
        scrub_kv_segment(raw_query, &mut out);
    }
    if let Some(raw_fragment) = parsed.fragment() {
        out.push('#');
        scrub_kv_segment(raw_fragment, &mut out);
    }

    scrub_search_provider_secrets(&out)
}

fn scrub_kv_segment(segment: &str, out: &mut String) {
    for (idx, pair) in segment.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((key, value)) = pair.split_once('=') {
            out.push_str(key);
            out.push('=');
            let decoded_key = percent_encoding::percent_decode_str(key).decode_utf8_lossy();
            if is_sensitive_query_key(&decoded_key) {
                out.push_str(REDACTED_CREDENTIAL);
            } else {
                out.push_str(&scrub_web_error_message(value));
            }
        } else {
            out.push_str(&scrub_web_error_message(pair));
        }
    }
}

fn is_sensitive_query_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.contains(&normalized.as_str())
}

fn scrub_search_provider_secrets(input: &str) -> String {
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

        let mut secret = None;
        if at_prefix_boundary {
            secret = match_url_userinfo(bytes, pos);
        }
        if secret.is_none() && at_word_boundary {
            secret = match_named_web_secret(bytes, pos);
        }
        if secret.is_none() && at_prefix_boundary {
            secret = match_search_prefixed_token(bytes, pos).map(|end| (pos, end));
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
    const SCHEMES: &[&[u8]] = &[b"bearer", b"basic", b"token", b"digest", b"bot"];
    let rest = bytes.get(start..)?;
    let scheme = SCHEMES
        .iter()
        .find(|candidate| starts_with_ignore_ascii_case(rest, candidate))?;
    let scheme_end = start.saturating_add(scheme.len());
    let token_start = skip_blanks(bytes, scheme_end);
    let token_end = scan_secret_token_end(bytes, token_start);
    (token_start > scheme_end && token_end > token_start).then_some((token_start, token_end))
}

fn match_named_web_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const COLON_OR_EQ_KEYS: &[&[u8]] = &[
        b"x-subscription-token",
        b"subscription-token",
        b"subscription_token",
        b"proxy-authorization",
        b"authorization",
        b"x-amz-security-token",
    ];
    const COOKIE_KEYS: &[&[u8]] = &[b"set-cookie", b"cookie"];
    const EQ_ONLY_KEYS: &[&[u8]] = &[
        b"access_token",
        b"access-token",
        b"refresh_token",
        b"refresh-token",
        b"auth_token",
        b"auth-token",
        b"client_secret",
        b"client-secret",
        b"password",
        b"passwd",
        b"pwd",
        b"token",
        b"secret",
        b"signature",
        b"sig",
    ];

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

    let (key_len, allow_colon, allow_auth_scheme) = if let Some(key) = COLON_OR_EQ_KEYS
        .iter()
        .find(|key| starts_with_ignore_ascii_case(rest, key))
    {
        let is_auth = key.eq_ignore_ascii_case(b"authorization")
            || key.eq_ignore_ascii_case(b"proxy-authorization");
        (key.len(), true, is_auth)
    } else {
        let key = EQ_ONLY_KEYS
            .iter()
            .find(|key| starts_with_ignore_ascii_case(rest, key))?;
        (key.len(), false, false)
    };

    let sep_pos = skip_blanks(bytes, skip_quote(bytes, start.saturating_add(key_len)));
    let sep = *bytes.get(sep_pos)?;
    if sep != b'=' && !(allow_colon && sep == b':') {
        return None;
    }
    let value_start = skip_quote(bytes, skip_blanks(bytes, sep_pos.saturating_add(1)));
    if allow_auth_scheme {
        if let Some(range) = match_auth_scheme_token(bytes, value_start) {
            return Some(range);
        }
    }
    let value_end = scan_secret_token_end(bytes, value_start);
    (value_end > value_start).then_some((value_start, value_end))
}

fn match_search_prefixed_token(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start..)?;
    let (prefix, min_len) = SEARCH_PROVIDER_TOKEN_PREFIXES
        .iter()
        .find(|(prefix, _)| rest.starts_with(prefix))?;
    let value_start = start.saturating_add(prefix.len());
    let value_end = scan_secret_token_end(bytes, value_start);
    (value_end.saturating_sub(value_start) >= *min_len).then_some(value_end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_search_provider_tokens_headers_cookies_and_userinfo() {
        let samples = [
            (
                "x-subscription-token: BSA9876543210abcdef",
                "BSA9876543210abcdef",
            ),
            (
                r#"{"x-subscription-token": "opaque_brave_key_42"}"#,
                "opaque_brave_key_42",
            ),
            (
                "invalid Tavily key tvly-dev-secret998877",
                "tvly-dev-secret998877",
            ),
            (
                "invalid Perplexity key pplx-secret112233",
                "pplx-secret112233",
            ),
            ("invalid Firecrawl key fc-secret445566", "fc-secret445566"),
            ("invalid Jina key jina_secret778899", "jina_secret778899"),
            ("Brave key BSA1234567890xyz rejected", "BSA1234567890xyz"),
            (
                "Set-Cookie: sid=topsecretcookie; HttpOnly; Path=/",
                "topsecretcookie",
            ),
            ("Cookie: sid=topsecretcookie; pref=1", "topsecretcookie"),
            (
                "failed requesting https://alice:hunter2@example.com/api",
                "hunter2",
            ),
        ];

        for (raw, leaked) in samples {
            let scrubbed = scrub_web_error_message(raw);
            assert!(
                !scrubbed.contains(leaked),
                "secret `{leaked}` survived in `{scrubbed}` (from `{raw}`)"
            );
            assert!(
                scrubbed.contains(REDACTED_CREDENTIAL),
                "expected redaction marker in `{scrubbed}`"
            );
        }

        // Ordinary text without secret suffixes must remain intact.
        assert_eq!(
            scrub_web_error_message("BSA status: upstream returned 503"),
            "BSA status: upstream returned 503"
        );
    }

    #[test]
    fn raw_body_excerpt_drops_secrets_crossing_truncation_boundaries() {
        // Secret crossing byte 512 is dropped whole by token-boundary truncation.
        let secret_512 = "tvly-crossing512boundarysecret9999";
        let body_512 = format!("{}{secret_512}", "x ".repeat(252));
        let excerpt_512 = scrub_web_raw_body_excerpt(body_512.as_bytes());
        assert!(!excerpt_512.contains("tvly-"));
        assert!(!excerpt_512.contains("crossing512"));

        // Secret crossing byte 1024 is never reached or partially leaked.
        let secret_1024 = "pplx-crossing1024boundarysecret8888";
        let body_1024 = format!("{}{secret_1024}", "y ".repeat(510));
        let excerpt_1024 = scrub_web_raw_body_excerpt(body_1024.as_bytes());
        assert!(!excerpt_1024.contains("pplx-"));
        assert!(!excerpt_1024.contains("crossing1024"));
    }

    #[test]
    fn scrub_url_for_display_redacts_userinfo_query_secrets_and_fragments() {
        let scrubbed_userinfo =
            scrub_url_for_display("https://alice:secretpass@example.com/doc?page=2");
        assert!(!scrubbed_userinfo.contains("alice"));
        assert!(!scrubbed_userinfo.contains("secretpass"));
        assert!(scrubbed_userinfo.contains("page=2"));

        let scrubbed_query = scrub_url_for_display(
            "https://api.example.com/v1?api_key=my_secret_99&q=rust&token=tok_abc#access_token=frag_sec",
        );
        assert!(!scrubbed_query.contains("my_secret_99"));
        assert!(!scrubbed_query.contains("tok_abc"));
        assert!(!scrubbed_query.contains("frag_sec"));
        assert!(scrubbed_query.contains("q=rust"));
    }
}
