//! Shared brokered search transport (`R19`) and response helpers.
//!
//! Every credentialed search provider references API keys strictly via opaque
//! [`oms_contracts::SecretHandleId`] through [`oms_sdk::HttpCredentialBroker`] (implemented by
//! [`oms_security_runtime::ScopedHttpCredentialBroker`]). Zero raw API keys exist in any
//! search adapter, config, or tool struct.

use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};

use oms_contracts::{CredentialScope, HttpBrokerRequest, RedirectPolicy, SecretHandleId};
use oms_provider_support::retry::{parse_retry_after, parse_retry_after_ms};
use oms_sdk::{EpochSnapshot, HttpCredentialBroker, SdkError};
use oms_security_runtime::ScopedHttpCredentialBroker;
use url::Url;

use crate::{
    error::{SsrfViolationKind, WebToolError, scrub_url_for_display, scrub_web_raw_body_excerpt},
    http::{FetchRedirectPolicy, HttpMethod, SafeHttpClient, redact_headers_for_debug},
    search::SearchRecency,
    ssrf::SsrfGuard,
};

/// Maximum search API response body bytes accepted (`CS-37`, 2 MiB).
pub const MAX_SEARCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Fencing epochs propagated from a tool invocation into [`HttpBrokerRequest`].
pub type SearchFencingEpochs = EpochSnapshot;

/// Credential injection descriptor referencing an opaque [`SecretHandleId`] (`R19`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretInjection {
    /// Opaque secret handle registered in [`ScopedHttpCredentialBroker`].
    pub handle: SecretHandleId,
    /// Target HTTP header name (e.g. `"authorization"`, `"x-api-key"`, `"x-subscription-token"`).
    pub header_name: String,
    /// Optional prefix prepended by the broker (e.g. `"Bearer "`).
    pub prefix: Option<String>,
    /// Optional provider instance / account scope enforced by the broker.
    pub scope: Option<CredentialScope>,
}

impl SecretInjection {
    /// Bearer token injection (`authorization: Bearer <secret>`).
    pub fn bearer(handle: SecretHandleId) -> Self {
        Self {
            handle,
            header_name: "authorization".to_owned(),
            prefix: Some("Bearer ".to_owned()),
            scope: None,
        }
    }

    /// Direct header injection without prefix (e.g., `x-api-key`, `x-subscription-token`).
    pub fn header(handle: SecretHandleId, header_name: impl Into<String>) -> Self {
        Self {
            handle,
            header_name: header_name.into(),
            prefix: None,
            scope: None,
        }
    }

    /// Attach an explicit [`CredentialScope`] for strict broker scope validation.
    pub fn with_scope(mut self, scope: CredentialScope) -> Self {
        self.scope = Some(scope);
        self
    }
}

/// Raw HTTP reply normalized across both [`HttpCredentialBroker`] and [`SafeHttpClient`].
#[derive(Clone)]
pub struct SearchHttpReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for SearchHttpReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_headers_for_debug(&self.headers);
        formatter
            .debug_struct("SearchHttpReply")
            .field("status", &self.status)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl SearchHttpReply {
    /// Extract a `Retry-After` / `retry-after-ms` delay in milliseconds if present in headers.
    pub fn retry_after_ms(&self, now_unix_ms: u64) -> Option<u64> {
        let cap = Duration::from_millis(crate::search::MAX_RATE_LIMIT_COOLDOWN_MS);
        let from_ms = self
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after-ms"))
            .and_then(|(_, value)| parse_retry_after_ms(value));
        let from_std = self
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, value)| parse_retry_after(value, now_unix_ms));
        let best = match (from_ms, from_std) {
            (Some(left), Some(right)) => Some(left.max(right)),
            (Some(delay), None) | (None, Some(delay)) => Some(delay),
            (None, None) => None,
        }?;
        u64::try_from(best.min(cap).as_millis()).ok()
    }
}

/// Unified transport supplied to every [`crate::search::SearchProviderAdapter`].
///
/// - Requests carrying a [`SecretInjection`] (`SecretHandleId`) MUST go through
///   [`HttpCredentialBroker::execute_http_pinned`] with the validated socket addresses from
///   [`SsrfGuard`] (fail closed if no broker is attached or the broker does not support DNS
///   pinning).
/// - Every outbound URL is validated through [`SsrfGuard`] BEFORE leaving the process.
/// - Keyless requests (e.g. `DuckDuckGo` HTML/Lite or unauthenticated `SearXNG`) use
///   [`SafeHttpClient`] (with SSRF + redirect guards and injectable [`crate::http::WebHttpClient`]).
#[derive(Clone)]
pub struct SearchTransport {
    broker: Option<Arc<dyn HttpCredentialBroker>>,
    http: Arc<SafeHttpClient>,
}

impl fmt::Debug for SearchTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SearchTransport")
            .field("has_broker", &self.broker.is_some())
            .field("http", &self.http)
            .finish()
    }
}

/// Request payload passed to [`SearchTransport::send`].
#[derive(Clone)]
pub struct SearchHttpRequest<'a> {
    pub method: HttpMethod,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub secret: Option<&'a SecretInjection>,
    pub timeout_ms: u64,
    pub epochs: SearchFencingEpochs,
}

impl fmt::Debug for SearchHttpRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_headers_for_debug(&self.headers);
        let safe_url = scrub_url_for_display(self.url.as_str());
        formatter
            .debug_struct("SearchHttpRequest")
            .field("method", &self.method)
            .field("url", &safe_url)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .field("secret", &self.secret)
            .field("timeout_ms", &self.timeout_ms)
            .field("epochs", &self.epochs)
            .finish()
    }
}

impl SearchTransport {
    /// Construct a [`SearchTransport`] with an explicit [`HttpCredentialBroker`] and [`SafeHttpClient`].
    pub fn new(broker: Option<Arc<dyn HttpCredentialBroker>>, http: Arc<SafeHttpClient>) -> Self {
        Self { broker, http }
    }

    /// Convenience constructor wiring a concrete [`ScopedHttpCredentialBroker`] (`R19`).
    pub fn with_scoped_broker(
        broker: Arc<ScopedHttpCredentialBroker>,
        http: Arc<SafeHttpClient>,
    ) -> Self {
        Self {
            broker: Some(broker),
            http,
        }
    }

    /// Keyless-only transport (credentialed adapters will fail closed with `CapabilityDenied`).
    pub fn keyless_only(http: Arc<SafeHttpClient>) -> Self {
        Self { broker: None, http }
    }

    /// Whether a credential broker is configured.
    pub fn has_broker(&self) -> bool {
        self.broker.is_some()
    }

    /// Borrow the active [`SsrfGuard`] used for pre-flight URL validation.
    pub fn guard(&self) -> &SsrfGuard {
        self.http.guard()
    }

    /// Execute an outbound search HTTP request, enforcing SSRF validation, DNS pinning via
    /// [`HttpCredentialBroker::execute_http_pinned`], and brokered [`SecretHandleId`] injection
    /// when `request.secret` is `Some(_)`.
    pub async fn send(
        &self,
        request: SearchHttpRequest<'_>,
    ) -> Result<SearchHttpReply, WebToolError> {
        let SearchHttpRequest {
            method,
            url,
            headers,
            body,
            secret,
            timeout_ms,
            epochs,
        } = request;

        let effective_timeout = Duration::from_millis(timeout_ms.max(1));

        if let Some(injection) = secret {
            // Always enforce SSRF + DNS checks with a strict timeout before dispatching
            // (even for custom SearXNG/Firecrawl endpoints).
            let validated = tokio::time::timeout(
                effective_timeout,
                self.http.guard().validate_and_resolve(&url),
            )
            .await
            .map_err(|_| {
                WebToolError::TimedOut(format!(
                    "search DNS resolution timed out after {}ms",
                    effective_timeout.as_millis()
                ))
            })??;

            if validated.pinned_addrs.is_empty() {
                return Err(WebToolError::ssrf(
                    SsrfViolationKind::DnsResolutionFailed,
                    format!(
                        "SSRF guard produced no pinned addresses for `{}`",
                        validated.host
                    ),
                ));
            }

            let broker = self.broker.as_ref().ok_or_else(|| {
                WebToolError::Sdk(SdkError::CapabilityDenied(format!(
                    "credential broker required for secret handle `{}`",
                    injection.handle
                )))
            })?;

            let mut header_map = BTreeMap::new();
            for (name, value) in headers {
                header_map.insert(name, value);
            }

            let broker_req = HttpBrokerRequest {
                method: method.as_str().to_owned(),
                url: url.to_string(),
                headers: header_map,
                body,
                secret_handle: Some(injection.handle.clone()),
                credential_header: Some(injection.header_name.clone()),
                credential_prefix: injection.prefix.clone(),
                credential_scope: injection.scope.clone(),
                redirect_policy: RedirectPolicy::DenyAll,
                timeout_ms,
                lease_epoch: epochs.lease_epoch,
                policy_epoch: epochs.policy_epoch,
                capability_epoch: epochs.capability_epoch,
            };

            let resp = broker
                .execute_http_pinned(broker_req, &validated.pinned_addrs)
                .await?;
            if resp.body.len() > MAX_SEARCH_RESPONSE_BYTES {
                return Err(WebToolError::MalformedResponse(format!(
                    "search response exceeded {MAX_SEARCH_RESPONSE_BYTES} bytes"
                )));
            }
            let resp_headers = resp.headers.into_iter().collect();
            return Ok(SearchHttpReply {
                status: resp.status,
                headers: resp_headers,
                body: resp.body,
            });
        }

        // Keyless search adapters MUST enforce RedirectPolicy::DenyAll, matching
        // WebSearchTool::declared_capabilities and the brokered search path (R13).
        let outcome = self
            .http
            .execute_with_redirect_policy(
                method,
                url,
                headers,
                body,
                Some(effective_timeout),
                Some(MAX_SEARCH_RESPONSE_BYTES),
                &FetchRedirectPolicy::DenyAll,
            )
            .await?;

        Ok(SearchHttpReply {
            status: outcome.status,
            headers: outcome.headers,
            body: outcome.body,
        })
    }
}

/// Convert a non-2xx search HTTP reply into a credential-scrubbed [`WebToolError::SearchProvider`].
pub(super) fn http_status_error(
    provider: &str,
    reply: &SearchHttpReply,
    now_unix_ms: u64,
) -> WebToolError {
    let excerpt = scrub_web_raw_body_excerpt(&reply.body);
    let retry_after_ms = reply.retry_after_ms(now_unix_ms);
    WebToolError::search_provider(
        provider,
        Some(reply.status),
        retry_after_ms,
        format!("HTTP {} from {provider}: {excerpt}", reply.status),
    )
}

/// Parse JSON body from a successful search HTTP reply.
pub(super) fn parse_json_reply(
    provider: &str,
    reply: &SearchHttpReply,
) -> Result<serde_json::Value, WebToolError> {
    serde_json::from_slice(&reply.body).map_err(|error| {
        WebToolError::search_provider(
            provider,
            Some(reply.status),
            None,
            format!("invalid JSON payload from {provider}: {error}"),
        )
    })
}

/// Compute a UTC `YYYY-MM-DD` date string representing `recency` before `now_unix_ms`.
pub(super) fn recency_start_date_iso(recency: SearchRecency, now_unix_ms: u64) -> String {
    let delta_days: u64 = match recency {
        SearchRecency::Day => 1,
        SearchRecency::Week => 7,
        SearchRecency::Month => 30,
        SearchRecency::Year => 365,
    };
    let delta_ms = delta_days.saturating_mul(86_400_000);
    let target_secs = now_unix_ms.saturating_sub(delta_ms) / 1_000;
    let days = i64::try_from(target_secs / 86_400).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Howard Hinnant's civil-from-days conversion: UTC `(year, month, day)` from Unix days.
fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let shifted = days_since_epoch.saturating_add(719_468);
    let era = shifted.div_euclid(146_097);
    let doe = shifted.rem_euclid(146_097);
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let year = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = (doy.saturating_mul(5).saturating_add(2)) / 153;
    let day = doy
        .saturating_sub((mp.saturating_mul(153).saturating_add(2)) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let adj_year = if month <= 2 {
        year.saturating_add(1)
    } else {
        year
    };
    (adj_year, month, day)
}

/// Validate a configured base URL string at adapter construction time.
pub(super) fn parse_base_url(raw: &str, provider: &str) -> Result<Url, WebToolError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).map_err(|error| {
        WebToolError::InvalidArgument(format!("invalid {provider} base URL `{raw}`: {error}"))
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(WebToolError::InvalidArgument(format!(
            "{provider} base URL must use http or https"
        )));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use async_trait::async_trait;
    use oms_contracts::HttpBrokerResponse;

    use super::*;
    use crate::ssrf::SsrfPolicy;

    /// Broker that answers every request with a body of this many spaces.
    struct FixedSizeBroker(usize);

    #[async_trait]
    impl HttpCredentialBroker for FixedSizeBroker {
        async fn execute_http(
            &self,
            req: HttpBrokerRequest,
        ) -> Result<HttpBrokerResponse, SdkError> {
            Ok(HttpBrokerResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: vec![b' '; self.0],
                final_url: req.url,
                redirect_count: 0,
            })
        }

        async fn execute_http_pinned(
            &self,
            req: HttpBrokerRequest,
            _pinned_addrs: &[SocketAddr],
        ) -> Result<HttpBrokerResponse, SdkError> {
            self.execute_http(req).await
        }
    }

    #[tokio::test]
    async fn brokered_search_replies_over_the_size_limit_are_refused() {
        let secret = SecretInjection::bearer(SecretHandleId::new("search-key").unwrap());

        for (body_len, accepted) in [
            (MAX_SEARCH_RESPONSE_BYTES, true),
            (MAX_SEARCH_RESPONSE_BYTES + 1, false),
        ] {
            let http = SafeHttpClient::new(SsrfGuard::new(SsrfPolicy::strict())).unwrap();
            let transport =
                SearchTransport::new(Some(Arc::new(FixedSizeBroker(body_len))), Arc::new(http));
            let reply = transport
                .send(SearchHttpRequest {
                    method: HttpMethod::Get,
                    url: Url::parse("https://93.184.216.34/search").unwrap(),
                    headers: Vec::new(),
                    body: Vec::new(),
                    secret: Some(&secret),
                    timeout_ms: 1_000,
                    epochs: SearchFencingEpochs::default(),
                })
                .await;
            assert_eq!(reply.is_ok(), accepted, "{body_len}");
        }
    }

    #[test]
    fn search_http_reply_retry_after_ms_clamps_unclamped_headers_to_cooldown_cap() {
        let cap_ms = crate::search::MAX_RATE_LIMIT_COOLDOWN_MS;
        let reply = SearchHttpReply {
            status: 429,
            headers: vec![("Retry-After".to_owned(), "12".to_owned())],
            body: Vec::new(),
        };
        assert_eq!(reply.retry_after_ms(1_700_000_000_000), Some(12_000));

        let oversized_std = SearchHttpReply {
            status: 429,
            headers: vec![("Retry-After".to_owned(), "9999999".to_owned())],
            body: Vec::new(),
        };
        assert_eq!(
            oversized_std.retry_after_ms(1_700_000_000_000),
            Some(cap_ms)
        );

        let oversized_ms = SearchHttpReply {
            status: 429,
            headers: vec![("retry-after-ms".to_owned(), "999999999".to_owned())],
            body: Vec::new(),
        };
        assert_eq!(oversized_ms.retry_after_ms(1_700_000_000_000), Some(cap_ms));
    }
}
