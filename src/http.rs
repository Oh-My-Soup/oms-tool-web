//! Injectable HTTP transport (`WebHttpClient`), `reqwest` (`rustls-tls`) implementation with
//! pinned DNS resolution, and SSRF-enforcing hop-by-hop redirect/cookie runner (`SafeHttpClient`).

use std::{borrow::Cow, fmt, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::RedirectPolicy as ContractRedirectPolicy;
use reqwest::{
    Method,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{HeaderName, HeaderValue},
};
use url::Url;

use crate::{
    cookies::SessionCookieJar,
    error::{WebToolError, scrub_url_for_display, scrub_web_error_message},
    ssrf::{MAX_RESOLVED_ADDRS, SsrfGuard, validate_ip},
};

/// Default redirect hop cap (`<= 5` per `P0-17`).
pub const DEFAULT_MAX_REDIRECT_HOPS: u8 = 5;

/// Hard upper bound on redirect hops (`CS-37`).
pub const HARD_MAX_REDIRECT_HOPS: u8 = 10;

/// Default maximum HTTP response body size (2 MiB, `CS-37`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Hard upper bound on HTTP response body size (16 MiB, `CS-37`).
pub const HARD_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default HTTP request timeout (30 seconds).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard upper bound on HTTP request timeout (120 seconds).
pub const HARD_MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Default `User-Agent` header advertised on web fetches.
pub const DEFAULT_USER_AGENT: &str = concat!("oms-tool-web/", env!("CARGO_PKG_VERSION"));

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-subscription-token",
    "x-goog-api-key",
    "api-key",
    "x-amz-security-token",
];

const CROSS_ORIGIN_STRIPPED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "referer",
    "host",
    "x-api-key",
    "x-subscription-token",
    "x-goog-api-key",
    "api-key",
    "x-amz-security-token",
];

const BODY_HEADERS: &[&str] = &[
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-type",
    "transfer-encoding",
];

/// Redact sensitive HTTP header values for `Debug` formatting (`CS-54`).
pub(crate) fn redact_headers_for_debug(headers: &[(String, String)]) -> Vec<(&str, Cow<'_, str>)> {
    headers
        .iter()
        .map(|(name, value)| {
            let redacted = SENSITIVE_HEADERS
                .iter()
                .any(|sensitive| name.eq_ignore_ascii_case(sensitive));
            let safe_value = if redacted {
                Cow::Borrowed("<REDACTED>")
            } else {
                Cow::Owned(scrub_web_error_message(value))
            };
            (name.as_str(), safe_value)
        })
        .collect()
}

/// Supported HTTP request methods for web fetch and search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
}

impl HttpMethod {
    /// Upper-case HTTP method token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
        }
    }

    const fn to_reqwest(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Head => Method::HEAD,
            Self::Post => Method::POST,
        }
    }
}

/// Low-level HTTP request handed to a [`WebHttpClient`] for a single non-redirected hop.
#[derive(Clone, PartialEq, Eq)]
pub struct WebHttpRequest {
    pub method: HttpMethod,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
    /// Socket addresses pre-validated by [`SsrfGuard`] so the transport connects only to
    /// verified endpoints (preventing DNS rebinding).
    pub pinned_addrs: Vec<SocketAddr>,
}

impl fmt::Debug for WebHttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_headers_for_debug(&self.headers);
        let safe_url = scrub_url_for_display(self.url.as_str());
        formatter
            .debug_struct("WebHttpRequest")
            .field("method", &self.method)
            .field("url", &safe_url)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("pinned_addrs", &self.pinned_addrs)
            .finish()
    }
}

/// Low-level HTTP response returned by a [`WebHttpClient`] for one hop.
#[derive(Clone, PartialEq, Eq)]
pub struct WebHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// `true` when the response exceeded `max_response_bytes` and was cut mid-stream (`CS-37`).
    pub truncated: bool,
}

impl fmt::Debug for WebHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_headers_for_debug(&self.headers);
        formatter
            .debug_struct("WebHttpResponse")
            .field("status", &self.status)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl WebHttpResponse {
    /// Return the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Return all header values matching `name` (ASCII case-insensitive), preserving order.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Injectable single-hop HTTP transport trait.
///
/// Implementations MUST NOT follow HTTP redirects automatically; [`SafeHttpClient`] drives
/// redirects explicitly so every hop is revalidated through [`SsrfGuard`].
#[async_trait]
pub trait WebHttpClient: Send + Sync {
    async fn send(&self, request: WebHttpRequest) -> Result<WebHttpResponse, WebToolError>;
}

/// Redirect handling policy enforced on every HTTP hop by [`SafeHttpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchRedirectPolicy {
    /// Refuse every HTTP redirect (fail closed).
    DenyAll,
    /// Follow redirects only to the exact same `scheme://host:port` origin, up to `max_hops`
    /// (default policy, up to `5` hops).
    SameOriginOnly { max_hops: u8 },
    /// Follow redirects only to explicitly allow-listed canonical origins, up to `max_hops`.
    AllowListedOrigins { origins: Vec<String>, max_hops: u8 },
    /// Follow HTTP redirects to any SSRF-validated destination, up to `max_hops`.
    ///
    /// Note: Cross-origin redirects cannot be represented in [`oms_contracts::RedirectPolicy`],
    /// so [`crate::FetchTool`] fails closed under the [`oms_sdk::Tool`] trait if configured with
    /// this policy.
    FollowValidated { max_hops: u8 },
}

impl Default for FetchRedirectPolicy {
    fn default() -> Self {
        Self::SameOriginOnly {
            max_hops: DEFAULT_MAX_REDIRECT_HOPS,
        }
    }
}

impl FetchRedirectPolicy {
    /// Maximum hops allowed under this policy (always bounded by [`HARD_MAX_REDIRECT_HOPS`]).
    pub fn max_hops(&self) -> u8 {
        match self {
            Self::DenyAll => 0,
            Self::SameOriginOnly { max_hops }
            | Self::AllowListedOrigins { max_hops, .. }
            | Self::FollowValidated { max_hops } => (*max_hops).min(HARD_MAX_REDIRECT_HOPS),
        }
    }

    /// Convert an [`oms_contracts::RedirectPolicy`] into a [`FetchRedirectPolicy`] with
    /// [`DEFAULT_MAX_REDIRECT_HOPS`] cap.
    pub fn from_contract(policy: ContractRedirectPolicy) -> Self {
        match policy {
            ContractRedirectPolicy::DenyAll => Self::DenyAll,
            ContractRedirectPolicy::SameOriginOnly => Self::SameOriginOnly {
                max_hops: DEFAULT_MAX_REDIRECT_HOPS,
            },
            ContractRedirectPolicy::AllowListedOrigins { origins } => Self::AllowListedOrigins {
                origins,
                max_hops: DEFAULT_MAX_REDIRECT_HOPS,
            },
        }
    }
}

/// Final response produced by [`SafeHttpClient::execute`] after SSRF and redirect validation.
#[derive(Clone, PartialEq, Eq)]
pub struct SafeHttpOutcome {
    pub status: u16,
    pub final_url: Url,
    pub redirect_count: u8,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}

impl fmt::Debug for SafeHttpOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_headers_for_debug(&self.headers);
        let safe_url = scrub_url_for_display(self.final_url.as_str());
        formatter
            .debug_struct("SafeHttpOutcome")
            .field("status", &self.status)
            .field("final_url", &safe_url)
            .field("redirect_count", &self.redirect_count)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl SafeHttpOutcome {
    /// First header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// SSRF-enforcing, hop-by-hop redirect-validating, cookie-aware HTTP client.
#[derive(Clone)]
pub struct SafeHttpClient {
    guard: SsrfGuard,
    transport: Arc<dyn WebHttpClient>,
    redirect_policy: FetchRedirectPolicy,
    cookie_jar: Option<SessionCookieJar>,
    max_response_bytes: usize,
    default_timeout: Duration,
}

impl fmt::Debug for SafeHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SafeHttpClient")
            .field("guard", &self.guard)
            .field("redirect_policy", &self.redirect_policy)
            .field("has_cookie_jar", &self.cookie_jar.is_some())
            .field("max_response_bytes", &self.max_response_bytes)
            .field("default_timeout", &self.default_timeout)
            .finish_non_exhaustive()
    }
}

impl SafeHttpClient {
    /// Construct a [`SafeHttpClient`] using the real [`ReqwestWebHttpClient`] (`rustls-tls`).
    pub fn new(guard: SsrfGuard) -> Result<Self, WebToolError> {
        let transport = Arc::new(ReqwestWebHttpClient::new(guard.clone())?);
        Ok(Self::with_transport(guard, transport))
    }

    /// Construct a [`SafeHttpClient`] with an injectable [`WebHttpClient`] transport.
    pub fn with_transport(guard: SsrfGuard, transport: Arc<dyn WebHttpClient>) -> Self {
        Self {
            guard,
            transport,
            redirect_policy: FetchRedirectPolicy::default(),
            cookie_jar: Some(SessionCookieJar::new()),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Configure the redirect policy enforced on every hop.
    pub fn with_redirect_policy(mut self, policy: FetchRedirectPolicy) -> Self {
        self.redirect_policy = policy;
        self
    }

    /// Attach or replace the per-session cookie jar (pass `None` to disable cookies).
    pub fn with_cookie_jar(mut self, jar: Option<SessionCookieJar>) -> Self {
        self.cookie_jar = jar;
        self
    }

    /// Override the maximum response body size (clamped to [`HARD_MAX_RESPONSE_BYTES`]).
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes.clamp(1, HARD_MAX_RESPONSE_BYTES);
        self
    }

    /// Override the default per-request timeout (clamped to [`HARD_MAX_REQUEST_TIMEOUT`]).
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_REQUEST_TIMEOUT
        } else {
            timeout.min(HARD_MAX_REQUEST_TIMEOUT)
        };
        self.default_timeout = clamped;
        self
    }

    /// Borrow the active [`SsrfGuard`].
    pub const fn guard(&self) -> &SsrfGuard {
        &self.guard
    }

    /// Borrow the active per-session cookie jar, if enabled.
    pub const fn cookie_jar(&self) -> Option<&SessionCookieJar> {
        self.cookie_jar.as_ref()
    }

    /// Borrow the configured [`FetchRedirectPolicy`].
    pub const fn redirect_policy(&self) -> &FetchRedirectPolicy {
        &self.redirect_policy
    }

    /// Execute an HTTP request with full SSRF validation, IP pinning, hop-by-hop redirect
    /// revalidation, bounded response body streaming, and per-session cookie handling.
    pub async fn execute(
        &self,
        method: HttpMethod,
        url: Url,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout_override: Option<Duration>,
        max_bytes_override: Option<usize>,
    ) -> Result<SafeHttpOutcome, WebToolError> {
        self.execute_with_redirect_policy(
            method,
            url,
            headers,
            body,
            timeout_override,
            max_bytes_override,
            &self.redirect_policy,
        )
        .await
    }

    /// Execute an HTTP request under an explicit per-call [`FetchRedirectPolicy`], enforcing the
    /// overall request deadline across DNS resolution, transport hops, and redirect revalidation.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors SafeHttpClient::execute with an explicit per-call redirect policy override"
    )]
    pub async fn execute_with_redirect_policy(
        &self,
        method: HttpMethod,
        url: Url,
        mut headers: Vec<(String, String)>,
        mut body: Vec<u8>,
        timeout_override: Option<Duration>,
        max_bytes_override: Option<usize>,
        redirect_policy: &FetchRedirectPolicy,
    ) -> Result<SafeHttpOutcome, WebToolError> {
        let timeout = timeout_override
            .filter(|dur| !dur.is_zero())
            .unwrap_or(self.default_timeout)
            .min(HARD_MAX_REQUEST_TIMEOUT);
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        let max_bytes = max_bytes_override
            .unwrap_or(self.max_response_bytes)
            .clamp(1, self.max_response_bytes);

        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            headers.push(("user-agent".to_owned(), DEFAULT_USER_AGENT.to_owned()));
        }

        let mut current_method = method;
        let initial_remaining = remaining_until_deadline(deadline, "DNS resolution")?;
        let mut endpoint =
            tokio::time::timeout(initial_remaining, self.guard.validate_and_resolve(&url))
                .await
                .map_err(|_| {
                    WebToolError::TimedOut(format!(
                        "DNS resolution timed out after {}ms",
                        timeout.as_millis()
                    ))
                })??;
        let max_hops = redirect_policy.max_hops();
        let mut redirect_count: u8 = 0;

        loop {
            let mut hop_headers = headers.clone();
            if let Some(jar) = &self.cookie_jar {
                if let Some(cookie_val) = jar.cookie_header_for(&endpoint.url) {
                    append_cookie_header(&mut hop_headers, &cookie_val);
                }
            }

            let hop_remaining = remaining_until_deadline(deadline, "HTTP request")?;
            let req = WebHttpRequest {
                method: current_method,
                url: endpoint.url.clone(),
                headers: hop_headers,
                body: body.clone(),
                timeout: hop_remaining,
                max_response_bytes: max_bytes,
                pinned_addrs: endpoint.pinned_addrs.clone(),
            };

            let resp = tokio::time::timeout(hop_remaining, self.transport.send(req))
                .await
                .map_err(|_| {
                    WebToolError::TimedOut(format!(
                        "HTTP request timed out after {}ms",
                        timeout.as_millis()
                    ))
                })??;

            if let Some(jar) = &self.cookie_jar {
                jar.store_from_headers(&endpoint.url, resp.headers_named("set-cookie"));
            }

            if !is_redirect_status(resp.status) {
                return Ok(SafeHttpOutcome {
                    status: resp.status,
                    final_url: endpoint.url,
                    redirect_count,
                    headers: resp.headers,
                    body: resp.body,
                    truncated: resp.truncated,
                });
            }

            let next_url = resolve_redirect_location(&endpoint.url, &resp)?;
            enforce_redirect_policy(
                redirect_policy,
                &endpoint.url,
                &next_url,
                redirect_count,
                max_hops,
            )?;

            // Re-run full SSRF & DNS validation on the redirect destination within the deadline!
            let dns_remaining = remaining_until_deadline(deadline, "redirect DNS resolution")?;
            let next_endpoint = tokio::time::timeout(
                dns_remaining,
                self.guard.validate_redirect_hop(&endpoint.url, &next_url),
            )
            .await
            .map_err(|_| {
                WebToolError::TimedOut(format!(
                    "redirect DNS resolution timed out after {}ms",
                    timeout.as_millis()
                ))
            })??;

            let same_origin =
                canonical_origin_str(&endpoint.url) == canonical_origin_str(&next_endpoint.url);

            if resp.status == 303
                || (matches!(resp.status, 301 | 302) && current_method == HttpMethod::Post)
            {
                current_method = HttpMethod::Get;
                body.clear();
                headers.retain(|(name, _)| {
                    !BODY_HEADERS
                        .iter()
                        .any(|drop_name| name.eq_ignore_ascii_case(drop_name))
                });
            } else if !same_origin
                && (!body.is_empty()
                    || !matches!(current_method, HttpMethod::Get | HttpMethod::Head))
            {
                return Err(WebToolError::RedirectRefused(format!(
                    "refusing to forward {} body across origins during redirect",
                    current_method.as_str()
                )));
            }

            if !same_origin {
                headers.retain(|(name, _)| {
                    !CROSS_ORIGIN_STRIPPED_HEADERS
                        .iter()
                        .any(|drop_name| name.eq_ignore_ascii_case(drop_name))
                });
            }

            endpoint = next_endpoint;
            redirect_count = redirect_count.saturating_add(1);
        }
    }
}

fn remaining_until_deadline(
    deadline: tokio::time::Instant,
    stage: &str,
) -> Result<Duration, WebToolError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(WebToolError::TimedOut(format!(
            "request deadline exceeded before {stage}"
        )));
    }
    Ok(remaining)
}

fn enforce_redirect_policy(
    redirect_policy: &FetchRedirectPolicy,
    from_url: &Url,
    next_url: &Url,
    redirect_count: u8,
    max_hops: u8,
) -> Result<(), WebToolError> {
    if matches!(redirect_policy, FetchRedirectPolicy::DenyAll) {
        return Err(WebToolError::RedirectRefused(
            "HTTP redirect denied by FetchRedirectPolicy::DenyAll".to_owned(),
        ));
    }
    if redirect_count >= max_hops {
        return Err(WebToolError::RedirectRefused(format!(
            "HTTP redirect hop limit ({max_hops}) exceeded"
        )));
    }

    let from_origin = canonical_origin_str(from_url);
    let next_origin = canonical_origin_str(next_url);

    match redirect_policy {
        FetchRedirectPolicy::DenyAll => Err(WebToolError::RedirectRefused(
            "HTTP redirect denied by policy".to_owned(),
        )),
        FetchRedirectPolicy::SameOriginOnly { .. } => {
            if from_origin != next_origin {
                return Err(WebToolError::RedirectRefused(format!(
                    "cross-origin redirect denied: `{from_origin}` -> `{next_origin}`"
                )));
            }
            Ok(())
        }
        FetchRedirectPolicy::AllowListedOrigins { origins, .. } => {
            let allowed = origins.iter().any(|candidate| {
                Url::parse(candidate)
                    .is_ok_and(|parsed| canonical_origin_str(&parsed) == next_origin)
            });
            if !allowed {
                return Err(WebToolError::RedirectRefused(format!(
                    "redirect origin `{next_origin}` is not in allow-list"
                )));
            }
            Ok(())
        }
        FetchRedirectPolicy::FollowValidated { .. } => Ok(()),
    }
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn resolve_redirect_location(current: &Url, resp: &WebHttpResponse) -> Result<Url, WebToolError> {
    let location = resp
        .header("location")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            WebToolError::RedirectRefused(
                "HTTP redirect response missing Location header".to_owned(),
            )
        })?;
    current.join(location).map_err(|error| {
        WebToolError::RedirectRefused(format!("invalid redirect Location URL: {error}"))
    })
}

fn append_cookie_header(headers: &mut Vec<(String, String)>, cookie_val: &str) {
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
    {
        if !existing.is_empty() {
            existing.push_str("; ");
        }
        existing.push_str(cookie_val);
    } else {
        headers.push(("cookie".to_owned(), cookie_val.to_owned()));
    }
}

/// Canonical `scheme://host:port` serialization of an HTTP(S) URL.
pub fn canonical_origin_str(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(0);
    format!("{}://{host}:{port}", url.scheme())
}

// ============================================================================
// Production Reqwest Transport (rustls-tls, Policy::none, no_proxy, DNS pinning)
// ============================================================================

/// DNS resolver adapter that refuses every hostname except the pinned, SSRF-validated target.
struct PinnedDnsResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let requested = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let expected = self.expected_host.clone();
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if requested != expected {
                return Err(Box::new(WebToolError::transport(format!(
                    "refusing unpinned DNS resolution for `{requested}` (expected `{expected}`)"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Fallback DNS resolver wired directly through [`SsrfGuard`] whenever no explicit pin is passed.
struct GuardedDnsResolver {
    guard: SsrfGuard,
}

impl Resolve for GuardedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let guard = self.guard.clone();
        Box::pin(async move {
            let addrs = guard
                .resolve_and_validate_host(&host, 0)
                .await
                .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Production [`WebHttpClient`] built on `reqwest` (`rustls-tls`) with implicit redirects
/// disabled, ambient proxies disabled, SSRF-pinned DNS resolution, and bounded body streaming.
#[derive(Clone)]
pub struct ReqwestWebHttpClient {
    shared_client: reqwest::Client,
    guard: SsrfGuard,
}

impl fmt::Debug for ReqwestWebHttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReqwestWebHttpClient")
            .field("guard", &self.guard)
            .finish_non_exhaustive()
    }
}

impl ReqwestWebHttpClient {
    /// Construct a new `reqwest`-backed [`WebHttpClient`] enforcing `guard` at the DNS layer.
    pub fn new(guard: SsrfGuard) -> Result<Self, WebToolError> {
        let shared_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(GuardedDnsResolver {
                guard: guard.clone(),
            }))
            .build()
            .map_err(|error| {
                WebToolError::transport(format!("failed to build reqwest client: {error}"))
            })?;
        Ok(Self {
            shared_client,
            guard,
        })
    }

    fn client_for_request(
        &self,
        request: &WebHttpRequest,
    ) -> Result<reqwest::Client, WebToolError> {
        // When connecting to a domain name with pre-validated pinned addresses, bind a per-hop
        // pinned DNS resolver so hyper connects strictly to the validated IPs (zero DNS rebinding).
        if let Some(url::Host::Domain(domain)) = request.url.host() {
            if !request.pinned_addrs.is_empty() {
                let resolver = PinnedDnsResolver {
                    expected_host: domain.trim_end_matches('.').to_ascii_lowercase(),
                    addrs: request.pinned_addrs.clone(),
                };
                return reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .dns_resolver(Arc::new(resolver))
                    .build()
                    .map_err(|error| {
                        WebToolError::transport(format!(
                            "failed to build pinned reqwest client: {error}"
                        ))
                    });
            }
        }
        Ok(self.shared_client.clone())
    }
}

#[async_trait]
impl WebHttpClient for ReqwestWebHttpClient {
    async fn send(&self, request: WebHttpRequest) -> Result<WebHttpResponse, WebToolError> {
        // Re-validate URL syntax and every caller-supplied pinned SocketAddr fail-closed even if
        // invoked directly without SafeHttpClient.
        self.guard.validate_parsed_url(&request.url)?;
        if request.pinned_addrs.len() > MAX_RESOLVED_ADDRS {
            return Err(WebToolError::InvalidArgument(format!(
                "pinned_addrs exceeds maximum bound ({} > {MAX_RESOLVED_ADDRS})",
                request.pinned_addrs.len()
            )));
        }
        for addr in &request.pinned_addrs {
            validate_ip(addr.ip(), self.guard.policy())?;
        }

        let client = self.client_for_request(&request)?;
        let mut builder = client
            .request(request.method.to_reqwest(), request.url.clone())
            .timeout(request.timeout);

        for (raw_name, raw_value) in &request.headers {
            let name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|error| {
                WebToolError::InvalidArgument(format!(
                    "invalid HTTP header name `{raw_name}`: {error}"
                ))
            })?;
            let value = HeaderValue::from_str(raw_value).map_err(|error| {
                WebToolError::InvalidArgument(format!(
                    "invalid HTTP header value for `{raw_name}`: {error}"
                ))
            })?;
            builder = builder.header(name, value);
        }

        if !request.body.is_empty() {
            builder = builder.body(request.body);
        }

        let mut response = builder.send().await.map_err(|error| {
            let scrubbed = scrub_web_error_message(&error.to_string());
            if error.is_timeout() {
                WebToolError::TimedOut(scrubbed)
            } else {
                WebToolError::Transport(scrubbed)
            }
        })?;

        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();

        let cap = request.max_response_bytes.clamp(1, HARD_MAX_RESPONSE_BYTES);
        let mut body = Vec::new();
        let mut truncated = false;

        while let Some(chunk) = response.chunk().await.map_err(|error| {
            let scrubbed = scrub_web_error_message(&error.to_string());
            if error.is_timeout() {
                WebToolError::TimedOut(scrubbed)
            } else {
                WebToolError::Transport(scrubbed)
            }
        })? {
            let remaining = cap.saturating_sub(body.len());
            if chunk.len() > remaining {
                if let Some(head) = chunk.get(..remaining) {
                    body.extend_from_slice(head);
                }
                truncated = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }

        Ok(WebHttpResponse {
            status,
            headers,
            body,
            truncated,
        })
    }
}
