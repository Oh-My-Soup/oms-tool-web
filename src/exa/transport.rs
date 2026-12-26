//! Fail-closed capability enforcement and `DNS`-pinned brokered `HTTP` transport for `Exa`
//! `MCP` and `Websets` clients (`R13`, `R19`, `B5`, `CS-37`, `CS-54`, `CS-55`).
//!
//! Security invariants enforced on every outbound request:
//! - Empty `granted_capabilities` or missing matching `NetworkConnect(RedirectPolicy::DenyAll)`
//!   / `SecretUse` immediately fails closed with [`SdkError::CapabilityDenied`] BEFORE any `DNS`
//!   or network I/O.
//! - Credentials are referenced strictly via opaque [`SecretHandleId`] handles injected at the
//!   transport boundary; zero raw API keys are stored in structs, URLs, logs, or errors.
//! - Dispatches strictly via [`HttpCredentialBroker::execute_http_pinned`] with
//!   [`RedirectPolicy::DenyAll`] and rejects any response with
//!   `redirect_count > 0 || (300..=399).contains(&status)`.

use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};

use oms_contracts::{
    CapabilitySpec, CredentialScope, HttpBrokerRequest, NetworkProtocol, RedirectPolicy,
    SecretHandleId,
};
use oms_sdk::{EpochSnapshot, HttpCredentialBroker, SdkError};
use url::Url;

use crate::{
    error::SsrfViolationKind,
    exa::{
        error::{ExaError, sanitize_and_scrub_diagnostic, sanitize_and_scrub_url},
        ssrf::{ExaSsrfGuard, normalize_hostname},
    },
    http::{HttpMethod, canonical_origin_str, redact_headers_for_debug},
};

/// Default maximum serialized request body bytes sent to `Exa` endpoints (`CS-37`, 256 KiB).
pub const DEFAULT_MAX_EXA_REQUEST_BYTES: usize = 256 * 1024;

/// Hard upper bound on serialized request body bytes (`CS-37`, 1 MiB).
pub const HARD_MAX_EXA_REQUEST_BYTES: usize = 1024 * 1024;

/// Default maximum response body bytes accepted from `Exa` endpoints (`CS-37`, 2 MiB).
pub const DEFAULT_MAX_EXA_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Hard upper bound on response body bytes accepted from `Exa` endpoints (`CS-37`, 4 MiB).
pub const HARD_MAX_EXA_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default per-request `Exa` timeout in milliseconds (30 seconds).
pub const DEFAULT_EXA_TIMEOUT_MS: u64 = 30_000;

/// Hard upper bound on per-request `Exa` timeout in milliseconds (120 seconds, `CS-37`).
pub const HARD_MAX_EXA_TIMEOUT_MS: u64 = 120_000;

/// Hard cap on caller-supplied headers per `Exa` request (`CS-37`).
pub const MAX_EXA_REQUEST_HEADERS: usize = 16;

/// Canonical header used for `Exa` API key injection at the credential broker boundary.
pub const EXA_API_KEY_HEADER: &str = "x-api-key";

const RESERVED_TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
    "keep-alive",
];

/// Opaque credential reference for `Exa` endpoints (`R19`, `CS-54`).
///
/// Stores ONLY an opaque [`SecretHandleId`], target header name, optional broker prefix, and
/// optional [`CredentialScope`]. Raw secret bytes never enter this struct or its `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct ExaAuth {
    secret_handle: SecretHandleId,
    credential_header: String,
    credential_prefix: Option<String>,
    credential_scope: Option<CredentialScope>,
}

impl fmt::Debug for ExaAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExaAuth")
            .field("secret_handle", &self.secret_handle)
            .field("credential_header", &self.credential_header)
            .field("has_prefix", &self.credential_prefix.is_some())
            .field("has_scope", &self.credential_scope.is_some())
            .finish()
    }
}

impl ExaAuth {
    /// Inject `secret_handle` into `x-api-key` (default `Exa` authentication header).
    pub fn api_key(secret_handle: SecretHandleId) -> Self {
        Self {
            secret_handle,
            credential_header: EXA_API_KEY_HEADER.to_owned(),
            credential_prefix: None,
            credential_scope: None,
        }
    }

    /// Inject `secret_handle` into `authorization: Bearer <secret>`.
    pub fn bearer(secret_handle: SecretHandleId) -> Self {
        Self {
            secret_handle,
            credential_header: "authorization".to_owned(),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: None,
        }
    }

    /// Inject `secret_handle` into a validated custom header with an optional prefix.
    pub fn with_header(
        secret_handle: SecretHandleId,
        credential_header: impl Into<String>,
        credential_prefix: Option<String>,
    ) -> Result<Self, ExaError> {
        let normalized = credential_header.into().trim().to_ascii_lowercase();
        validate_header_name(&normalized)?;
        if is_reserved_transport_header(&normalized) {
            return Err(ExaError::invalid_argument(format!(
                "reserved transport header `{normalized}` cannot carry credentials"
            )));
        }
        if let Some(prefix) = &credential_prefix {
            validate_header_value(prefix)?;
        }
        Ok(Self {
            secret_handle,
            credential_header: normalized,
            credential_prefix,
            credential_scope: None,
        })
    }

    /// Bind an explicit [`CredentialScope`] for strict broker scope enforcement.
    pub fn with_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }

    /// Borrow the opaque [`SecretHandleId`].
    pub const fn secret_handle(&self) -> &SecretHandleId {
        &self.secret_handle
    }

    /// Borrow the validated target header name.
    pub fn credential_header(&self) -> &str {
        &self.credential_header
    }

    /// Borrow the optional broker prefix.
    pub fn credential_prefix(&self) -> Option<&str> {
        self.credential_prefix.as_deref()
    }

    /// Borrow the optional [`CredentialScope`].
    pub const fn credential_scope(&self) -> Option<&CredentialScope> {
        self.credential_scope.as_ref()
    }
}

/// Resource bounds enforced on every outbound `Exa` HTTP call (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExaTransportLimits {
    /// Maximum serialized request payload bytes.
    pub max_request_bytes: usize,
    /// Maximum response payload bytes accepted from upstream.
    pub max_response_bytes: usize,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u64,
}

impl Default for ExaTransportLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_MAX_EXA_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_EXA_RESPONSE_BYTES,
            timeout_ms: DEFAULT_EXA_TIMEOUT_MS,
        }
    }
}

impl ExaTransportLimits {
    /// Clamp every bound into safe hard ceilings (`CS-37`).
    pub fn clamped(self) -> Self {
        Self {
            max_request_bytes: self
                .max_request_bytes
                .clamp(256, HARD_MAX_EXA_REQUEST_BYTES),
            max_response_bytes: self
                .max_response_bytes
                .clamp(256, HARD_MAX_EXA_RESPONSE_BYTES),
            timeout_ms: self.timeout_ms.clamp(1, HARD_MAX_EXA_TIMEOUT_MS),
        }
    }
}

/// Per-call security context carrying granted capabilities and fencing epochs.
#[derive(Debug, Clone, Copy)]
pub struct ExaCallContext<'a> {
    /// Capabilities granted to the active invocation (empty ALWAYS fails closed).
    pub granted_capabilities: &'a [CapabilitySpec],
    /// Fencing epochs stamped onto [`HttpBrokerRequest`].
    pub epochs: EpochSnapshot,
}

impl<'a> ExaCallContext<'a> {
    /// Construct an [`ExaCallContext`] from granted capabilities and fencing epochs.
    pub const fn new(granted_capabilities: &'a [CapabilitySpec], epochs: EpochSnapshot) -> Self {
        Self {
            granted_capabilities,
            epochs,
        }
    }
}

/// Build the canonical [`CapabilitySpec`] set required to contact `endpoint` with optional `auth`.
pub fn required_exa_capabilities(
    endpoint: &Url,
    auth: Option<&ExaAuth>,
    operation: &str,
) -> Result<Vec<CapabilitySpec>, ExaError> {
    let protocol = protocol_for_url(endpoint)?;
    let origin = canonical_origin_str(endpoint);
    let mut caps = vec![CapabilitySpec::NetworkConnect {
        origin: origin.clone(),
        protocol,
        redirect_policy: RedirectPolicy::DenyAll,
    }];
    if let Some(exa_auth) = auth {
        caps.push(CapabilitySpec::SecretUse {
            secret_handle: exa_auth.secret_handle().clone(),
            destination_origin: origin,
            operation: operation.to_owned(),
        });
    }
    Ok(caps)
}

/// Verify fail-closed that `granted_capabilities` explicitly authorizes contacting `endpoint`
/// with [`RedirectPolicy::DenyAll`] and (when `auth` is `Some`) using `auth.secret_handle()`
/// for `required_operation` (`R13`, `R19`, `B5`).
///
/// An empty `granted_capabilities` slice ALWAYS returns [`SdkError::CapabilityDenied`].
pub fn verify_exa_capabilities(
    granted_capabilities: &[CapabilitySpec],
    endpoint: &Url,
    auth: Option<&ExaAuth>,
    required_operation: &str,
) -> Result<(), SdkError> {
    verify_exa_capabilities_for_operations(
        granted_capabilities,
        endpoint,
        auth,
        &[required_operation],
    )
}

/// Verify fail-closed that `granted_capabilities` authorizes contacting `endpoint` with
/// [`RedirectPolicy::DenyAll`] and (when `auth` is `Some`) matches at least one operation tag
/// in `accepted_operations`.
pub(super) fn verify_exa_capabilities_for_operations(
    granted_capabilities: &[CapabilitySpec],
    endpoint: &Url,
    auth: Option<&ExaAuth>,
    accepted_operations: &[&str],
) -> Result<(), SdkError> {
    if granted_capabilities.is_empty() {
        return Err(SdkError::CapabilityDenied(
            "Exa request denied: granted_capabilities is empty (fail-closed)".to_owned(),
        ));
    }

    let expected_protocol = protocol_for_url(endpoint).map_err(SdkError::from)?;
    let safe_origin = canonical_origin_str(endpoint);

    let has_network_grant = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::NetworkConnect {
            origin,
            protocol,
            redirect_policy,
        } => {
            *redirect_policy == RedirectPolicy::DenyAll
                && *protocol == expected_protocol
                && origins_match(origin, endpoint)
        }
        _ => false,
    });

    if !has_network_grant {
        return Err(SdkError::CapabilityDenied(format!(
            "Exa request denied: missing NetworkConnect(RedirectPolicy::DenyAll) capability for `{safe_origin}`"
        )));
    }

    if let Some(exa_auth) = auth {
        let valid_ops: Vec<&str> = accepted_operations
            .iter()
            .map(|op| op.trim())
            .filter(|op| !op.is_empty())
            .collect();
        if valid_ops.is_empty() {
            return Err(SdkError::CapabilityDenied(
                "Exa request denied: required SecretUse operation must not be empty".to_owned(),
            ));
        }
        let has_secret_grant = granted_capabilities.iter().any(|cap| match cap {
            CapabilitySpec::SecretUse {
                secret_handle,
                destination_origin,
                operation,
            } => {
                secret_handle == exa_auth.secret_handle()
                    && origins_match(destination_origin, endpoint)
                    && valid_ops
                        .iter()
                        .any(|expected| operation.trim() == *expected)
            }
            _ => false,
        });
        if !has_secret_grant {
            return Err(SdkError::CapabilityDenied(format!(
                "Exa request denied: missing SecretUse capability for handle `{}` targeting `{safe_origin}` (operation `{}`)",
                exa_auth.secret_handle(),
                valid_ops.join("|")
            )));
        }
    }

    Ok(())
}

/// Outbound HTTP request dispatched through [`ExaHttpTransport`].
pub(super) struct ExaHttpRequest<'a> {
    pub method: HttpMethod,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub auth: Option<&'a ExaAuth>,
    pub accepted_operations: &'a [&'a str],
    pub call_ctx: ExaCallContext<'a>,
    pub timeout_ms_override: Option<u64>,
}

/// Bounded, redirect-free HTTP reply returned by [`ExaHttpTransport::send`].
#[derive(Clone)]
pub(super) struct ExaHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for ExaHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_pairs: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(key, val)| (key.clone(), val.clone()))
            .collect();
        let safe_headers = redact_headers_for_debug(&header_pairs);
        formatter
            .debug_struct("ExaHttpResponse")
            .field("status", &self.status)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl ExaHttpResponse {
    /// Return the first response header matching `name` (ASCII case-insensitive).
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, val)| val.as_str())
    }
}

/// Fail-closed `DNS`-pinned brokered HTTP transport for `Exa` `MCP` and `Websets`.
#[derive(Clone)]
pub struct ExaHttpTransport {
    broker: Arc<dyn HttpCredentialBroker>,
    ssrf_guard: ExaSsrfGuard,
    limits: ExaTransportLimits,
}

impl fmt::Debug for ExaHttpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExaHttpTransport")
            .field("ssrf_guard", &self.ssrf_guard)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl ExaHttpTransport {
    /// Construct a new [`ExaHttpTransport`] binding a broker, [`ExaSsrfGuard`], and limits.
    pub fn new(
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: ExaSsrfGuard,
        limits: ExaTransportLimits,
    ) -> Self {
        Self {
            broker,
            ssrf_guard,
            limits: limits.clamped(),
        }
    }

    /// Borrow the active [`ExaSsrfGuard`].
    pub const fn ssrf_guard(&self) -> &ExaSsrfGuard {
        &self.ssrf_guard
    }

    /// Active clamped [`ExaTransportLimits`].
    pub const fn limits(&self) -> ExaTransportLimits {
        self.limits
    }

    /// Execute one capability-checked, `SSRF`-validated, `DNS`-pinned brokered HTTP request.
    pub(super) async fn send(
        &self,
        request: ExaHttpRequest<'_>,
    ) -> Result<ExaHttpResponse, ExaError> {
        // 1. Fail closed on empty or insufficient granted_capabilities BEFORE any DNS or I/O.
        verify_exa_capabilities_for_operations(
            request.call_ctx.granted_capabilities,
            &request.url,
            request.auth,
            request.accepted_operations,
        )?;

        // 2. Enforce outbound request body and header caps before DNS resolution.
        if request.body.len() > self.limits.max_request_bytes {
            return Err(ExaError::capacity_exceeded(format!(
                "Exa request body of {} bytes exceeded limit of {} bytes",
                request.body.len(),
                self.limits.max_request_bytes
            )));
        }
        if request.headers.len() > MAX_EXA_REQUEST_HEADERS {
            return Err(ExaError::capacity_exceeded(format!(
                "Exa request headers exceeded maximum of {MAX_EXA_REQUEST_HEADERS}"
            )));
        }

        let auth_header_lower = request.auth.map(|auth| auth.credential_header().to_owned());
        let mut header_map = BTreeMap::new();
        for (name, value) in request.headers {
            let normalized = name.trim().to_ascii_lowercase();
            validate_header_name(&normalized)?;
            validate_header_value(&value)?;
            if is_reserved_transport_header(&normalized) {
                return Err(ExaError::invalid_argument(format!(
                    "reserved transport header `{normalized}` is forbidden"
                )));
            }
            if auth_header_lower
                .as_deref()
                .is_some_and(|cred| cred == normalized)
            {
                return Err(ExaError::invalid_argument(format!(
                    "caller header `{normalized}` must not collide with brokered credential header"
                )));
            }
            header_map.insert(normalized, value);
        }

        let timeout_ms = request
            .timeout_ms_override
            .unwrap_or(self.limits.timeout_ms)
            .clamp(1, HARD_MAX_EXA_TIMEOUT_MS);
        let deadline = Duration::from_millis(timeout_ms);

        // 3. Validate URL syntax, resolve DNS once under bounded timeout, and verify every IP/port.
        let validated =
            tokio::time::timeout(deadline, self.ssrf_guard.validate_and_resolve(&request.url))
                .await
                .map_err(|_| {
                    ExaError::timed_out(format!(
                        "Exa DNS resolution timed out after {timeout_ms}ms"
                    ))
                })??;

        if validated.pinned_addrs.is_empty() {
            return Err(ExaError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                "SSRF guard produced zero pinned socket addresses",
            ));
        }
        if validated
            .pinned_addrs
            .iter()
            .any(|addr| addr.port() != validated.port)
        {
            return Err(ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "pinned socket address port mismatch",
            ));
        }

        let (secret_handle, credential_header, credential_prefix, credential_scope) =
            match request.auth {
                Some(auth) => {
                    validate_header_name(auth.credential_header())?;
                    if is_reserved_transport_header(auth.credential_header()) {
                        return Err(ExaError::invalid_argument(format!(
                            "reserved transport header `{}` cannot carry credentials",
                            auth.credential_header()
                        )));
                    }
                    if let Some(prefix) = auth.credential_prefix() {
                        validate_header_value(prefix)?;
                    }
                    (
                        Some(auth.secret_handle().clone()),
                        Some(auth.credential_header().to_owned()),
                        auth.credential_prefix().map(str::to_owned),
                        auth.credential_scope().cloned(),
                    )
                }
                None => (None, None, None, None),
            };

        let broker_req = HttpBrokerRequest {
            method: request.method.as_str().to_owned(),
            url: validated.url.to_string(),
            headers: header_map,
            body: request.body,
            secret_handle,
            credential_header,
            credential_prefix,
            credential_scope,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms,
            lease_epoch: request.call_ctx.epochs.lease_epoch,
            policy_epoch: request.call_ctx.epochs.policy_epoch,
            capability_epoch: request.call_ctx.epochs.capability_epoch,
        };

        // 4. Dispatch strictly via `execute_http_pinned`; never fall back to unpinned dispatch.
        let response = tokio::time::timeout(
            deadline,
            self.broker
                .execute_http_pinned(broker_req, &validated.pinned_addrs),
        )
        .await
        .map_err(|_| {
            let (safe_url, _) = sanitize_and_scrub_url(validated.url.as_str(), 256);
            ExaError::timed_out(format!(
                "Exa HTTP request to `{safe_url}` timed out after {timeout_ms}ms"
            ))
        })?
        .map_err(ExaError::from_broker_sdk_error)?;

        // 5. Reject any redirect hop OR direct 3xx redirect status fail-closed.
        if response.redirect_count > 0 || (300..=399).contains(&response.status) {
            return Err(ExaError::redirect_denied(format!(
                "unexpected HTTP redirect (status {}, redirect_count {}) rejected under RedirectPolicy::DenyAll",
                response.status, response.redirect_count
            )));
        }

        // 6. Enforce bounded response size before downstream parsing.
        if response.body.len() > self.limits.max_response_bytes {
            return Err(ExaError::capacity_exceeded(format!(
                "Exa response body of {} bytes exceeded limit of {} bytes",
                response.body.len(),
                self.limits.max_response_bytes
            )));
        }

        Ok(ExaHttpResponse {
            status: response.status,
            headers: response.headers,
            body: response.body,
        })
    }
}

fn protocol_for_url(url: &Url) -> Result<NetworkProtocol, ExaError> {
    match url.scheme() {
        "https" => Ok(NetworkProtocol::Https),
        "http" => Ok(NetworkProtocol::Http),
        other => Err(ExaError::ssrf(
            SsrfViolationKind::DisallowedScheme,
            format!("unsupported Exa URL scheme `{other}`"),
        )),
    }
}

/// Strict canonical origin equivalence (`scheme + normalized host + effective port`).
///
/// Rejects malformed grant origins, embedded userinfo, non-root paths, queries, and fragments.
fn origins_match(granted_origin: &str, target: &Url) -> bool {
    let Ok(parsed) = Url::parse(granted_origin.trim()) else {
        return false;
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    if !matches!(parsed.path(), "" | "/") {
        return false;
    }
    let Some(granted_host) = parsed.host_str() else {
        return false;
    };
    let Some(target_host) = target.host_str() else {
        return false;
    };
    let Some(granted_port) = parsed.port_or_known_default() else {
        return false;
    };
    let Some(target_port) = target.port_or_known_default() else {
        return false;
    };
    parsed.scheme() == target.scheme()
        && normalize_hostname(granted_host) == normalize_hostname(target_host)
        && granted_port == target_port
}

fn is_reserved_transport_header(normalized_name: &str) -> bool {
    RESERVED_TRANSPORT_HEADERS.contains(&normalized_name)
}

fn validate_header_name(name: &str) -> Result<(), ExaError> {
    if name.is_empty() || name.len() > 128 {
        return Err(ExaError::invalid_argument(
            "HTTP header name must be 1..=128 bytes",
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ExaError::invalid_argument(format!(
            "HTTP header name `{}` contains forbidden characters",
            sanitize_and_scrub_diagnostic(name)
        )));
    }
    Ok(())
}

fn validate_header_value(value: &str) -> Result<(), ExaError> {
    if value.len() > 2_048 {
        return Err(ExaError::capacity_exceeded(
            "HTTP header value exceeded 2048 byte limit",
        ));
    }
    if value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0 || (byte < 0x20 && byte != b'\t'))
    {
        return Err(ExaError::invalid_argument(
            "HTTP header value contains forbidden control or CRLF characters",
        ));
    }
    Ok(())
}
