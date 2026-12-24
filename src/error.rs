//! Error types and credential-scrubbing helpers for `oms-tool-web`.

use std::fmt;

use oms_contracts::ContractError;
use oms_provider_support::scrub_error_message;
use oms_sdk::SdkError;
use thiserror::Error;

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
            detail: scrub_error_message(&detail.into()),
        }
    }

    /// Construct a scrubbed transport error.
    pub fn transport(detail: impl Into<String>) -> Self {
        Self::Transport(scrub_error_message(&detail.into()))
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
            detail: scrub_error_message(&detail.into()),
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
            other => Self::Internal(scrub_error_message(&other.to_string())),
        }
    }
}
