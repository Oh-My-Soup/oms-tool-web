//! Opt-in `Exa` `MCP` (`JSON-RPC 2.0` over `HTTP`) and `Exa` `Websets` integration for
//! `oms-tool-web` (feature `tool-web-exa`).
//!
//! # Security Guarantees (`R13`, `R19`, `B5`, `CS-37`, `CS-54`, `CS-55`)
//! - Fail-closed capability validation: empty `granted_capabilities` or missing
//!   `NetworkConnect(RedirectPolicy::DenyAll)` / `SecretUse` returns
//!   [`oms_sdk::SdkError::CapabilityDenied`] prior to `DNS` or network I/O.
//! - Opaque [`oms_contracts::SecretHandleId`] ONLY: zero raw API keys in structs, URLs, logs,
//!   `Debug` formatting, or error diagnostics.
//! - Strict `HTTPS`-only-default `IPv4`/`IPv6`/hostname `SSRF` guard rejecting loopback,
//!   `RFC 1918`, `CGNAT`, link-local/metadata, `ULA`, site-local, multicast, reserved,
//!   `IPv4`-mapped, `SIIT`, `NAT64`, `6to4`, `Teredo`, single-label, `*.internal`, `*.local`,
//!   `*.localdomain`, `*.arpa`, `metadata.*`, non-loopback `DNS` rebinding to loopback, port
//!   mismatches, and unbounded `DNS` lookups.
//! - Dispatches strictly through [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with
//!   [`oms_contracts::RedirectPolicy::DenyAll`], rejecting any response where
//!   `redirect_count > 0 || (300..=399).contains(&status)`.
//! - Bounded request, response, item, and pagination caps (`CS-37`), failing closed when
//!   `next_cursor` remains after `max_pages`.
//! - Terminal escape stripping ([`oms_sdk::sanitize_terminal_text`]) and secret scrubbing with
//!   `UTF-8`-safe truncation on every normalized result and error diagnostic (`CS-55`).

pub mod error;
mod jsonrpc;
pub mod mcp;
pub mod normalize;
pub mod ssrf;
pub mod tool;
pub mod transport;
pub mod websets;

pub use error::{
    ExaError, MAX_ERROR_DIAGNOSTIC_BYTES, MAX_ERROR_SCAN_BYTES, sanitize_and_scrub_bounded,
    sanitize_and_scrub_diagnostic, sanitize_and_scrub_url, scrub_exa_secrets,
    truncate_utf8_boundary,
};
pub use mcp::{
    DEFAULT_CODE_CONTEXT_TOKENS, DEFAULT_CONTENTS_MAX_CHARACTERS, EXA_MCP_DEFAULT_ENDPOINT,
    EXA_MCP_SECRET_OPERATION, EXA_MCP_TOOL_CODE_CONTEXT, EXA_MCP_TOOL_CONTENTS,
    EXA_MCP_TOOL_WEB_SEARCH, EXA_WEB_SEARCH_SECRET_OPERATION, ExaMcpClient,
    ExaMcpCodeContextRequest, ExaMcpConfig, ExaMcpContentsRequest, ExaMcpSearchRequest,
    ExaMcpSearchType, ExaMcpToolInfo, HARD_MAX_CODE_CONTEXT_TOKENS,
    HARD_MAX_CONTENTS_MAX_CHARACTERS, MAX_CONTENTS_URLS, MAX_MCP_QUERY_BYTES, MAX_MCP_TOOLS,
    MAX_SSE_EVENTS,
};
pub use normalize::{
    DEFAULT_MAX_HIGHLIGHT_BYTES, DEFAULT_MAX_HIGHLIGHTS_PER_ITEM, DEFAULT_MAX_NORMALIZED_ITEMS,
    DEFAULT_MAX_NORMALIZED_TOTAL_BYTES, DEFAULT_MAX_TEXT_BYTES, DEFAULT_MAX_TITLE_BYTES,
    DEFAULT_MAX_URL_BYTES, ExaNormalizationLimits, ExaPayloadKind, HARD_MAX_HIGHLIGHT_BYTES,
    HARD_MAX_HIGHLIGHTS_PER_ITEM, HARD_MAX_NORMALIZED_ITEMS, HARD_MAX_NORMALIZED_TOTAL_BYTES,
    HARD_MAX_TEXT_BYTES, HARD_MAX_TITLE_BYTES, HARD_MAX_URL_BYTES, NormalizedExaItem,
    NormalizedExaPayload, NormalizedExaWebset, normalize_exa_payload, normalize_exa_webset,
};
pub use ssrf::{ExaSsrfGuard, ExaSsrfPolicy, validate_exa_hostname, validate_exa_ip};
pub use tool::{
    EXA_MCP_TOOL_ID, EXA_WEBSETS_TOOL_ID, ExaMcpSearchAdapter, ExaMcpTool, ExaWebsetsTool,
};
pub use transport::{
    DEFAULT_EXA_TIMEOUT_MS, DEFAULT_MAX_EXA_REQUEST_BYTES, DEFAULT_MAX_EXA_RESPONSE_BYTES,
    EXA_API_KEY_HEADER, ExaAuth, ExaCallContext, ExaHttpTransport, ExaTransportLimits,
    HARD_MAX_EXA_REQUEST_BYTES, HARD_MAX_EXA_RESPONSE_BYTES, HARD_MAX_EXA_TIMEOUT_MS,
    MAX_EXA_REQUEST_HEADERS, required_exa_capabilities, verify_exa_capabilities,
};
pub use websets::{
    DEFAULT_MAX_WEBSET_PAGES, DEFAULT_MAX_WEBSET_TOTAL_ITEMS, DEFAULT_WEBSET_PAGE_LIMIT,
    EXA_WEBSETS_DEFAULT_ENDPOINT, EXA_WEBSETS_SECRET_OPERATION, ExaCreateWebsetRequest,
    ExaWebsetEnrichmentSpec, ExaWebsetItemsRequest, ExaWebsetItemsResult, ExaWebsetListRequest,
    ExaWebsetListResult, ExaWebsetSearchSpec, ExaWebsetsClient, ExaWebsetsConfig,
    HARD_MAX_WEBSET_CREATE_COUNT, HARD_MAX_WEBSET_PAGE_LIMIT, HARD_MAX_WEBSET_PAGES,
    HARD_MAX_WEBSET_TOTAL_ITEMS, MAX_CURSOR_BYTES, MAX_WEBSET_CRITERIA, MAX_WEBSET_ENRICHMENTS,
    MAX_WEBSET_ID_BYTES, MAX_WEBSET_METADATA_ENTRIES, MAX_WEBSET_QUERY_BYTES,
};
