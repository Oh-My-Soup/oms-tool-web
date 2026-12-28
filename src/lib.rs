//! `oms-tool-web` — Opt-in SSRF-safe URL reader (`fetch`) and unified multi-provider
//! `web_search` tools for OMS v2 (`P0-17`, RFC-0001 §4.3, §4.4 Slot 3, R19, B5).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` (`CS-15`, `CS-64`).
//! - **Strict SSRF Protection**: Allows ONLY `http`/`https`, rejects embedded userinfo,
//!   validates DNS resolution fail-closed against loopback, RFC 1918 private, link-local /
//!   cloud metadata, CGNAT, multicast, unspecified, reserved, and IPv4-mapped/tunnel IPv6
//!   bypasses, pins resolved socket addresses to eliminate DNS rebinding, and re-validates
//!   every redirect hop with a bounded hop cap (default `<= 5`).
//! - **Bounded Resources (`CS-37`)**: Bounded response body streaming, bounded HTML DOM depth
//!   and node counts, bounded per-session cookie jar (`Domain`/`Secure`/`HttpOnly`), and bounded
//!   cooldown tables.
//! - **Credential Isolation (`R19`, `CS-54`)**: All search API keys are referenced strictly
//!   through opaque [`oms_contracts::SecretHandleId`] handles injected at the transport boundary
//!   by [`oms_sdk::HttpCredentialBroker`] / [`oms_security_runtime::ScopedHttpCredentialBroker`].
//!   Zero raw API keys are stored in tool structs or leaked in `Debug`/`Display` error output.

#![forbid(unsafe_code)]

pub mod cookies;
pub mod error;
#[cfg(feature = "tool-web-exa")]
pub mod exa;
pub mod fetch_tool;
pub mod html;
pub mod http;
pub mod search;
pub mod search_tool;
pub mod selector;
pub mod sites;
pub mod ssrf;

use std::sync::Arc;

pub use cookies::{
    CookieMetadata, MAX_COOKIE_HEADER_BYTES, MAX_COOKIES_PER_DOMAIN, MAX_COOKIES_TOTAL,
    SessionCookieJar,
};
pub use error::{SsrfViolationKind, WebToolError};
#[cfg(feature = "tool-web-exa")]
pub use exa::{
    EXA_MCP_DEFAULT_ENDPOINT, EXA_MCP_SECRET_OPERATION, EXA_MCP_TOOL_ID,
    EXA_WEBSETS_DEFAULT_ENDPOINT, EXA_WEBSETS_SECRET_OPERATION, EXA_WEBSETS_TOOL_ID, ExaAuth,
    ExaCallContext, ExaCreateWebsetRequest, ExaError, ExaHttpTransport, ExaMcpClient,
    ExaMcpCodeContextRequest, ExaMcpConfig, ExaMcpContentsRequest, ExaMcpSearchAdapter,
    ExaMcpSearchRequest, ExaMcpSearchType, ExaMcpTool, ExaMcpToolInfo, ExaNormalizationLimits,
    ExaPayloadKind, ExaSsrfGuard, ExaSsrfPolicy, ExaTransportLimits, ExaWebsetEnrichmentSpec,
    ExaWebsetItemsRequest, ExaWebsetItemsResult, ExaWebsetListRequest, ExaWebsetListResult,
    ExaWebsetSearchSpec, ExaWebsetsClient, ExaWebsetsConfig, ExaWebsetsTool, NormalizedExaItem,
    NormalizedExaPayload, NormalizedExaWebset, normalize_exa_payload, normalize_exa_webset,
    required_exa_capabilities, verify_exa_capabilities,
};
pub use fetch_tool::{
    DEFAULT_MAX_LINES, DEFAULT_MAX_OUTPUT_BYTES, FETCH_TOOL_ID, FetchConfig, FetchDetails,
    FetchOutput, FetchTool, HARD_MAX_LINES, HARD_MAX_OUTPUT_BYTES,
};
pub use html::{
    ConvertedHtml, DEFAULT_MAX_MARKDOWN_BYTES, HtmlConversionMode, HtmlToMarkdownOptions,
    decode_html_entities, html_to_markdown, looks_like_html,
};
pub use http::{
    DEFAULT_MAX_REDIRECT_HOPS, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_USER_AGENT, FetchRedirectPolicy, HARD_MAX_REDIRECT_HOPS, HARD_MAX_REQUEST_TIMEOUT,
    HARD_MAX_RESPONSE_BYTES, HttpMethod, ReqwestWebHttpClient, SafeHttpClient, SafeHttpOutcome,
    WebHttpClient, WebHttpRequest, WebHttpResponse, canonical_origin_str,
};
use oms_contracts::{ContractSlot, TrustClass};
use oms_sdk::{RpcToolServer, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use search::{
    CooldownTracker, DEFAULT_MAX_SEARCH_RESULTS, DEFAULT_RATE_LIMIT_COOLDOWN_MS,
    DEFAULT_SEARCH_TIMEOUT_MS, HARD_MAX_SEARCH_RESULTS, MAX_COOLDOWN_ENTRIES,
    MAX_RATE_LIMIT_COOLDOWN_MS, SearchCitation, SearchContext, SearchExecutionReport,
    SearchFailureDetail, SearchProviderAdapter, SearchProviderChain, SearchProviderId, SearchQuery,
    SearchRecency, SearchResponse, SearchResultItem,
    adapters::{
        MAX_SEARCH_RESPONSE_BYTES, SearchFencingEpochs, SearchHttpReply, SearchHttpRequest,
        SearchTransport, SecretInjection,
    },
    dedicated::{
        BRAVE_DEFAULT_ENDPOINT, BraveSearchAdapter, DUCKDUCKGO_HTML_ENDPOINT,
        DUCKDUCKGO_LITE_ENDPOINT, DuckDuckGoFlavor, DuckDuckGoSearchAdapter, EXA_DEFAULT_ENDPOINT,
        ExaSearchAdapter, ExaSearchMode, FIRECRAWL_DEFAULT_ENDPOINT, FirecrawlSearchAdapter,
        JINA_DEFAULT_BASE_URL, JinaSearchAdapter, KAGI_DEFAULT_ENDPOINT, KagiSearchAdapter,
        PARALLEL_DEFAULT_ENDPOINT, PERPLEXITY_DEFAULT_ENDPOINT, ParallelSearchAdapter,
        PerplexitySearchAdapter, SearxngConfig, SearxngSearchAdapter, TAVILY_DEFAULT_ENDPOINT,
        TavilySearchAdapter, parse_duckduckgo_results,
    },
    llm_native::{LlmNativeSearchAdapter, LlmNativeSearchConfig, LlmNativeSearchKind},
    query::{ParsedSearchQuery, filter_search_results, matches_domain_filters, normalize_domain},
};
pub use search_tool::{
    WEB_SEARCH_TOOL_ID, WebSearchTool, WebSearchToolConfig, format_search_report,
};
pub use selector::{
    LineRange, LineSelection, MAX_LINE_RANGES, ParsedUrlTarget, SelectedLines,
    apply_line_selection, parse_url_target, repair_collapsed_scheme,
};
pub use sites::{SiteKind, SitePlan, SiteRenderer, normalize_site_url, render_site_response};
pub use ssrf::{
    DEFAULT_DNS_TIMEOUT, DnsResolver, HARD_MAX_DNS_TIMEOUT, MAX_RESOLVED_ADDRS, SsrfGuard,
    SsrfPolicy, StaticDnsResolver, TokioDnsResolver, ValidatedEndpoint, validate_hostname,
    validate_ip,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-web";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-web`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-web`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting `fetch` and `web_search`.
pub fn build_rpc_server(
    fetch_tool: Arc<FetchTool>,
    search_tool: Arc<WebSearchTool>,
) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(fetch_tool)
        .with_tool(search_tool)
}

/// Build a ready-to-serve [`RpcToolServer`] hosting `fetch`, `web_search`, and optional
/// `exa_mcp` / `exa_websets` tools (feature `tool-web-exa`).
#[cfg(feature = "tool-web-exa")]
pub fn build_rpc_server_with_exa(
    fetch_tool: Arc<FetchTool>,
    search_tool: Arc<WebSearchTool>,
    exa_mcp_tool: Option<Arc<ExaMcpTool>>,
    exa_websets_tool: Option<Arc<ExaWebsetsTool>>,
) -> RpcToolServer {
    let mut server = build_rpc_server(fetch_tool, search_tool);
    if let Some(mcp_tool) = exa_mcp_tool {
        server = server.with_tool(mcp_tool);
    }
    if let Some(websets_tool) = exa_websets_tool {
        server = server.with_tool(websets_tool);
    }
    server
}

#[cfg(test)]
mod manifest_tests {
    use oms_contracts::{
        CapabilitySpec, ModuleManifest, ModuleTransport, NetworkProtocol, RedirectPolicy,
    };

    use super::*;

    #[test]
    fn embedded_module_manifest_parses_and_is_host_compatible() {
        let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
        manifest.check_host_compatibility().unwrap();
        assert_eq!(manifest.module_id.as_str(), MODULE_ID);
        assert_eq!(manifest.publisher_id.as_str(), PUBLISHER_ID);
        assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
        assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
        assert!(manifest.entrypoint.is_some());

        let limits = WireLimits::default();
        let info = handshake_info(&limits);
        let expected_confined = default_handshake_info(
            MODULE_ID,
            MODULE_VERSION,
            TrustClass::ConfinedNative,
            &[ContractSlot::Tool],
            &limits,
        );
        let unexpected_static = default_handshake_info(
            MODULE_ID,
            MODULE_VERSION,
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &limits,
        );
        assert_eq!(info.trust_class, expected_confined.trust_class);
        assert_ne!(info.trust_class, unexpected_static.trust_class);

        let expected_origins = [
            "https://api.search.brave.com",
            "https://api.tavily.com",
            "https://api.exa.ai",
            "https://mcp.exa.ai",
            "https://api.perplexity.ai",
            "https://kagi.com",
            "https://api.firecrawl.dev",
            "https://api.parallel.ai",
            "https://s.jina.ai",
            "https://html.duckduckgo.com",
            "https://lite.duckduckgo.com",
            "https://api.anthropic.com",
            "https://api.openai.com",
            "https://generativelanguage.googleapis.com",
            "https://api.x.ai",
            "https://openrouter.ai",
        ];

        let caps = &manifest.interfaces[0].capabilities;
        for origin in expected_origins {
            assert!(
                caps.contains(&CapabilitySpec::NetworkConnect {
                    origin: origin.to_owned(),
                    protocol: NetworkProtocol::Https,
                    redirect_policy: RedirectPolicy::DenyAll,
                }),
                "manifest missing NetworkConnect(DenyAll) capability for {origin}"
            );
        }
    }
}
