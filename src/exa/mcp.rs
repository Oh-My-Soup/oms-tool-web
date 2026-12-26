//! `JSON-RPC 2.0` `MCP`-over-`HTTP` client for `Exa` search, contents, and code-context tools
//! (`R13`, `R19`, `B5`, `CS-37`, `CS-54`, `CS-55`).
//!
//! Dispatches strictly via [`ExaHttpTransport`] (`execute_http_pinned` + `RedirectPolicy::DenyAll`)
//! using opaque [`oms_contracts::SecretHandleId`] headers — never embedding API keys in URLs.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use oms_contracts::{CapabilitySpec, SecretHandleId};
use oms_sdk::{HttpCredentialBroker, SdkError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

pub use crate::exa::jsonrpc::MAX_SSE_EVENTS;
use crate::{
    exa::{
        error::{
            ExaError, encode_json_bounded, sanitize_and_scrub_bounded, sanitize_and_scrub_url,
        },
        jsonrpc::{
            extract_mcp_error_text, parse_json_rpc_body, parse_sse_json_rpc_response,
            sanitize_schema_value,
        },
        normalize::{ExaNormalizationLimits, NormalizedExaPayload, normalize_exa_payload},
        ssrf::ExaSsrfGuard,
        transport::{
            ExaAuth, ExaCallContext, ExaHttpRequest, ExaHttpTransport, ExaTransportLimits,
            required_exa_capabilities, verify_exa_capabilities,
        },
    },
    http::{HttpMethod, canonical_origin_str},
};

/// Canonical default `Exa` `MCP` over `HTTPS` endpoint.
pub const EXA_MCP_DEFAULT_ENDPOINT: &str = "https://mcp.exa.ai/mcp";

/// Canonical `CapabilitySpec::SecretUse` operation tag for `Exa` `MCP` requests.
pub const EXA_MCP_SECRET_OPERATION: &str = "exa_mcp";

/// `CapabilitySpec::SecretUse` operation tag emitted by [`crate::WebSearchTool`] for `Exa`.
pub const EXA_WEB_SEARCH_SECRET_OPERATION: &str = "web_search:exa";

/// `Exa` `MCP` tool name for web search.
pub const EXA_MCP_TOOL_WEB_SEARCH: &str = "web_search_exa";

/// `Exa` `MCP` tool name for URL contents / crawling.
pub const EXA_MCP_TOOL_CONTENTS: &str = "crawling_exa";

/// `Exa` `MCP` tool name for library / code context retrieval.
pub const EXA_MCP_TOOL_CODE_CONTEXT: &str = "get_code_context_exa";

/// Hard cap on `MCP` tools returned by `tools/list` (`CS-37`).
pub const MAX_MCP_TOOLS: usize = 128;

/// Hard cap on `MCP` query byte length (`CS-37`).
pub const MAX_MCP_QUERY_BYTES: usize = 4_096;

/// Hard cap on URLs submitted in a single `crawling_exa` contents request (`CS-37`).
pub const MAX_CONTENTS_URLS: usize = 16;

/// Default token budget for `get_code_context_exa`.
pub const DEFAULT_CODE_CONTEXT_TOKENS: u32 = 5_000;

/// Hard cap on token budget for `get_code_context_exa` (`CS-37`).
pub const HARD_MAX_CODE_CONTEXT_TOKENS: u32 = 50_000;

/// Default maximum characters for `crawling_exa` contents extraction.
pub const DEFAULT_CONTENTS_MAX_CHARACTERS: u32 = 8_000;

/// Hard cap on `maxCharacters` for `crawling_exa` (`CS-37`).
pub const HARD_MAX_CONTENTS_MAX_CHARACTERS: u32 = 64_000;

/// Search strategy passed to `web_search_exa`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExaMcpSearchType {
    #[default]
    Auto,
    Fast,
    Deep,
}

impl ExaMcpSearchType {
    /// Wire value expected by `web_search_exa`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fast => "fast",
            Self::Deep => "deep",
        }
    }
}

/// Request arguments for [`ExaMcpClient::search`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExaMcpSearchRequest {
    pub query: String,
    pub num_results: usize,
    pub search_type: ExaMcpSearchType,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub context_max_characters: Option<u32>,
    pub timeout_ms: Option<u64>,
}

impl ExaMcpSearchRequest {
    /// Construct a bounded `Exa` `MCP` web search request.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            num_results: 8,
            search_type: ExaMcpSearchType::Auto,
            include_domains: Vec::new(),
            exclude_domains: Vec::new(),
            context_max_characters: None,
            timeout_ms: None,
        }
    }
}

/// Request arguments for [`ExaMcpClient::contents`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExaMcpContentsRequest {
    pub urls: Vec<String>,
    pub max_characters: u32,
    pub timeout_ms: Option<u64>,
}

impl ExaMcpContentsRequest {
    /// Construct a bounded `Exa` `MCP` contents request for one or more public URLs.
    pub fn new(urls: Vec<String>) -> Self {
        Self {
            urls,
            max_characters: DEFAULT_CONTENTS_MAX_CHARACTERS,
            timeout_ms: None,
        }
    }
}

/// Request arguments for [`ExaMcpClient::code_context`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExaMcpCodeContextRequest {
    pub query: String,
    pub tokens_num: u32,
    pub timeout_ms: Option<u64>,
}

impl ExaMcpCodeContextRequest {
    /// Construct a bounded `Exa` `MCP` code-context request.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            tokens_num: DEFAULT_CODE_CONTEXT_TOKENS,
            timeout_ms: None,
        }
    }
}

/// Sanitized metadata for one `MCP` tool advertised by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExaMcpToolInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Value,
}

/// Configuration for [`ExaMcpClient`].
#[derive(Clone)]
pub struct ExaMcpConfig {
    endpoint: Url,
    auth: Option<ExaAuth>,
    secret_operation: String,
    transport_limits: ExaTransportLimits,
    normalization_limits: ExaNormalizationLimits,
}

impl fmt::Debug for ExaMcpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (safe_url, _) = sanitize_and_scrub_url(self.endpoint.as_str(), 256);
        formatter
            .debug_struct("ExaMcpConfig")
            .field("endpoint", &safe_url)
            .field("auth", &self.auth)
            .field("secret_operation", &self.secret_operation)
            .field("transport_limits", &self.transport_limits)
            .field("normalization_limits", &self.normalization_limits)
            .finish()
    }
}

impl ExaMcpConfig {
    /// Construct a default `Exa` `MCP` config targeting [`EXA_MCP_DEFAULT_ENDPOINT`] with an
    /// opaque [`SecretHandleId`] injected via `x-api-key`.
    pub fn new(secret_handle: SecretHandleId) -> Result<Self, ExaError> {
        let endpoint = Url::parse(EXA_MCP_DEFAULT_ENDPOINT)
            .map_err(|err| ExaError::invalid_argument(format!("invalid default MCP URL: {err}")))?;
        Ok(Self {
            endpoint,
            auth: Some(ExaAuth::api_key(secret_handle)),
            secret_operation: EXA_MCP_SECRET_OPERATION.to_owned(),
            transport_limits: ExaTransportLimits::default(),
            normalization_limits: ExaNormalizationLimits::default(),
        })
    }

    /// Construct a keyless `Exa` `MCP` config targeting [`EXA_MCP_DEFAULT_ENDPOINT`].
    pub fn keyless() -> Result<Self, ExaError> {
        let endpoint = Url::parse(EXA_MCP_DEFAULT_ENDPOINT)
            .map_err(|err| ExaError::invalid_argument(format!("invalid default MCP URL: {err}")))?;
        Ok(Self {
            endpoint,
            auth: None,
            secret_operation: EXA_MCP_SECRET_OPERATION.to_owned(),
            transport_limits: ExaTransportLimits::default(),
            normalization_limits: ExaNormalizationLimits::default(),
        })
    }

    /// Override the `MCP` endpoint URL (must pass [`ExaSsrfGuard`] before dispatch).
    pub fn with_endpoint(mut self, raw_url: &str) -> Result<Self, ExaError> {
        let parsed = Url::parse(raw_url.trim()).map_err(|err| {
            ExaError::invalid_argument(format!("invalid MCP endpoint URL: {err}"))
        })?;
        self.endpoint = parsed;
        Ok(self)
    }

    /// Configure explicit [`ExaAuth`] (opaque [`SecretHandleId`] only).
    pub fn with_auth(mut self, auth: Option<ExaAuth>) -> Self {
        self.auth = auth;
        self
    }

    /// Override the `CapabilitySpec::SecretUse` operation tag checked before dispatch.
    pub fn with_secret_operation(mut self, operation: impl Into<String>) -> Result<Self, ExaError> {
        let trimmed = operation.into().trim().to_owned();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(ExaError::invalid_argument(
                "secret operation must be 1..=128 bytes",
            ));
        }
        self.secret_operation = trimmed;
        Ok(self)
    }

    /// Override transport size and timeout bounds.
    pub fn with_transport_limits(mut self, limits: ExaTransportLimits) -> Self {
        self.transport_limits = limits.clamped();
        self
    }

    /// Override payload normalization bounds.
    pub fn with_normalization_limits(mut self, limits: ExaNormalizationLimits) -> Self {
        self.normalization_limits = limits.clamped();
        self
    }

    /// Borrow the configured endpoint [`Url`].
    pub const fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Borrow the configured [`ExaAuth`], if any.
    pub const fn auth(&self) -> Option<&ExaAuth> {
        self.auth.as_ref()
    }

    /// Borrow the configured `CapabilitySpec::SecretUse` operation tag.
    pub fn secret_operation(&self) -> &str {
        &self.secret_operation
    }
}

/// Fail-closed `JSON-RPC 2.0` `Exa` `MCP` client backed by [`ExaHttpTransport`].
pub struct ExaMcpClient {
    config: ExaMcpConfig,
    transport: ExaHttpTransport,
    next_request_id: AtomicU64,
}

impl fmt::Debug for ExaMcpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExaMcpClient")
            .field("config", &self.config)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl ExaMcpClient {
    /// Construct an [`ExaMcpClient`] validating `config.endpoint` immediately against `ssrf_guard`.
    pub fn new(
        config: ExaMcpConfig,
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: ExaSsrfGuard,
    ) -> Result<Self, ExaError> {
        ssrf_guard.validate_parsed_url(&config.endpoint)?;
        let transport = ExaHttpTransport::new(broker, ssrf_guard, config.transport_limits);
        Ok(Self {
            config,
            transport,
            next_request_id: AtomicU64::new(1),
        })
    }

    /// Borrow the active [`ExaMcpConfig`].
    pub const fn config(&self) -> &ExaMcpConfig {
        &self.config
    }

    /// Canonical `scheme://host:port` origin contacted by this client.
    pub fn endpoint_origin(&self) -> String {
        canonical_origin_str(&self.config.endpoint)
    }

    /// Capabilities required in `granted_capabilities` to invoke this client.
    pub fn required_capabilities(&self) -> Result<Vec<CapabilitySpec>, ExaError> {
        required_exa_capabilities(
            &self.config.endpoint,
            self.config.auth.as_ref(),
            &self.config.secret_operation,
        )
    }

    /// Verify fail-closed that `granted_capabilities` satisfies this client's required
    /// `NetworkConnect(RedirectPolicy::DenyAll)` and optional `SecretUse` capabilities.
    pub fn verify_capabilities(
        &self,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(), SdkError> {
        verify_exa_capabilities(
            granted_capabilities,
            &self.config.endpoint,
            self.config.auth.as_ref(),
            &self.config.secret_operation,
        )
    }

    /// Discover available tools via `JSON-RPC 2.0` `tools/list`.
    pub async fn list_tools(
        &self,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<Vec<ExaMcpToolInfo>, ExaError> {
        let accepted_ops = [self.config.secret_operation.as_str()];
        let result = self
            .send_json_rpc("tools/list", json!({}), call_ctx, &accepted_ops, None)
            .await?;
        let Some(raw_tools) = result.get("tools").and_then(Value::as_array) else {
            return Err(ExaError::malformed_response(
                "MCP tools/list result is missing `tools` array",
            ));
        };
        if raw_tools.len() > MAX_MCP_TOOLS {
            return Err(ExaError::capacity_exceeded(format!(
                "MCP tools/list returned {} tools, exceeding limit of {MAX_MCP_TOOLS}",
                raw_tools.len()
            )));
        }

        let mut tools = Vec::with_capacity(raw_tools.len());
        for entry in raw_tools {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(raw_name) = obj.get("name").and_then(Value::as_str) else {
                continue;
            };
            let (name, _) = sanitize_and_scrub_bounded(raw_name.trim(), 128);
            if name.is_empty() {
                continue;
            }
            let description = obj
                .get("description")
                .and_then(Value::as_str)
                .map(|raw| sanitize_and_scrub_bounded(raw.trim(), 1_024).0)
                .filter(|desc| !desc.is_empty());
            let mut schema_budget = 16 * 1024usize;
            let input_schema = obj
                .get("inputSchema")
                .filter(|val| val.is_object())
                .and_then(|val| sanitize_schema_value(val, 0, &mut schema_budget))
                .unwrap_or_else(|| json!({ "type": "object" }));
            tools.push(ExaMcpToolInfo {
                name,
                description,
                input_schema,
            });
        }
        Ok(tools)
    }

    /// Execute an arbitrary `Exa` `MCP` tool via `tools/call` and normalize its payload.
    pub async fn call_tool(
        &self,
        tool_name: &str,
        arguments: Value,
        call_ctx: ExaCallContext<'_>,
        timeout_ms_override: Option<u64>,
    ) -> Result<NormalizedExaPayload, ExaError> {
        let accepted_ops = [self.config.secret_operation.as_str()];
        self.call_tool_with_operations(
            tool_name,
            arguments,
            call_ctx,
            &accepted_ops,
            timeout_ms_override,
        )
        .await
    }

    async fn call_tool_with_operations(
        &self,
        tool_name: &str,
        arguments: Value,
        call_ctx: ExaCallContext<'_>,
        accepted_operations: &[&str],
        timeout_ms_override: Option<u64>,
    ) -> Result<NormalizedExaPayload, ExaError> {
        validate_mcp_tool_name(tool_name)?;
        if !arguments.is_object() {
            return Err(ExaError::invalid_argument(
                "MCP tools/call arguments must be a JSON object",
            ));
        }

        let params = json!({
            "name": tool_name,
            "arguments": arguments,
        });
        let result = self
            .send_json_rpc(
                "tools/call",
                params,
                call_ctx,
                accepted_operations,
                timeout_ms_override,
            )
            .await?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(ExaError::tool_error(
                tool_name,
                extract_mcp_error_text(&result),
            ));
        }
        Ok(normalize_exa_payload(
            &result,
            &self.config.normalization_limits,
        ))
    }

    /// Execute `web_search_exa` over `MCP` and normalize the results.
    pub async fn search(
        &self,
        request: &ExaMcpSearchRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<NormalizedExaPayload, ExaError> {
        let accepted_ops = [self.config.secret_operation.as_str()];
        self.search_with_operations(request, call_ctx, &accepted_ops)
            .await
    }

    /// Execute `web_search_exa` for [`crate::ExaMcpSearchAdapter`], accepting `SecretUse` grants
    /// scoped to either this client's configured operation or [`EXA_WEB_SEARCH_SECRET_OPERATION`].
    pub(super) async fn search_for_web_search(
        &self,
        request: &ExaMcpSearchRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<NormalizedExaPayload, ExaError> {
        let accepted_ops = [
            self.config.secret_operation.as_str(),
            EXA_WEB_SEARCH_SECRET_OPERATION,
        ];
        self.search_with_operations(request, call_ctx, &accepted_ops)
            .await
    }

    async fn search_with_operations(
        &self,
        request: &ExaMcpSearchRequest,
        call_ctx: ExaCallContext<'_>,
        accepted_operations: &[&str],
    ) -> Result<NormalizedExaPayload, ExaError> {
        let query = validate_bounded_query(&request.query, "search query")?;
        let num_results = request
            .num_results
            .clamp(1, self.config.normalization_limits.clamped().max_items);

        let mut args = Map::new();
        args.insert("query".to_owned(), json!(query));
        args.insert("numResults".to_owned(), json!(num_results));
        args.insert("type".to_owned(), json!(request.search_type.as_str()));

        if !request.include_domains.is_empty() {
            let domains = sanitize_domain_list(&request.include_domains)?;
            args.insert("includeDomains".to_owned(), json!(domains));
        }
        if !request.exclude_domains.is_empty() {
            let domains = sanitize_domain_list(&request.exclude_domains)?;
            args.insert("excludeDomains".to_owned(), json!(domains));
        }
        if let Some(max_chars) = request.context_max_characters {
            let clamped = max_chars.clamp(256, HARD_MAX_CONTENTS_MAX_CHARACTERS);
            args.insert("contextMaxCharacters".to_owned(), json!(clamped));
        }

        self.call_tool_with_operations(
            EXA_MCP_TOOL_WEB_SEARCH,
            Value::Object(args),
            call_ctx,
            accepted_operations,
            request.timeout_ms,
        )
        .await
    }

    /// Execute `crawling_exa` over `MCP` to fetch normalized page contents.
    pub async fn contents(
        &self,
        request: &ExaMcpContentsRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<NormalizedExaPayload, ExaError> {
        if request.urls.is_empty() {
            return Err(ExaError::invalid_argument(
                "Exa contents request requires at least one URL",
            ));
        }
        if request.urls.len() > MAX_CONTENTS_URLS {
            return Err(ExaError::capacity_exceeded(format!(
                "Exa contents request exceeded maximum of {MAX_CONTENTS_URLS} URLs"
            )));
        }

        let strict_guard = ExaSsrfGuard::default();
        let mut validated_urls = Vec::with_capacity(request.urls.len());
        for raw_url in &request.urls {
            let parsed = strict_guard.validate_url_syntax(raw_url)?;
            validated_urls.push(parsed.to_string());
        }

        let max_characters = request
            .max_characters
            .clamp(256, HARD_MAX_CONTENTS_MAX_CHARACTERS);
        let args = if validated_urls.len() == 1 {
            json!({
                "url": validated_urls.first().cloned().unwrap_or_default(),
                "maxCharacters": max_characters,
            })
        } else {
            json!({
                "urls": validated_urls,
                "maxCharacters": max_characters,
            })
        };

        self.call_tool(EXA_MCP_TOOL_CONTENTS, args, call_ctx, request.timeout_ms)
            .await
    }

    /// Execute `get_code_context_exa` over `MCP` for API/library code context retrieval.
    pub async fn code_context(
        &self,
        request: &ExaMcpCodeContextRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<NormalizedExaPayload, ExaError> {
        let query = validate_bounded_query(&request.query, "code-context query")?;
        let tokens_num = request
            .tokens_num
            .clamp(1_000, HARD_MAX_CODE_CONTEXT_TOKENS);
        let args = json!({
            "query": query,
            "tokensNum": tokens_num,
        });
        self.call_tool(
            EXA_MCP_TOOL_CODE_CONTEXT,
            args,
            call_ctx,
            request.timeout_ms,
        )
        .await
    }

    fn allocate_request_id(&self) -> Result<String, ExaError> {
        let current = self
            .next_request_id
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |id| id.checked_add(1))
            .map_err(|_| ExaError::capacity_exceeded("MCP request ID counter overflowed"))?;
        Ok(format!("exa-mcp-{current}"))
    }

    async fn send_json_rpc(
        &self,
        method: &str,
        params: Value,
        call_ctx: ExaCallContext<'_>,
        accepted_operations: &[&str],
        timeout_ms_override: Option<u64>,
    ) -> Result<Value, ExaError> {
        let request_id = self.allocate_request_id()?;
        let envelope = json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        });
        let body = encode_json_bounded(
            &envelope,
            self.transport.limits().max_request_bytes,
            "Exa MCP JSON-RPC request",
        )?;

        let response = self
            .transport
            .send(ExaHttpRequest {
                method: HttpMethod::Post,
                url: self.config.endpoint.clone(),
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    (
                        "accept".to_owned(),
                        "application/json, text/event-stream".to_owned(),
                    ),
                ],
                body,
                auth: self.config.auth.as_ref(),
                accepted_operations,
                call_ctx,
                timeout_ms_override,
            })
            .await?;

        if !(200..300).contains(&response.status) {
            return Err(ExaError::http_status(response.status, &response.body));
        }

        let is_sse = response
            .header("content-type")
            .is_some_and(|val| val.to_ascii_lowercase().contains("text/event-stream"));

        if is_sse {
            parse_sse_json_rpc_response(&response.body, &request_id)
        } else {
            parse_json_rpc_body(&response.body, &request_id)
        }
    }
}

fn validate_mcp_tool_name(name: &str) -> Result<(), ExaError> {
    if name.is_empty() || name.len() > 128 {
        return Err(ExaError::invalid_argument(
            "MCP tool name must be 1..=128 bytes",
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(ExaError::invalid_argument(
            "MCP tool name contains forbidden characters",
        ));
    }
    Ok(())
}

fn validate_bounded_query<'a>(raw: &'a str, label: &str) -> Result<&'a str, ExaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ExaError::invalid_argument(format!(
            "Exa {label} must not be empty"
        )));
    }
    if trimmed.len() > MAX_MCP_QUERY_BYTES {
        return Err(ExaError::capacity_exceeded(format!(
            "Exa {label} exceeded {MAX_MCP_QUERY_BYTES} byte limit"
        )));
    }
    Ok(trimmed)
}

fn sanitize_domain_list(domains: &[String]) -> Result<Vec<String>, ExaError> {
    if domains.len() > 32 {
        return Err(ExaError::capacity_exceeded(
            "domain filter list exceeded maximum of 32 entries",
        ));
    }
    let mut out = Vec::with_capacity(domains.len());
    for raw in domains {
        let cleaned = raw.trim().to_ascii_lowercase();
        if cleaned.is_empty() || cleaned.len() > 253 {
            return Err(ExaError::invalid_argument("domain filter entry is invalid"));
        }
        if cleaned
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
        {
            return Err(ExaError::invalid_argument(
                "domain filter contains forbidden characters",
            ));
        }
        out.push(cleaned);
    }
    Ok(out)
}
