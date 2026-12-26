//! `OMS` [`Tool`] wrappers (`exa_mcp`, `exa_websets`) and [`SearchProviderAdapter`] integration
//! for `Exa` `MCP` and `Websets` (`R13`, `R19`, `B5`, `CS-37`, `CS-55`).

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, SchedulingClass, SecretHandleId,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{EpochSnapshot, SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    error::WebToolError,
    exa::{
        error::sanitize_and_scrub_diagnostic,
        mcp::{
            DEFAULT_CODE_CONTEXT_TOKENS, DEFAULT_CONTENTS_MAX_CHARACTERS, ExaMcpClient,
            ExaMcpCodeContextRequest, ExaMcpContentsRequest, ExaMcpSearchRequest, ExaMcpSearchType,
            HARD_MAX_CODE_CONTEXT_TOKENS, HARD_MAX_CONTENTS_MAX_CHARACTERS, MAX_CONTENTS_URLS,
        },
        normalize::HARD_MAX_NORMALIZED_ITEMS,
        transport::ExaCallContext,
        websets::{
            DEFAULT_MAX_WEBSET_PAGES, DEFAULT_MAX_WEBSET_TOTAL_ITEMS, DEFAULT_WEBSET_PAGE_LIMIT,
            ExaCreateWebsetRequest, ExaWebsetEnrichmentSpec, ExaWebsetItemsRequest,
            ExaWebsetListRequest, ExaWebsetsClient, HARD_MAX_WEBSET_CREATE_COUNT,
            HARD_MAX_WEBSET_PAGE_LIMIT, HARD_MAX_WEBSET_PAGES, HARD_MAX_WEBSET_TOTAL_ITEMS,
            MAX_WEBSET_ENRICHMENTS, MAX_WEBSET_METADATA_ENTRIES,
        },
    },
    search::{
        SearchContext, SearchProviderAdapter, SearchProviderId, SearchQuery, SearchResponse,
        query::ParsedSearchQuery,
    },
};

/// Canonical tool identifier for the `Exa` `MCP` tool.
pub const EXA_MCP_TOOL_ID: &str = "exa_mcp";

/// Canonical tool identifier for the `Exa` `Websets` tool.
pub const EXA_WEBSETS_TOOL_ID: &str = "exa_websets";

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ExaMcpToolInput {
    Search {
        query: String,
        #[serde(default)]
        num_results: Option<usize>,
        #[serde(default)]
        search_type: Option<ExaMcpSearchType>,
        #[serde(default)]
        include_domains: Vec<String>,
        #[serde(default)]
        exclude_domains: Vec<String>,
        #[serde(default)]
        context_max_characters: Option<u32>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    Contents {
        urls: Vec<String>,
        #[serde(default)]
        max_characters: Option<u32>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    CodeContext {
        query: String,
        #[serde(default)]
        tokens_num: Option<u32>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    ListTools,
}

/// Structured `OMS` [`Tool`] exposing `Exa` `MCP` (`search`, `contents`, `code_context`,
/// `list_tools`) with fail-closed `granted_capabilities` enforcement.
#[derive(Debug, Clone)]
pub struct ExaMcpTool {
    client: Arc<ExaMcpClient>,
}

impl ExaMcpTool {
    /// Wrap a configured [`ExaMcpClient`] as an [`oms_sdk::Tool`].
    pub fn new(client: Arc<ExaMcpClient>) -> Self {
        Self { client }
    }

    /// Borrow the underlying [`ExaMcpClient`].
    pub fn client(&self) -> &ExaMcpClient {
        &self.client
    }
}

#[async_trait]
impl Tool for ExaMcpTool {
    fn descriptor(&self) -> ToolDescriptor {
        let required_capabilities = self.client.required_capabilities().unwrap_or_default();
        ToolDescriptor {
            tool_id: EXA_MCP_TOOL_ID.to_owned(),
            description: "Query Exa MCP over DNS-pinned brokered HTTPS for web search, page contents, code context, and tool discovery.".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["search", "contents", "code_context", "list_tools"]
                    },
                    "query": { "type": "string", "minLength": 1 },
                    "urls": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_CONTENTS_URLS,
                        "items": { "type": "string" }
                    },
                    "num_results": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": HARD_MAX_NORMALIZED_ITEMS
                    },
                    "search_type": { "type": "string", "enum": ["auto", "fast", "deep"] },
                    "include_domains": { "type": "array", "items": { "type": "string" } },
                    "exclude_domains": { "type": "array", "items": { "type": "string" } },
                    "context_max_characters": {
                        "type": "integer",
                        "minimum": 256,
                        "maximum": HARD_MAX_CONTENTS_MAX_CHARACTERS
                    },
                    "max_characters": {
                        "type": "integer",
                        "minimum": 256,
                        "maximum": HARD_MAX_CONTENTS_MAX_CHARACTERS
                    },
                    "tokens_num": {
                        "type": "integer",
                        "minimum": 1000,
                        "maximum": HARD_MAX_CODE_CONTEXT_TOKENS
                    },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                }
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities,
        }
    }

    fn invocation_capabilities(&self, _arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        self.client.required_capabilities().map_err(SdkError::from)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "exa_mcp cancelled before execution".to_owned(),
            ));
        }

        let input: ExaMcpToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(sanitize_and_scrub_diagnostic(&format!(
                    "invalid exa_mcp arguments: {err}"
                )))
            })?;

        self.client
            .verify_capabilities(&invocation.granted_capabilities)?;

        let epochs = EpochSnapshot::from_invocation(&invocation);
        let call_ctx = ExaCallContext::new(&invocation.granted_capabilities, epochs);

        match input {
            ExaMcpToolInput::Search {
                query,
                num_results,
                search_type,
                include_domains,
                exclude_domains,
                context_max_characters,
                timeout_ms,
            } => {
                let safe_query = sanitize_and_scrub_diagnostic(&query);
                ctx.progress
                    .emit(format!("exa_mcp search: {safe_query}"), None, None)
                    .await?;
                let mut req = ExaMcpSearchRequest::new(query);
                if let Some(limit) = num_results {
                    req.num_results = limit;
                }
                if let Some(kind) = search_type {
                    req.search_type = kind;
                }
                req.include_domains = include_domains;
                req.exclude_domains = exclude_domains;
                req.context_max_characters = context_max_characters;
                req.timeout_ms = timeout_ms;

                let payload = self.client.search(&req, call_ctx).await?;
                let text = payload.format_markdown();
                let details_json = serde_json::to_value(&payload).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize Exa MCP payload: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaMcpToolInput::Contents {
                urls,
                max_characters,
                timeout_ms,
            } => {
                ctx.progress
                    .emit(
                        format!("exa_mcp contents ({} urls)", urls.len()),
                        None,
                        None,
                    )
                    .await?;
                let mut req = ExaMcpContentsRequest::new(urls);
                req.max_characters = max_characters.unwrap_or(DEFAULT_CONTENTS_MAX_CHARACTERS);
                req.timeout_ms = timeout_ms;

                let payload = self.client.contents(&req, call_ctx).await?;
                let text = payload.format_markdown();
                let details_json = serde_json::to_value(&payload).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize Exa contents payload: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaMcpToolInput::CodeContext {
                query,
                tokens_num,
                timeout_ms,
            } => {
                let safe_query = sanitize_and_scrub_diagnostic(&query);
                ctx.progress
                    .emit(format!("exa_mcp code_context: {safe_query}"), None, None)
                    .await?;
                let mut req = ExaMcpCodeContextRequest::new(query);
                req.tokens_num = tokens_num.unwrap_or(DEFAULT_CODE_CONTEXT_TOKENS);
                req.timeout_ms = timeout_ms;

                let payload = self.client.code_context(&req, call_ctx).await?;
                let text = payload.format_markdown();
                let details_json = serde_json::to_value(&payload).map_err(|err| {
                    SdkError::Internal(format!(
                        "failed to serialize Exa code_context payload: {err}"
                    ))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaMcpToolInput::ListTools => {
                let tools = self.client.list_tools(call_ctx).await?;
                let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();
                let text = if names.is_empty() {
                    "No Exa MCP tools reported.".to_owned()
                } else {
                    format!("Exa MCP tools: {}", names.join(", "))
                };
                let details_json = serde_json::to_value(&tools).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize Exa MCP tool list: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ExaWebsetsToolInput {
    Create {
        query: String,
        count: usize,
        #[serde(default)]
        entity: Option<String>,
        #[serde(default)]
        criteria: Vec<String>,
        #[serde(default)]
        external_id: Option<String>,
        #[serde(default)]
        enrichments: Vec<ExaWebsetEnrichmentSpec>,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    Get {
        webset_id: String,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    List {
        #[serde(default)]
        initial_cursor: Option<String>,
        #[serde(default)]
        page_limit: Option<usize>,
        #[serde(default)]
        max_pages: Option<usize>,
        #[serde(default)]
        max_total_items: Option<usize>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    Cancel {
        webset_id: String,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    Items {
        webset_id: String,
        #[serde(default)]
        initial_cursor: Option<String>,
        #[serde(default)]
        page_limit: Option<usize>,
        #[serde(default)]
        max_pages: Option<usize>,
        #[serde(default)]
        max_total_items: Option<usize>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
}

/// Structured `OMS` [`Tool`] exposing `Exa` `Websets` (`create`, `get`, `list`, `cancel`, `items`)
/// with fail-closed `granted_capabilities` enforcement and bounded fail-closed pagination.
#[derive(Debug, Clone)]
pub struct ExaWebsetsTool {
    client: Arc<ExaWebsetsClient>,
}

impl ExaWebsetsTool {
    /// Wrap a configured [`ExaWebsetsClient`] as an [`oms_sdk::Tool`].
    pub fn new(client: Arc<ExaWebsetsClient>) -> Self {
        Self { client }
    }

    /// Borrow the underlying [`ExaWebsetsClient`].
    pub fn client(&self) -> &ExaWebsetsClient {
        &self.client
    }
}

#[async_trait]
impl Tool for ExaWebsetsTool {
    fn descriptor(&self) -> ToolDescriptor {
        let required_capabilities = self.client.required_capabilities().unwrap_or_default();
        ToolDescriptor {
            tool_id: EXA_WEBSETS_TOOL_ID.to_owned(),
            description: "Manage Exa Websets (create, get, list, cancel, items) over DNS-pinned brokered HTTPS with bounded fail-closed pagination.".to_owned(),
            input_schema_json: json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["create", "get", "list", "cancel", "items"]
                    },
                    "webset_id": { "type": "string", "minLength": 1 },
                    "query": { "type": "string", "minLength": 1 },
                    "count": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": HARD_MAX_WEBSET_CREATE_COUNT
                    },
                    "entity": { "type": "string" },
                    "criteria": { "type": "array", "items": { "type": "string" } },
                    "external_id": { "type": "string" },
                    "enrichments": {
                        "type": "array",
                        "maxItems": MAX_WEBSET_ENRICHMENTS,
                        "items": {
                            "type": "object",
                            "required": ["description"],
                            "additionalProperties": false,
                            "properties": {
                                "description": { "type": "string", "minLength": 1 },
                                "format": { "type": "string" }
                            }
                        }
                    },
                    "metadata": {
                        "type": "object",
                        "maxProperties": MAX_WEBSET_METADATA_ENTRIES,
                        "additionalProperties": { "type": "string" }
                    },
                    "initial_cursor": { "type": "string" },
                    "page_limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": HARD_MAX_WEBSET_PAGE_LIMIT
                    },
                    "max_pages": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": HARD_MAX_WEBSET_PAGES
                    },
                    "max_total_items": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": HARD_MAX_WEBSET_TOTAL_ITEMS
                    },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                }
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities,
        }
    }

    fn invocation_capabilities(&self, _arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        self.client.required_capabilities().map_err(SdkError::from)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "exa_websets cancelled before execution".to_owned(),
            ));
        }

        let input: ExaWebsetsToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(sanitize_and_scrub_diagnostic(&format!(
                    "invalid exa_websets arguments: {err}"
                )))
            })?;

        self.client
            .verify_capabilities(&invocation.granted_capabilities)?;

        let epochs = EpochSnapshot::from_invocation(&invocation);
        let call_ctx = ExaCallContext::new(&invocation.granted_capabilities, epochs);

        match input {
            ExaWebsetsToolInput::Create {
                query,
                count,
                entity,
                criteria,
                external_id,
                enrichments,
                metadata,
                timeout_ms,
            } => {
                let mut req = ExaCreateWebsetRequest::new(query, count);
                req.search.entity = entity;
                req.search.criteria = criteria;
                req.external_id = external_id;
                req.enrichments = enrichments;
                req.metadata = metadata;
                req.timeout_ms = timeout_ms;

                let webset = self.client.create_webset(&req, call_ctx).await?;
                let text = format!("Created webset `{}` (status: {})", webset.id, webset.status);
                let details_json = serde_json::to_value(&webset).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize webset: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaWebsetsToolInput::Get {
                webset_id,
                timeout_ms,
            } => {
                let webset = self
                    .client
                    .get_webset(&webset_id, call_ctx, timeout_ms)
                    .await?;
                let text = format!("Webset `{}` (status: {})", webset.id, webset.status);
                let details_json = serde_json::to_value(&webset).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize webset: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaWebsetsToolInput::Cancel {
                webset_id,
                timeout_ms,
            } => {
                let webset = self
                    .client
                    .cancel_webset(&webset_id, call_ctx, timeout_ms)
                    .await?;
                let text = format!(
                    "Cancelled webset `{}` (status: {})",
                    webset.id, webset.status
                );
                let details_json = serde_json::to_value(&webset).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize webset: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaWebsetsToolInput::List {
                initial_cursor,
                page_limit,
                max_pages,
                max_total_items,
                timeout_ms,
            } => {
                let req = ExaWebsetListRequest {
                    initial_cursor,
                    page_limit: page_limit.unwrap_or(DEFAULT_WEBSET_PAGE_LIMIT),
                    max_pages: max_pages.unwrap_or(DEFAULT_MAX_WEBSET_PAGES),
                    max_total_items: max_total_items.unwrap_or(DEFAULT_MAX_WEBSET_TOTAL_ITEMS),
                    timeout_ms,
                };
                let listed = self.client.list_websets(&req, call_ctx).await?;
                let text = format!(
                    "Listed {} webset(s) across {} page(s)",
                    listed.websets.len(),
                    listed.pages_fetched
                );
                let details_json = serde_json::to_value(&listed).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize websets list: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
            ExaWebsetsToolInput::Items {
                webset_id,
                initial_cursor,
                page_limit,
                max_pages,
                max_total_items,
                timeout_ms,
            } => {
                let req = ExaWebsetItemsRequest {
                    initial_cursor,
                    page_limit: page_limit.unwrap_or(DEFAULT_WEBSET_PAGE_LIMIT),
                    max_pages: max_pages.unwrap_or(DEFAULT_MAX_WEBSET_PAGES),
                    max_total_items: max_total_items.unwrap_or(DEFAULT_MAX_WEBSET_TOTAL_ITEMS),
                    timeout_ms,
                };
                let result = self.client.list_items(&webset_id, &req, call_ctx).await?;
                let text = result.payload.format_markdown();
                let details_json = serde_json::to_value(&result).map_err(|err| {
                    SdkError::Internal(format!("failed to serialize webset items: {err}"))
                })?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
        }
    }
}

/// Adapter wiring [`ExaMcpClient`] into `oms-tool-web`'s [`crate::search::SearchProviderChain`]
/// and [`crate::WebSearchTool`] when the `tool-web-exa` feature is enabled.
///
/// Enforces fail-closed `granted_capabilities` on every search call.
#[derive(Debug, Clone)]
pub struct ExaMcpSearchAdapter {
    client: Arc<ExaMcpClient>,
    granted_capabilities: Vec<CapabilitySpec>,
    search_type: ExaMcpSearchType,
}

impl ExaMcpSearchAdapter {
    /// Construct an [`ExaMcpSearchAdapter`] bound to explicit `granted_capabilities`.
    ///
    /// Passing an empty or insufficient `granted_capabilities` slice fails closed with
    /// [`SdkError::CapabilityDenied`] on search execution.
    pub fn new(client: Arc<ExaMcpClient>, granted_capabilities: Vec<CapabilitySpec>) -> Self {
        Self {
            client,
            granted_capabilities,
            search_type: ExaMcpSearchType::Auto,
        }
    }

    /// Select the `Exa` `MCP` search type (`Auto`, `Fast`, or `Deep`).
    pub const fn with_search_type(mut self, search_type: ExaMcpSearchType) -> Self {
        self.search_type = search_type;
        self
    }
}

#[async_trait]
impl SearchProviderAdapter for ExaMcpSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Exa
    }

    fn label(&self) -> &'static str {
        "Exa MCP"
    }

    fn is_keyless(&self) -> bool {
        self.client.config().auth().is_none()
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        self.client
            .config()
            .auth()
            .map(crate::exa::transport::ExaAuth::secret_handle)
    }

    fn endpoint_origin(&self) -> String {
        self.client.endpoint_origin()
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let mut req = ExaMcpSearchRequest::new(parsed.plain_text.clone());
        req.num_results = query.clamped_max_results();
        req.search_type = self.search_type;
        req.include_domains = parsed.include_hosts();
        req.exclude_domains = parsed.exclude_hosts();
        req.timeout_ms = Some(query.timeout_ms);

        let call_ctx = ExaCallContext::new(&self.granted_capabilities, ctx.epochs);
        let normalized = self
            .client
            .search_for_web_search(&req, call_ctx)
            .await
            .map_err(WebToolError::from)?;
        Ok(normalized.into_search_response())
    }
}
