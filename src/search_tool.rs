//! Unified multi-provider `web_search` tool implementing [`oms_sdk::Tool`] (`P0-17`, `R19`).

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, NetworkProtocol, RedirectPolicy,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;

use crate::{
    error::scrub_web_error_message,
    extract_fencing_epochs,
    search::{
        DEFAULT_MAX_SEARCH_RESULTS, DEFAULT_SEARCH_TIMEOUT_MS, HARD_MAX_SEARCH_RESULTS,
        SearchExecutionReport, SearchProviderChain, SearchProviderId, SearchQuery, SearchRecency,
        adapters::SearchFencingEpochs,
    },
};

/// Canonical tool identifier for multi-provider web search.
pub const WEB_SEARCH_TOOL_ID: &str = "web_search";

/// Configuration knobs for [`WebSearchTool`].
#[derive(Debug, Clone)]
pub struct WebSearchToolConfig {
    /// Default result cap when the caller omits `max_results`.
    pub default_max_results: usize,
    /// Default request timeout per provider in milliseconds.
    pub default_timeout_ms: u64,
    /// Whether callers may pass an explicit `provider` selector to pin one engine.
    pub allow_provider_override: bool,
}

impl Default for WebSearchToolConfig {
    fn default() -> Self {
        Self {
            default_max_results: DEFAULT_MAX_SEARCH_RESULTS,
            default_timeout_ms: DEFAULT_SEARCH_TIMEOUT_MS,
            allow_provider_override: true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebSearchInput {
    query: String,
    #[serde(default)]
    recency: Option<SearchRecency>,
    #[serde(default)]
    include_domains: Vec<String>,
    #[serde(default)]
    exclude_domains: Vec<String>,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// Unified multi-provider `web_search` tool (`P0-17`, `R19`).
///
/// Holds ZERO raw API keys; all credentialed providers reference opaque
/// [`oms_contracts::SecretHandleId`]s resolved strictly at the transport boundary by
/// [`oms_sdk::HttpCredentialBroker`].
#[derive(Debug, Clone)]
pub struct WebSearchTool {
    chain: Arc<SearchProviderChain>,
    config: WebSearchToolConfig,
}

impl WebSearchTool {
    /// Construct a [`WebSearchTool`] wrapping a configured [`SearchProviderChain`].
    pub fn new(chain: Arc<SearchProviderChain>, config: WebSearchToolConfig) -> Self {
        Self { chain, config }
    }

    /// Borrow the underlying [`SearchProviderChain`].
    pub fn chain(&self) -> &SearchProviderChain {
        &self.chain
    }

    fn declared_capabilities(&self) -> Vec<CapabilitySpec> {
        let mut caps = Vec::new();
        for adapter in self.chain.providers() {
            let origin = adapter.endpoint_origin();
            let protocol = if origin.starts_with("https://") {
                NetworkProtocol::Https
            } else {
                NetworkProtocol::Http
            };
            caps.push(CapabilitySpec::NetworkConnect {
                origin: origin.clone(),
                protocol,
                redirect_policy: RedirectPolicy::DenyAll,
            });
            if let Some(handle) = adapter.secret_handle() {
                caps.push(CapabilitySpec::SecretUse {
                    secret_handle: handle.clone(),
                    destination_origin: origin,
                    operation: format!("web_search:{}", adapter.id()),
                });
            }
        }
        caps
    }
}

#[async_trait]
impl Tool for WebSearchTool {
    fn descriptor(&self) -> ToolDescriptor {
        let mut properties = serde_json::Map::new();
        properties.insert(
            "query".to_owned(),
            serde_json::json!({
                "type": "string",
                "minLength": 1,
                "description": "Search query string. Supports inline `site:`, `-site:`, `after:YYYY-MM-DD`, and `before:YYYY-MM-DD` directives."
            }),
        );
        properties.insert(
            "recency".to_owned(),
            serde_json::json!({
                "type": "string",
                "enum": ["day", "week", "month", "year"],
                "description": "Optional relative recency filter."
            }),
        );
        properties.insert(
            "include_domains".to_owned(),
            serde_json::json!({
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional domain allow-list restricting results to matching hosts."
            }),
        );
        properties.insert(
            "exclude_domains".to_owned(),
            serde_json::json!({
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional domain deny-list excluding matching hosts."
            }),
        );
        properties.insert(
            "max_results".to_owned(),
            serde_json::json!({
                "type": "integer",
                "minimum": 1,
                "maximum": HARD_MAX_SEARCH_RESULTS,
                "description": "Maximum number of search results to return."
            }),
        );
        properties.insert(
            "timeout_ms".to_owned(),
            serde_json::json!({
                "type": "integer",
                "minimum": 1,
                "description": "Optional per-provider timeout in milliseconds."
            }),
        );

        if self.config.allow_provider_override {
            let mut choices: Vec<serde_json::Value> =
                vec![serde_json::Value::String("auto".to_owned())];
            for adapter in self.chain.providers() {
                let id_val = serde_json::Value::String(adapter.id().as_str().to_owned());
                if !choices.contains(&id_val) {
                    choices.push(id_val);
                }
            }
            properties.insert(
                "provider".to_owned(),
                serde_json::json!({
                    "type": "string",
                    "enum": choices,
                    "description": "Optional search provider override (`auto` walks the configured fallback chain)."
                }),
            );
        }

        ToolDescriptor {
            tool_id: WEB_SEARCH_TOOL_ID.to_owned(),
            description: "Search the web via the configured multi-provider search chain with automatic 429 cooldown rotation, domain/recency filters, and brokered secret isolation.".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": properties,
                "required": ["query"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: self.declared_capabilities(),
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "web_search cancelled before execution".to_owned(),
            ));
        }

        let input: WebSearchInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid web_search arguments: {error}"))
            })?;

        let provider = match input.provider.as_deref() {
            None => None,
            Some(raw) if raw.eq_ignore_ascii_case("auto") => None,
            Some(_) if !self.config.allow_provider_override => {
                return Err(SdkError::InvalidArgument(
                    "provider override is disabled by configuration".to_owned(),
                ));
            }
            Some(raw) => {
                let parsed = SearchProviderId::parse(raw).ok_or_else(|| {
                    SdkError::InvalidArgument(format!("unknown search provider `{raw}`"))
                })?;
                Some(parsed)
            }
        };

        let (lease_epoch, policy_epoch, capability_epoch) = extract_fencing_epochs(&invocation);
        let epochs = SearchFencingEpochs {
            lease_epoch,
            policy_epoch,
            capability_epoch,
        };

        let mut search_query = SearchQuery::new(input.query)
            .with_include_domains(input.include_domains)
            .with_exclude_domains(input.exclude_domains)
            .with_max_results(input.max_results.unwrap_or(self.config.default_max_results));
        search_query.recency = input.recency;
        search_query.provider = provider;
        search_query.timeout_ms = input
            .timeout_ms
            .unwrap_or(self.config.default_timeout_ms)
            .clamp(1, 120_000);

        let safe_query = scrub_web_error_message(&search_query.query);
        ctx.progress
            .emit(format!("searching web: {safe_query}"), None, None)
            .await?;

        let report = self.chain.execute(&search_query, epochs).await?;

        ctx.progress
            .emit(
                format!(
                    "web_search answered by {} ({} results)",
                    report.response.provider,
                    report.response.results.len()
                ),
                None,
                None,
            )
            .await?;

        let text = format_search_report(&report);
        let details_json = serde_json::to_value(&report).map_err(|error| {
            SdkError::Internal(format!("failed to serialize search report: {error}"))
        })?;

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text }],
            details_json,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

fn append_fmt(out: &mut String, args: fmt::Arguments<'_>) {
    if fmt::write(out, args).is_err() {}
}

/// Render a [`SearchExecutionReport`] into clean, LLM-readable Markdown.
pub fn format_search_report(report: &SearchExecutionReport) -> String {
    let mut out = String::new();

    for note in &report.notes {
        append_fmt(&mut out, format_args!("Note: {note}\n"));
    }
    if !report.notes.is_empty() {
        out.push('\n');
    }

    if let Some(answer) = &report.response.answer {
        append_fmt(&mut out, format_args!("{answer}\n"));
        if !report.response.results.is_empty() {
            out.push_str("\n## Sources\n\n");
        }
    }

    for (idx, item) in report.response.results.iter().enumerate() {
        let rank = idx.saturating_add(1);
        match &item.published_date {
            Some(date) if !date.trim().is_empty() => {
                append_fmt(
                    &mut out,
                    format_args!("[{rank}] {} ({date})\n    {}\n", item.title, item.url),
                );
            }
            _ => {
                append_fmt(
                    &mut out,
                    format_args!("[{rank}] {}\n    {}\n", item.title, item.url),
                );
            }
        }
        if let Some(snippet) = &item.snippet {
            let clean = snippet.split_whitespace().collect::<Vec<_>>().join(" ");
            if !clean.is_empty() {
                let bounded = truncate_chars(&clean, 280);
                append_fmt(&mut out, format_args!("    {bounded}\n"));
            }
        }
    }

    if !report.response.citations.is_empty() {
        out.push_str("\n## Citations\n\n");
        for (idx, citation) in report.response.citations.iter().enumerate() {
            let rank = idx.saturating_add(1);
            append_fmt(
                &mut out,
                format_args!("[{rank}] {}\n    {}\n", citation.title, citation.url),
            );
            if let Some(cited) = &citation.cited_text {
                let clean = cited.split_whitespace().collect::<Vec<_>>().join(" ");
                if !clean.is_empty() {
                    let bounded = truncate_chars(&clean, 240);
                    append_fmt(&mut out, format_args!("    {bounded}\n"));
                }
            }
        }
    }

    if !report.response.related_questions.is_empty() {
        out.push_str("\n## Related\n\n");
        for question in &report.response.related_questions {
            append_fmt(&mut out, format_args!("- {question}\n"));
        }
    }

    out.trim_end().to_owned()
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('\u{2026}');
    out
}
