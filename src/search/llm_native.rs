//! LLM-native grounded web search configurations and adapter (`Anthropic`, `OpenAI`, `Gemini`,
//! `xAI`, `OpenRouter`).
//!
//! All API keys are referenced strictly via opaque [`oms_contracts::SecretHandleId`] through
//! [`oms_sdk::HttpCredentialBroker`] (`R19`, zero raw API keys in structs).

use async_trait::async_trait;
use oms_contracts::{CredentialScope, SecretHandleId};
use serde_json::{Value, json};
use url::Url;

use crate::{
    error::WebToolError,
    http::HttpMethod,
    search::{
        SearchCitation, SearchContext, SearchProviderAdapter, SearchProviderId, SearchQuery,
        SearchResponse, SearchResultItem,
        adapters::{
            SearchHttpRequest, SecretInjection, http_status_error, parse_base_url, parse_json_reply,
        },
        query::ParsedSearchQuery,
    },
};

/// Supported LLM-native grounded web search provider families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LlmNativeSearchKind {
    /// Anthropic Messages API with `web_search_20250305` server tool.
    Anthropic,
    /// `OpenAI` Responses API with `{ "type": "web_search" }`.
    OpenAi,
    /// Google Gemini Developer API with `googleSearch` grounding.
    Gemini,
    /// xAI Grok Responses API with `web_search` / `x_search`.
    Xai,
    /// `OpenRouter` Chat Completions API with web plugin enabled.
    OpenRouter,
}

impl LlmNativeSearchKind {
    /// Corresponding [`SearchProviderId`].
    pub const fn provider_id(self) -> SearchProviderId {
        match self {
            Self::Anthropic => SearchProviderId::Anthropic,
            Self::OpenAi => SearchProviderId::OpenAi,
            Self::Gemini => SearchProviderId::Gemini,
            Self::Xai => SearchProviderId::Xai,
            Self::OpenRouter => SearchProviderId::OpenRouter,
        }
    }

    /// Human-readable provider label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Anthropic => "Anthropic",
            Self::OpenAi => "OpenAI",
            Self::Gemini => "Gemini",
            Self::Xai => "xAI",
            Self::OpenRouter => "OpenRouter",
        }
    }

    /// Default upstream base URL for this LLM-native search provider.
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com/v1",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Gemini => "https://generativelanguage.googleapis.com/v1beta",
            Self::Xai => "https://api.x.ai/v1",
            Self::OpenRouter => "https://openrouter.ai/api/v1",
        }
    }

    /// Default model identifier used when none is explicitly configured.
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::Anthropic => "claude-sonnet-4-5",
            Self::OpenAi => "gpt-4.1-mini",
            Self::Gemini => "gemini-2.5-flash",
            Self::Xai => "grok-4-fast",
            Self::OpenRouter => "openai/gpt-4.1-mini:online",
        }
    }
}

/// Configuration for an LLM-native grounded web search adapter (`R19`: holds ONLY an opaque
/// [`SecretHandleId`], never a raw API key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmNativeSearchConfig {
    pub kind: LlmNativeSearchKind,
    pub base_url: Url,
    pub model: String,
    /// Opaque secret handle resolved at the transport boundary by [`oms_sdk::HttpCredentialBroker`].
    pub secret_handle: SecretHandleId,
    /// Optional provider instance / account scope enforced by the credential broker.
    pub credential_scope: Option<CredentialScope>,
    /// Optional maximum output tokens bound.
    pub max_output_tokens: Option<u32>,
}

impl LlmNativeSearchConfig {
    /// Construct a default configuration for `kind` using an opaque [`SecretHandleId`].
    pub fn new(kind: LlmNativeSearchKind, secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "default_base_url returns compile-time valid HTTPS URLs"
        )]
        let base_url = Url::parse(kind.default_base_url()).expect("static provider base URL");
        Self {
            kind,
            base_url,
            model: kind.default_model().to_owned(),
            secret_handle,
            credential_scope: None,
            max_output_tokens: Some(2048),
        }
    }

    /// Override the base URL (e.g. regional endpoint or offline mock server).
    pub fn with_base_url(mut self, base_url: &str) -> Result<Self, WebToolError> {
        self.base_url = parse_base_url(base_url, self.kind.label())?;
        Ok(self)
    }

    /// Override the model identifier.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    /// Attach a [`CredentialScope`] enforced by the credential broker.
    pub fn with_credential_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }

    /// Override `max_output_tokens`.
    pub const fn with_max_output_tokens(mut self, max_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_tokens;
        self
    }
}

struct PreparedLlmRequest {
    url: Url,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Brokered adapter executing grounded web search via an LLM-native provider API.
#[derive(Debug, Clone)]
pub struct LlmNativeSearchAdapter {
    config: LlmNativeSearchConfig,
}

impl LlmNativeSearchAdapter {
    /// Construct an [`LlmNativeSearchAdapter`] from validated [`LlmNativeSearchConfig`].
    pub fn new(config: LlmNativeSearchConfig) -> Self {
        Self { config }
    }

    /// Borrow the adapter configuration.
    pub const fn config(&self) -> &LlmNativeSearchConfig {
        &self.config
    }

    fn secret_injection(&self) -> SecretInjection {
        let base = match self.config.kind {
            LlmNativeSearchKind::Anthropic => {
                SecretInjection::header(self.config.secret_handle.clone(), "x-api-key")
            }
            LlmNativeSearchKind::Gemini => {
                SecretInjection::header(self.config.secret_handle.clone(), "x-goog-api-key")
            }
            LlmNativeSearchKind::OpenAi
            | LlmNativeSearchKind::Xai
            | LlmNativeSearchKind::OpenRouter => {
                SecretInjection::bearer(self.config.secret_handle.clone())
            }
        };
        match &self.config.credential_scope {
            Some(scope) => base.with_scope(scope.clone()),
            None => base,
        }
    }

    fn build_request(
        &self,
        parsed: &ParsedSearchQuery,
    ) -> Result<PreparedLlmRequest, WebToolError> {
        let base = self.config.base_url.as_str().trim_end_matches('/');
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".to_owned(), "application/json".to_owned()),
        ];

        let (url_str, body) = match self.config.kind {
            LlmNativeSearchKind::Anthropic => {
                headers.push(("anthropic-version".to_owned(), "2023-06-01".to_owned()));
                let mut tool = json!({
                    "type": "web_search_20250305",
                    "name": "web_search",
                });
                let allowed = parsed.include_hosts();
                let blocked = parsed.exclude_hosts();
                if let Some(obj) = tool.as_object_mut() {
                    if !allowed.is_empty() {
                        obj.insert("allowed_domains".to_owned(), json!(allowed));
                    } else if !blocked.is_empty() {
                        obj.insert("blocked_domains".to_owned(), json!(blocked));
                    }
                }
                let payload = json!({
                    "model": self.config.model,
                    "max_tokens": self.config.max_output_tokens.unwrap_or(2048),
                    "messages": [{ "role": "user", "content": parsed.raw }],
                    "tools": [tool],
                });
                (format!("{base}/messages"), payload)
            }
            LlmNativeSearchKind::OpenAi => {
                let mut tool = json!({ "type": "web_search" });
                let allowed = parsed.include_hosts();
                if !allowed.is_empty() {
                    if let Some(obj) = tool.as_object_mut() {
                        obj.insert("filters".to_owned(), json!({ "allowed_domains": allowed }));
                    }
                }
                let mut payload = json!({
                    "model": self.config.model,
                    "input": parsed.format_with_inline_domains(),
                    "tools": [tool],
                    "tool_choice": { "type": "web_search" },
                    "include": ["web_search_call.action.sources"],
                    "store": false,
                });
                if let (Some(tokens), Some(obj)) =
                    (self.config.max_output_tokens, payload.as_object_mut())
                {
                    obj.insert("max_output_tokens".to_owned(), json!(tokens));
                }
                (format!("{base}/responses"), payload)
            }
            LlmNativeSearchKind::Gemini => {
                let mut payload = json!({
                    "contents": [{ "role": "user", "parts": [{ "text": parsed.format_with_inline_domains() }] }],
                    "tools": [{ "googleSearch": {} }],
                });
                if let (Some(tokens), Some(obj)) =
                    (self.config.max_output_tokens, payload.as_object_mut())
                {
                    obj.insert(
                        "generationConfig".to_owned(),
                        json!({ "maxOutputTokens": tokens }),
                    );
                }
                (
                    format!("{base}/models/{}:generateContent", self.config.model),
                    payload,
                )
            }
            LlmNativeSearchKind::Xai => {
                let mut tool = json!({ "type": "web_search" });
                let allowed = parsed.include_hosts();
                let excluded = parsed.exclude_hosts();
                if let Some(obj) = tool.as_object_mut() {
                    if !allowed.is_empty() {
                        let capped: Vec<String> = allowed.into_iter().take(5).collect();
                        obj.insert("filters".to_owned(), json!({ "allowed_domains": capped }));
                    } else if !excluded.is_empty() {
                        let capped: Vec<String> = excluded.into_iter().take(5).collect();
                        obj.insert("filters".to_owned(), json!({ "excluded_domains": capped }));
                    }
                }
                let payload = json!({
                    "model": self.config.model,
                    "input": [{ "role": "user", "content": parsed.plain_text }],
                    "tools": [tool],
                    "tool_choice": "required",
                    "max_turns": 2,
                });
                (format!("{base}/responses"), payload)
            }
            LlmNativeSearchKind::OpenRouter => {
                let payload = json!({
                    "model": self.config.model,
                    "messages": [{ "role": "user", "content": parsed.format_with_inline_domains() }],
                    "plugins": [{ "id": "web" }],
                });
                (format!("{base}/chat/completions"), payload)
            }
        };

        let url = Url::parse(&url_str).map_err(|error| {
            WebToolError::InvalidArgument(format!("failed to construct LLM search URL: {error}"))
        })?;
        let bytes = serde_json::to_vec(&body)
            .map_err(|error| WebToolError::InvalidArgument(error.to_string()))?;
        Ok(PreparedLlmRequest {
            url,
            headers,
            body: bytes,
        })
    }

    fn parse_response(&self, payload: &Value) -> SearchResponse {
        match self.config.kind {
            LlmNativeSearchKind::Anthropic => parse_anthropic_search(payload),
            LlmNativeSearchKind::OpenAi => {
                parse_responses_search(payload, SearchProviderId::OpenAi)
            }
            LlmNativeSearchKind::Gemini => parse_gemini_search(payload),
            LlmNativeSearchKind::Xai => parse_responses_search(payload, SearchProviderId::Xai),
            LlmNativeSearchKind::OpenRouter => parse_openrouter_search(payload),
        }
    }
}

#[async_trait]
impl SearchProviderAdapter for LlmNativeSearchAdapter {
    fn id(&self) -> SearchProviderId {
        self.config.kind.provider_id()
    }

    fn label(&self) -> &'static str {
        self.config.kind.label()
    }

    fn is_llm_native(&self) -> bool {
        true
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.config.secret_handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.config.base_url)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let prepared = self.build_request(parsed)?;
        let secret = self.secret_injection();
        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Post,
                url: prepared.url,
                headers: prepared.headers,
                body: prepared.body,
                secret: Some(&secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error(
                self.id().as_str(),
                &reply,
                ctx.now_unix_ms,
            ));
        }

        let payload = parse_json_reply(self.id().as_str(), &reply)?;
        Ok(self.parse_response(&payload))
    }
}

fn parse_anthropic_search(payload: &Value) -> SearchResponse {
    let mut answer_parts = Vec::new();
    let mut results = Vec::new();
    let mut citations = Vec::new();

    if let Some(blocks) = payload.get("content").and_then(Value::as_array) {
        for block in blocks {
            let block_type = block
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if block_type == "text" {
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    answer_parts.push(text.to_owned());
                }
                if let Some(cits) = block.get("citations").and_then(Value::as_array) {
                    for cit in cits {
                        if let Some(link) = cit.get("url").and_then(Value::as_str) {
                            citations.push(SearchCitation {
                                title: cit
                                    .get("title")
                                    .and_then(Value::as_str)
                                    .unwrap_or(link)
                                    .to_owned(),
                                url: link.to_owned(),
                                cited_text: cit
                                    .get("cited_text")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                            });
                        }
                    }
                }
            } else if block_type == "web_search_tool_result" {
                if let Some(items) = block.get("content").and_then(Value::as_array) {
                    for item in items {
                        if let Some(link) = item.get("url").and_then(Value::as_str) {
                            results.push(SearchResultItem {
                                title: item
                                    .get("title")
                                    .and_then(Value::as_str)
                                    .unwrap_or(link)
                                    .to_owned(),
                                url: link.to_owned(),
                                snippet: None,
                                published_date: item
                                    .get("page_age")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                            });
                        }
                    }
                }
            }
        }
    }

    let answer_joined = answer_parts.join("\n").trim().to_owned();
    SearchResponse {
        provider: SearchProviderId::Anthropic,
        answer: (!answer_joined.is_empty()).then_some(answer_joined),
        results,
        citations,
        related_questions: Vec::new(),
    }
}

fn parse_responses_search(payload: &Value, provider: SearchProviderId) -> SearchResponse {
    let mut answer_parts = Vec::new();
    let mut results: Vec<SearchResultItem> = Vec::new();
    let mut citations = Vec::new();

    if let Some(output) = payload.get("output").and_then(Value::as_array) {
        for item in output {
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
            if item_type == "message" {
                if let Some(parts) = item.get("content").and_then(Value::as_array) {
                    for part in parts {
                        if let Some(text) = part.get("text").and_then(Value::as_str) {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                answer_parts.push(trimmed.to_owned());
                            }
                        }
                        if let Some(anns) = part.get("annotations").and_then(Value::as_array) {
                            for ann in anns {
                                if ann.get("type").and_then(Value::as_str) == Some("url_citation") {
                                    if let Some(link) = ann.get("url").and_then(Value::as_str) {
                                        let title = ann
                                            .get("title")
                                            .and_then(Value::as_str)
                                            .unwrap_or(link)
                                            .to_owned();
                                        citations.push(SearchCitation {
                                            title: title.clone(),
                                            url: link.to_owned(),
                                            cited_text: ann
                                                .get("cited_text")
                                                .and_then(Value::as_str)
                                                .map(str::to_owned),
                                        });
                                        if results.iter().all(|src| src.url != link) {
                                            results.push(SearchResultItem {
                                                title,
                                                url: link.to_owned(),
                                                snippet: None,
                                                published_date: None,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if item_type == "web_search_call" {
                if let Some(sources) = item
                    .get("action")
                    .and_then(|act| act.get("sources"))
                    .and_then(Value::as_array)
                {
                    for src in sources {
                        if let Some(link) = src.get("url").and_then(Value::as_str) {
                            if results.iter().all(|existing| existing.url != link) {
                                results.push(SearchResultItem {
                                    title: src
                                        .get("title")
                                        .and_then(Value::as_str)
                                        .unwrap_or(link)
                                        .to_owned(),
                                    url: link.to_owned(),
                                    snippet: None,
                                    published_date: None,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let answer = if answer_parts.is_empty() {
        payload
            .get("output_text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    } else {
        Some(answer_parts.join("\n\n"))
    };

    SearchResponse {
        provider,
        answer,
        results,
        citations,
        related_questions: Vec::new(),
    }
}

fn parse_gemini_search(payload: &Value) -> SearchResponse {
    let mut answer_parts = Vec::new();
    let mut results = Vec::new();
    let mut citations = Vec::new();

    if let Some(candidate) = payload
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    {
        if let Some(parts) = candidate
            .get("content")
            .and_then(|content| content.get("parts"))
            .and_then(Value::as_array)
        {
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    answer_parts.push(text.to_owned());
                }
            }
        }

        if let Some(chunks) = candidate
            .get("groundingMetadata")
            .and_then(|meta| meta.get("groundingChunks"))
            .and_then(Value::as_array)
        {
            for chunk in chunks {
                if let Some(web) = chunk.get("web") {
                    if let Some(link) = web.get("uri").and_then(Value::as_str) {
                        let title = web
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or(link)
                            .to_owned();
                        results.push(SearchResultItem {
                            title: title.clone(),
                            url: link.to_owned(),
                            snippet: None,
                            published_date: None,
                        });
                        citations.push(SearchCitation {
                            title,
                            url: link.to_owned(),
                            cited_text: None,
                        });
                    }
                }
            }
        }
    }

    let answer_joined = answer_parts.join("").trim().to_owned();
    SearchResponse {
        provider: SearchProviderId::Gemini,
        answer: (!answer_joined.is_empty()).then_some(answer_joined),
        results,
        citations,
        related_questions: Vec::new(),
    }
}

fn parse_openrouter_search(payload: &Value) -> SearchResponse {
    let msg = payload
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|choice| choice.get("message"));

    let answer = msg
        .and_then(|node| node.get("content"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);

    let mut results = Vec::new();
    let mut citations = Vec::new();
    if let Some(anns) = msg
        .and_then(|node| node.get("annotations"))
        .and_then(Value::as_array)
    {
        for ann in anns {
            let cit = ann.get("url_citation").unwrap_or(ann);
            if let Some(link) = cit.get("url").and_then(Value::as_str) {
                let title = cit
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(link)
                    .to_owned();
                results.push(SearchResultItem {
                    title: title.clone(),
                    url: link.to_owned(),
                    snippet: cit
                        .get("content")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    published_date: None,
                });
                citations.push(SearchCitation {
                    title,
                    url: link.to_owned(),
                    cited_text: cit
                        .get("content")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }
        }
    }

    SearchResponse {
        provider: SearchProviderId::OpenRouter,
        answer,
        results,
        citations,
        related_questions: Vec::new(),
    }
}
