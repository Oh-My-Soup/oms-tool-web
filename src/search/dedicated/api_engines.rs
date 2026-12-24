//! Dedicated API-backed search engine adapters: Brave, Tavily, Exa, Perplexity, and Kagi.

use async_trait::async_trait;
use oms_contracts::SecretHandleId;
use serde_json::{Value, json};
use url::Url;

use crate::{
    error::WebToolError,
    http::HttpMethod,
    search::{
        SearchCitation, SearchContext, SearchProviderAdapter, SearchProviderId, SearchQuery,
        SearchRecency, SearchResponse, SearchResultItem,
        adapters::{
            SearchHttpRequest, SecretInjection, http_status_error, parse_base_url,
            parse_json_reply, recency_start_date_iso,
        },
        query::ParsedSearchQuery,
    },
};

// ============================================================================
// 1. Brave Search Adapter
// ============================================================================

/// Default Brave Web Search REST endpoint.
pub const BRAVE_DEFAULT_ENDPOINT: &str = "https://api.search.brave.com/res/v1/web/search";

/// Brave Web Search API adapter (`X-Subscription-Token` injected via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct BraveSearchAdapter {
    endpoint: Url,
    secret: SecretInjection,
    safesearch: String,
}

impl BraveSearchAdapter {
    /// Construct a Brave adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "BRAVE_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(BRAVE_DEFAULT_ENDPOINT).expect("static Brave URL");
        Self {
            endpoint,
            secret: SecretInjection::header(secret_handle, "x-subscription-token"),
            safesearch: "moderate".to_owned(),
        }
    }

    /// Override the endpoint URL (e.g., for deterministic offline local mock server tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "brave")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for BraveSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Brave
    }

    fn label(&self) -> &'static str {
        "Brave"
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.secret.handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.endpoint)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let mut url = self.endpoint.clone();
        let count = query.clamped_max_results().min(20);
        let formatted_query = parsed.format_with_inline_domains();

        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("q", &formatted_query);
            pairs.append_pair("count", &count.to_string());
            pairs.append_pair("extra_snippets", "true");
            pairs.append_pair("text_decorations", "false");
            pairs.append_pair("safesearch", &self.safesearch);
            if let Some(recency) = query.recency {
                let freshness = match recency {
                    SearchRecency::Day => "pd",
                    SearchRecency::Week => "pw",
                    SearchRecency::Month => "pm",
                    SearchRecency::Year => "py",
                };
                pairs.append_pair("freshness", freshness);
            }
        }

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Get,
                url,
                headers: vec![("accept".to_owned(), "application/json".to_owned())],
                body: Vec::new(),
                secret: Some(&self.secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("brave", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("brave", &reply)?;
        let mut results = Vec::new();
        if let Some(items) = payload
            .get("web")
            .and_then(|web| web.get("results"))
            .and_then(Value::as_array)
        {
            for item in items {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                let title = item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(link)
                    .to_owned();
                let snippet = item
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let published_date = item.get("age").and_then(Value::as_str).map(str::to_owned);
                results.push(SearchResultItem {
                    title,
                    url: link.to_owned(),
                    snippet,
                    published_date,
                });
            }
        }

        Ok(SearchResponse {
            provider: SearchProviderId::Brave,
            answer: None,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

// ============================================================================
// 2. Tavily Search Adapter
// ============================================================================

/// Default Tavily Search REST endpoint.
pub const TAVILY_DEFAULT_ENDPOINT: &str = "https://api.tavily.com/search";

/// Tavily Search API adapter (`Authorization: Bearer` injected via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct TavilySearchAdapter {
    endpoint: Url,
    secret: SecretInjection,
    search_depth: String,
}

impl TavilySearchAdapter {
    /// Construct a Tavily adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "TAVILY_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(TAVILY_DEFAULT_ENDPOINT).expect("static Tavily URL");
        Self {
            endpoint,
            secret: SecretInjection::bearer(secret_handle),
            search_depth: "basic".to_owned(),
        }
    }

    /// Override the endpoint URL (e.g., for local mock tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "tavily")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for TavilySearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Tavily
    }

    fn label(&self) -> &'static str {
        "Tavily"
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.secret.handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.endpoint)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let mut body = json!({
            "query": parsed.plain_text,
            "search_depth": self.search_depth,
            "max_results": query.clamped_max_results().min(20),
            "include_answer": true,
            "include_raw_content": false,
        });

        if let Some(obj) = body.as_object_mut() {
            let include = parsed.include_hosts();
            if !include.is_empty() {
                obj.insert("include_domains".to_owned(), json!(include));
            }
            let exclude = parsed.exclude_hosts();
            if !exclude.is_empty() {
                obj.insert("exclude_domains".to_owned(), json!(exclude));
            }
            if let Some(after) = &parsed.after_date {
                obj.insert("start_date".to_owned(), json!(after));
            }
            if let Some(before) = &parsed.before_date {
                obj.insert("end_date".to_owned(), json!(before));
            }
            if let Some(recency) = query.recency {
                if parsed.after_date.is_none() && parsed.before_date.is_none() {
                    obj.insert("time_range".to_owned(), json!(recency.as_str()));
                }
            }
        }

        let body_bytes = serde_json::to_vec(&body)
            .map_err(|error| WebToolError::InvalidArgument(error.to_string()))?;

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Post,
                url: self.endpoint.clone(),
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                body: body_bytes,
                secret: Some(&self.secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("tavily", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("tavily", &reply)?;
        let answer = payload
            .get("answer")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned);

        let mut results = Vec::new();
        if let Some(items) = payload.get("results").and_then(Value::as_array) {
            for item in items {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                results.push(SearchResultItem {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or(link)
                        .to_owned(),
                    url: link.to_owned(),
                    snippet: item
                        .get("content")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    published_date: item
                        .get("published_date")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }
        }

        Ok(SearchResponse {
            provider: SearchProviderId::Tavily,
            answer,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

// ============================================================================
// 3. Exa Search Adapter
// ============================================================================

/// Default Exa Search REST endpoint.
pub const EXA_DEFAULT_ENDPOINT: &str = "https://api.exa.ai/search";

/// Exa neural search mode (`Lite` highlights or `Full` summaries).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExaSearchMode {
    #[default]
    Lite,
    Full,
}

/// Exa Search API adapter (`x-api-key` injected via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct ExaSearchAdapter {
    endpoint: Url,
    secret: SecretInjection,
    mode: ExaSearchMode,
}

impl ExaSearchAdapter {
    /// Construct an Exa adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "EXA_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(EXA_DEFAULT_ENDPOINT).expect("static Exa URL");
        Self {
            endpoint,
            secret: SecretInjection::header(secret_handle, "x-api-key"),
            mode: ExaSearchMode::Lite,
        }
    }

    /// Select Exa search mode (`Lite` vs `Full`).
    pub const fn with_mode(mut self, mode: ExaSearchMode) -> Self {
        self.mode = mode;
        self
    }

    /// Override the endpoint URL (e.g., for local mock tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "exa")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for ExaSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Exa
    }

    fn label(&self) -> &'static str {
        "Exa"
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.secret.handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.endpoint)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let mut body = match self.mode {
            ExaSearchMode::Lite => json!({
                "query": parsed.plain_text,
                "numResults": query.clamped_max_results(),
                "type": "lite",
                "contents": { "highlights": { "maxCharacters": 500 } }
            }),
            ExaSearchMode::Full => json!({
                "query": parsed.plain_text,
                "numResults": query.clamped_max_results(),
                "type": "auto",
                "contents": { "summary": { "query": parsed.plain_text } }
            }),
        };

        if let Some(obj) = body.as_object_mut() {
            let include = parsed.include_hosts();
            if !include.is_empty() {
                obj.insert("includeDomains".to_owned(), json!(include));
            }
            let exclude = parsed.exclude_hosts();
            if !exclude.is_empty() {
                obj.insert("excludeDomains".to_owned(), json!(exclude));
            }
            let start_date = parsed.after_date.clone().or_else(|| {
                query
                    .recency
                    .map(|recency| recency_start_date_iso(recency, ctx.now_unix_ms))
            });
            if let Some(date) = start_date {
                obj.insert("startPublishedDate".to_owned(), json!(date));
            }
            if let Some(before) = &parsed.before_date {
                obj.insert("endPublishedDate".to_owned(), json!(before));
            }
        }

        let body_bytes = serde_json::to_vec(&body)
            .map_err(|error| WebToolError::InvalidArgument(error.to_string()))?;

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Post,
                url: self.endpoint.clone(),
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                body: body_bytes,
                secret: Some(&self.secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("exa", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("exa", &reply)?;
        let mut results = Vec::new();
        let mut summaries = Vec::new();
        if let Some(items) = payload.get("results").and_then(Value::as_array) {
            for item in items {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                let title = item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(link)
                    .to_owned();
                let highlights = item
                    .get("highlights")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .filter(|text| !text.is_empty());
                let summary = item
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned);
                if let Some(sum) = &summary {
                    if summaries.len() < 3 {
                        summaries.push(format!("**{title}**: {sum}"));
                    }
                }
                let snippet = highlights
                    .or(summary)
                    .or_else(|| item.get("text").and_then(Value::as_str).map(str::to_owned));
                results.push(SearchResultItem {
                    title,
                    url: link.to_owned(),
                    snippet,
                    published_date: item
                        .get("publishedDate")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }
        }

        let answer = (!summaries.is_empty()).then(|| summaries.join("\n\n"));

        Ok(SearchResponse {
            provider: SearchProviderId::Exa,
            answer,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

// ============================================================================
// 4. Perplexity Search Adapter
// ============================================================================

/// Default Perplexity Chat Completions endpoint.
pub const PERPLEXITY_DEFAULT_ENDPOINT: &str = "https://api.perplexity.ai/chat/completions";

/// Perplexity Sonar API adapter (`Authorization: Bearer` injected via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct PerplexitySearchAdapter {
    endpoint: Url,
    secret: SecretInjection,
    model: String,
}

impl PerplexitySearchAdapter {
    /// Construct a Perplexity adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "PERPLEXITY_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(PERPLEXITY_DEFAULT_ENDPOINT).expect("static Perplexity URL");
        Self {
            endpoint,
            secret: SecretInjection::bearer(secret_handle),
            model: "sonar-pro".to_owned(),
        }
    }

    /// Override the Perplexity model (default `"sonar-pro"`).
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    /// Override the endpoint URL (e.g., for local mock tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "perplexity")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for PerplexitySearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Perplexity
    }

    fn label(&self) -> &'static str {
        "Perplexity"
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.secret.handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.endpoint)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let mut body = json!({
            "model": self.model,
            "messages": [
                { "role": "user", "content": parsed.plain_text }
            ],
            "stream": false,
            "return_related_questions": true,
        });

        if let Some(obj) = body.as_object_mut() {
            if let Some(recency) = query.recency {
                obj.insert("search_recency_filter".to_owned(), json!(recency.as_str()));
            }
            let mut domain_filter = parsed.include_hosts();
            for excluded in parsed.exclude_hosts() {
                domain_filter.push(format!("-{excluded}"));
            }
            domain_filter.truncate(20);
            if !domain_filter.is_empty() {
                obj.insert("search_domain_filter".to_owned(), json!(domain_filter));
            }
        }

        let body_bytes = serde_json::to_vec(&body)
            .map_err(|error| WebToolError::InvalidArgument(error.to_string()))?;

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Post,
                url: self.endpoint.clone(),
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                body: body_bytes,
                secret: Some(&self.secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("perplexity", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("perplexity", &reply)?;
        let answer = payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|choice| choice.get("message"))
            .and_then(|msg| msg.get("content"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned);

        let mut results = Vec::new();
        if let Some(search_results) = payload.get("search_results").and_then(Value::as_array) {
            for item in search_results {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                results.push(SearchResultItem {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or(link)
                        .to_owned(),
                    url: link.to_owned(),
                    snippet: item
                        .get("snippet")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    published_date: item.get("date").and_then(Value::as_str).map(str::to_owned),
                });
            }
        }

        let mut citations = Vec::new();
        if let Some(raw_citations) = payload.get("citations").and_then(Value::as_array) {
            for entry in raw_citations {
                if let Some(link) = entry.as_str() {
                    citations.push(SearchCitation {
                        title: link.to_owned(),
                        url: link.to_owned(),
                        cited_text: None,
                    });
                    if results.iter().all(|item| item.url != link) {
                        results.push(SearchResultItem {
                            title: link.to_owned(),
                            url: link.to_owned(),
                            snippet: None,
                            published_date: None,
                        });
                    }
                }
            }
        }

        let related_questions = payload
            .get("related_questions")
            .and_then(Value::as_array)
            .map_or_default(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });

        Ok(SearchResponse {
            provider: SearchProviderId::Perplexity,
            answer,
            results,
            citations,
            related_questions,
        })
    }
}

// ============================================================================
// 5. Kagi Search Adapter
// ============================================================================

/// Default Kagi V1 Search REST endpoint.
pub const KAGI_DEFAULT_ENDPOINT: &str = "https://kagi.com/api/v1/search";

/// Kagi V1 Search API adapter (`Authorization: Bearer` injected via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct KagiSearchAdapter {
    endpoint: Url,
    secret: SecretInjection,
}

impl KagiSearchAdapter {
    /// Construct a Kagi adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "KAGI_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(KAGI_DEFAULT_ENDPOINT).expect("static Kagi URL");
        Self {
            endpoint,
            secret: SecretInjection::bearer(secret_handle),
        }
    }

    /// Override the endpoint URL (e.g., for local mock tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "kagi")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for KagiSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Kagi
    }

    fn label(&self) -> &'static str {
        "Kagi"
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.secret.handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.endpoint)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let mut body = json!({
            "query": parsed.format_with_inline_domains(),
            "workflow": "search",
            "limit": query.clamped_max_results().min(40),
        });

        let after_date = parsed.after_date.clone().or_else(|| {
            query
                .recency
                .map(|recency| recency_start_date_iso(recency, ctx.now_unix_ms))
        });
        if after_date.is_some() || parsed.before_date.is_some() {
            let mut filters = serde_json::Map::new();
            if let Some(after) = after_date {
                filters.insert("after".to_owned(), json!(after));
            }
            if let Some(before) = &parsed.before_date {
                filters.insert("before".to_owned(), json!(before));
            }
            if let Some(obj) = body.as_object_mut() {
                obj.insert("filters".to_owned(), Value::Object(filters));
            }
        }

        let body_bytes = serde_json::to_vec(&body)
            .map_err(|error| WebToolError::InvalidArgument(error.to_string()))?;

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Post,
                url: self.endpoint.clone(),
                headers: vec![
                    ("content-type".to_owned(), "application/json".to_owned()),
                    ("accept".to_owned(), "application/json".to_owned()),
                ],
                body: body_bytes,
                secret: Some(&self.secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("kagi", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("kagi", &reply)?;
        let data = payload.get("data");
        let mut results = Vec::new();

        for (bucket, prefix) in [("search", None), ("news", Some("[News]"))] {
            if let Some(items) = data
                .and_then(|node| node.get(bucket))
                .and_then(Value::as_array)
            {
                for item in items {
                    let Some(link) = item.get("url").and_then(Value::as_str) else {
                        continue;
                    };
                    let base_title = item.get("title").and_then(Value::as_str).unwrap_or(link);
                    let title = match prefix {
                        Some(tag) => format!("{tag} {base_title}"),
                        None => base_title.to_owned(),
                    };
                    results.push(SearchResultItem {
                        title,
                        url: link.to_owned(),
                        snippet: item
                            .get("snippet")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        published_date: item.get("time").and_then(Value::as_str).map(str::to_owned),
                    });
                }
            }
        }

        let answer = data
            .and_then(|node| node.get("direct_answer"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("snippet").or_else(|| item.get("title")))
            .and_then(Value::as_str)
            .map(str::to_owned);

        let related_questions = data
            .and_then(|node| node.get("related_search"))
            .and_then(Value::as_array)
            .map_or_default(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("title").and_then(Value::as_str))
                    .map(str::to_owned)
                    .collect()
            });

        Ok(SearchResponse {
            provider: SearchProviderId::Kagi,
            answer,
            results,
            citations: Vec::new(),
            related_questions,
        })
    }
}
