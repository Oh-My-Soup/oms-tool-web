//! Dedicated extraction/reader search engine adapters: Firecrawl, Parallel, and Jina.

use async_trait::async_trait;
use oms_contracts::SecretHandleId;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use url::Url;

use crate::{
    error::WebToolError,
    http::HttpMethod,
    search::{
        SearchContext, SearchProviderAdapter, SearchProviderId, SearchQuery, SearchRecency,
        SearchResponse, SearchResultItem,
        adapters::{
            SearchHttpRequest, SecretInjection, http_status_error, parse_base_url,
            parse_json_reply, recency_start_date_iso,
        },
        query::ParsedSearchQuery,
    },
};

// ============================================================================
// 1. Firecrawl Search Adapter
// ============================================================================

/// Default Firecrawl Search REST endpoint.
pub const FIRECRAWL_DEFAULT_ENDPOINT: &str = "https://api.firecrawl.dev/v1/search";

/// Firecrawl Search API adapter (`Authorization: Bearer` injected via optional [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct FirecrawlSearchAdapter {
    endpoint: Url,
    secret: Option<SecretInjection>,
}

impl FirecrawlSearchAdapter {
    /// Construct a Firecrawl adapter referencing an optional opaque [`SecretHandleId`].
    pub fn new(secret_handle: Option<SecretHandleId>) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "FIRECRAWL_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(FIRECRAWL_DEFAULT_ENDPOINT).expect("static Firecrawl URL");
        Self {
            endpoint,
            secret: secret_handle.map(SecretInjection::bearer),
        }
    }

    /// Override the Firecrawl search endpoint URL (e.g., self-hosted Firecrawl or local mock).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "firecrawl")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for FirecrawlSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Firecrawl
    }

    fn label(&self) -> &'static str {
        "Firecrawl"
    }

    fn is_keyless(&self) -> bool {
        self.secret.is_none()
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        self.secret.as_ref().map(|inj| &inj.handle)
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
            "limit": query.clamped_max_results(),
            "sources": [{ "type": "web" }],
        });
        if let Some(recency) = query.recency {
            let tbs = match recency {
                SearchRecency::Day => "qdr:d",
                SearchRecency::Week => "qdr:w",
                SearchRecency::Month => "qdr:m",
                SearchRecency::Year => "qdr:y",
            };
            if let Some(obj) = body.as_object_mut() {
                obj.insert("tbs".to_owned(), json!(tbs));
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
                secret: self.secret.as_ref(),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("firecrawl", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("firecrawl", &reply)?;
        if payload.get("success").and_then(Value::as_bool) == Some(false) {
            let msg = payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Firecrawl returned success=false");
            return Err(WebToolError::search_provider(
                "firecrawl",
                Some(reply.status),
                None,
                msg,
            ));
        }

        let items = payload
            .get("data")
            .and_then(|data| {
                data.as_array()
                    .or_else(|| data.get("web").and_then(Value::as_array))
            })
            .or_else(|| payload.get("results").and_then(Value::as_array));

        let mut results = Vec::new();
        if let Some(arr) = items {
            for item in arr {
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
                        .get("description")
                        .or_else(|| item.get("snippet"))
                        .or_else(|| item.get("markdown"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    published_date: None,
                });
            }
        }

        Ok(SearchResponse {
            provider: SearchProviderId::Firecrawl,
            answer: None,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

// ============================================================================
// 2. Parallel Search Adapter
// ============================================================================

/// Default Parallel Search REST endpoint.
pub const PARALLEL_DEFAULT_ENDPOINT: &str = "https://api.parallel.ai/v1/search";

/// Parallel Search API adapter (`x-api-key` injected via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct ParallelSearchAdapter {
    endpoint: Url,
    secret: SecretInjection,
}

impl ParallelSearchAdapter {
    /// Construct a Parallel adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "PARALLEL_DEFAULT_ENDPOINT is a compile-time valid HTTPS URL"
        )]
        let endpoint = Url::parse(PARALLEL_DEFAULT_ENDPOINT).expect("static Parallel URL");
        Self {
            endpoint,
            secret: SecretInjection::header(secret_handle, "x-api-key"),
        }
    }

    /// Override the endpoint URL (e.g., for local mock tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "parallel")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for ParallelSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Parallel
    }

    fn label(&self) -> &'static str {
        "Parallel"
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
            "objective": parsed.plain_text,
            "search_queries": [parsed.plain_text],
            "mode": "fast",
            "max_chars_total": 100_000,
        });

        let mut source_policy = serde_json::Map::new();
        let include = parsed.include_hosts();
        let exclude = parsed.exclude_hosts();
        if !include.is_empty() {
            source_policy.insert("include_domains".to_owned(), json!(include));
        } else if !exclude.is_empty() {
            source_policy.insert("exclude_domains".to_owned(), json!(exclude));
        }
        let after = parsed.after_date.clone().or_else(|| {
            query
                .recency
                .map(|recency| recency_start_date_iso(recency, ctx.now_unix_ms))
        });
        if let Some(date) = after {
            source_policy.insert("after_date".to_owned(), json!(date));
        }
        if !source_policy.is_empty() {
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "advanced_settings".to_owned(),
                    json!({ "source_policy": Value::Object(source_policy) }),
                );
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
            return Err(http_status_error("parallel", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("parallel", &reply)?;
        let mut results = Vec::new();
        if let Some(items) = payload.get("results").and_then(Value::as_array) {
            for item in items {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                let snippet = item
                    .get("excerpts")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("\n\n")
                    })
                    .filter(|text| !text.is_empty());
                results.push(SearchResultItem {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or(link)
                        .to_owned(),
                    url: link.to_owned(),
                    snippet,
                    published_date: item
                        .get("publish_date")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }
        }

        Ok(SearchResponse {
            provider: SearchProviderId::Parallel,
            answer: None,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

// ============================================================================
// 3. Jina Search Adapter
// ============================================================================

/// Default Jina Reader Search base URL.
pub const JINA_DEFAULT_BASE_URL: &str = "https://s.jina.ai";

/// Jina Reader `s.jina.ai` search adapter (`Authorization: Bearer` via [`SecretHandleId`]).
#[derive(Debug, Clone)]
pub struct JinaSearchAdapter {
    base_url: Url,
    secret: SecretInjection,
}

impl JinaSearchAdapter {
    /// Construct a Jina adapter referencing an opaque [`SecretHandleId`].
    pub fn new(secret_handle: SecretHandleId) -> Self {
        #[expect(
            clippy::expect_used,
            reason = "JINA_DEFAULT_BASE_URL is a compile-time valid HTTPS URL"
        )]
        let base_url = Url::parse(JINA_DEFAULT_BASE_URL).expect("static Jina URL");
        Self {
            base_url,
            secret: SecretInjection::bearer(secret_handle),
        }
    }

    /// Override the base URL (e.g., for local mock tests).
    pub fn with_base_url(mut self, base_url: &str) -> Result<Self, WebToolError> {
        self.base_url = parse_base_url(base_url, "jina")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for JinaSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Jina
    }

    fn label(&self) -> &'static str {
        "Jina"
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        Some(&self.secret.handle)
    }

    fn endpoint_origin(&self) -> String {
        crate::http::canonical_origin_str(&self.base_url)
    }

    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        let include_hosts = parsed.include_hosts();
        let single_site = (include_hosts.len() == 1)
            .then(|| include_hosts.first().cloned())
            .flatten();
        let search_text = if single_site.is_some() {
            parsed.plain_text.clone()
        } else {
            parsed.format_with_inline_domains()
        };

        let encoded = utf8_percent_encode(&search_text, NON_ALPHANUMERIC).to_string();
        let base = self.base_url.as_str().trim_end_matches('/');
        let mut url = Url::parse(&format!("{base}/{encoded}")).map_err(|error| {
            WebToolError::InvalidArgument(format!("failed to construct Jina URL: {error}"))
        })?;
        url.query_pairs_mut()
            .append_pair("count", &query.clamped_max_results().min(20).to_string());

        let mut headers = vec![
            ("accept".to_owned(), "application/json".to_owned()),
            ("x-respond-with".to_owned(), "no-content".to_owned()),
            ("x-retain-images".to_owned(), "none".to_owned()),
        ];
        if let Some(site_host) = single_site {
            headers.push(("x-site".to_owned(), site_host));
        }

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Get,
                url,
                headers,
                body: Vec::new(),
                secret: Some(&self.secret),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("jina", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("jina", &reply)?;
        let items = payload
            .as_array()
            .or_else(|| payload.get("data").and_then(Value::as_array));

        let mut results = Vec::new();
        if let Some(arr) = items {
            for item in arr {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                let snippet = item
                    .get("description")
                    .or_else(|| item.get("content"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned);
                results.push(SearchResultItem {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or(link)
                        .to_owned(),
                    url: link.to_owned(),
                    snippet,
                    published_date: None,
                });
            }
        }

        Ok(SearchResponse {
            provider: SearchProviderId::Jina,
            answer: None,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}
