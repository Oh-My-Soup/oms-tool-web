//! Open and self-hosted dedicated search engine adapters: `SearXNG` and `DuckDuckGo` HTML/Lite.

use async_trait::async_trait;
use oms_contracts::SecretHandleId;
use percent_encoding::percent_decode_str;
use serde_json::Value;
use url::Url;

use crate::{
    error::WebToolError,
    html::decode_html_entities,
    http::HttpMethod,
    search::{
        SearchContext, SearchProviderAdapter, SearchProviderId, SearchQuery, SearchRecency,
        SearchResponse, SearchResultItem,
        adapters::{
            SearchHttpRequest, SecretInjection, http_status_error, parse_base_url, parse_json_reply,
        },
        query::ParsedSearchQuery,
    },
};

// ============================================================================
// 1. SearXNG Search Adapter
// ============================================================================

/// Configuration for a self-hosted `SearXNG` JSON search instance.
#[derive(Debug, Clone)]
pub struct SearxngConfig {
    pub base_url: Url,
    /// Optional opaque [`SecretHandleId`] for Bearer/Basic authorization via the broker.
    pub secret: Option<SecretInjection>,
    pub categories: Option<String>,
    pub engines: Option<String>,
    pub language: Option<String>,
    pub safesearch: Option<u8>,
}

/// `SearXNG` metasearch JSON API adapter.
#[derive(Debug, Clone)]
pub struct SearxngSearchAdapter {
    config: SearxngConfig,
}

impl SearxngSearchAdapter {
    /// Construct a `SearXNG` adapter targeting `base_url` with optional brokered secret handle.
    pub fn new(
        base_url: &str,
        secret_handle: Option<SecretHandleId>,
    ) -> Result<Self, WebToolError> {
        let parsed = parse_base_url(base_url, "searxng")?;
        Ok(Self {
            config: SearxngConfig {
                base_url: parsed,
                secret: secret_handle.map(SecretInjection::bearer),
                categories: None,
                engines: None,
                language: None,
                safesearch: None,
            },
        })
    }

    /// Construct from a full [`SearxngConfig`].
    pub fn from_config(config: SearxngConfig) -> Result<Self, WebToolError> {
        if let Some(level) = config.safesearch {
            if level > 2 {
                return Err(WebToolError::InvalidArgument(
                    "SearXNG safesearch must be 0, 1, or 2".to_owned(),
                ));
            }
        }
        Ok(Self { config })
    }
}

#[async_trait]
impl SearchProviderAdapter for SearxngSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Searxng
    }

    fn label(&self) -> &'static str {
        "SearXNG"
    }

    fn is_keyless(&self) -> bool {
        self.config.secret.is_none()
    }

    fn secret_handle(&self) -> Option<&SecretHandleId> {
        self.config.secret.as_ref().map(|inj| &inj.handle)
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
        let base = self.config.base_url.as_str().trim_end_matches('/');
        let mut url = Url::parse(&format!("{base}/search")).map_err(|error| {
            WebToolError::InvalidArgument(format!("invalid SearXNG search URL: {error}"))
        })?;

        // Strip external bangs (`!!g`) that cause SearXNG to answer JSON requests with HTTP redirects.
        let safe_query: String = parsed
            .format_with_inline_domains()
            .split_whitespace()
            .filter(|part| !part.starts_with("!!"))
            .collect::<Vec<_>>()
            .join(" ");

        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("q", &safe_query);
            pairs.append_pair("format", "json");
            pairs.append_pair("pageno", "1");
            if let Some(recency) = query.recency {
                let time_range = match recency {
                    SearchRecency::Day => "day",
                    SearchRecency::Week | SearchRecency::Month => "month",
                    SearchRecency::Year => "year",
                };
                pairs.append_pair("time_range", time_range);
            }
            if let Some(categories) = &self.config.categories {
                pairs.append_pair("categories", categories);
            }
            if let Some(engines) = &self.config.engines {
                pairs.append_pair("engines", engines);
            }
            if let Some(language) = &self.config.language {
                pairs.append_pair("language", language);
            }
            if let Some(safesearch) = self.config.safesearch {
                pairs.append_pair("safesearch", &safesearch.to_string());
            }
        }

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Get,
                url,
                headers: vec![("accept".to_owned(), "application/json".to_owned())],
                body: Vec::new(),
                secret: self.config.secret.as_ref(),
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("searxng", &reply, ctx.now_unix_ms));
        }

        let payload = parse_json_reply("searxng", &reply)?;
        let mut results = Vec::new();
        if let Some(items) = payload.get("results").and_then(Value::as_array) {
            for item in items {
                let Some(link) = item.get("url").and_then(Value::as_str) else {
                    continue;
                };
                let snippet = item
                    .get("content")
                    .or_else(|| item.get("snippet"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(str::to_owned);
                let published_date = item
                    .get("publishedDate")
                    .or_else(|| item.get("published_date"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                results.push(SearchResultItem {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or(link)
                        .to_owned(),
                    url: link.to_owned(),
                    snippet,
                    published_date,
                });
            }
        }

        let answer = payload
            .get("answers")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|first| {
                first
                    .as_str()
                    .or_else(|| first.get("answer").and_then(Value::as_str))
            })
            .map(str::to_owned);

        let related_questions = payload
            .get("suggestions")
            .and_then(Value::as_array)
            .map_or_default(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });

        Ok(SearchResponse {
            provider: SearchProviderId::Searxng,
            answer,
            results,
            citations: Vec::new(),
            related_questions,
        })
    }
}

// ============================================================================
// 2. DuckDuckGo HTML / Lite Search Adapter
// ============================================================================

/// Default `DuckDuckGo` no-JS HTML search endpoint.
pub const DUCKDUCKGO_HTML_ENDPOINT: &str = "https://html.duckduckgo.com/html/";

/// Default `DuckDuckGo` Lite search endpoint.
pub const DUCKDUCKGO_LITE_ENDPOINT: &str = "https://lite.duckduckgo.com/lite/";

/// `DuckDuckGo` frontend variant (`Html` or `Lite`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DuckDuckGoFlavor {
    #[default]
    Html,
    Lite,
}

/// Keyless `DuckDuckGo` HTML / Lite search adapter.
#[derive(Debug, Clone)]
pub struct DuckDuckGoSearchAdapter {
    endpoint: Url,
    flavor: DuckDuckGoFlavor,
    region: String,
}

impl Default for DuckDuckGoSearchAdapter {
    fn default() -> Self {
        Self::new(DuckDuckGoFlavor::Html)
    }
}

impl DuckDuckGoSearchAdapter {
    /// Construct a `DuckDuckGo` HTML or Lite adapter.
    pub fn new(flavor: DuckDuckGoFlavor) -> Self {
        let raw = match flavor {
            DuckDuckGoFlavor::Html => DUCKDUCKGO_HTML_ENDPOINT,
            DuckDuckGoFlavor::Lite => DUCKDUCKGO_LITE_ENDPOINT,
        };
        #[expect(
            clippy::expect_used,
            reason = "DuckDuckGo default endpoints are compile-time valid HTTPS URLs"
        )]
        let endpoint = Url::parse(raw).expect("static DuckDuckGo URL");
        Self {
            endpoint,
            flavor,
            region: "us-en".to_owned(),
        }
    }

    /// Override the endpoint URL (e.g., for local mock server tests).
    pub fn with_endpoint(mut self, endpoint: &str) -> Result<Self, WebToolError> {
        self.endpoint = parse_base_url(endpoint, "duckduckgo")?;
        Ok(self)
    }
}

#[async_trait]
impl SearchProviderAdapter for DuckDuckGoSearchAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::DuckDuckGo
    }

    fn label(&self) -> &'static str {
        match self.flavor {
            DuckDuckGoFlavor::Html => "DuckDuckGo",
            DuckDuckGoFlavor::Lite => "DuckDuckGo Lite",
        }
    }

    fn is_keyless(&self) -> bool {
        true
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
        let encoded_form = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("q", &parsed.format_with_inline_domains());
            form.append_pair("kl", &self.region);
            if let Some(recency) = query.recency {
                let df = match recency {
                    SearchRecency::Day => "d",
                    SearchRecency::Week => "w",
                    SearchRecency::Month => "m",
                    SearchRecency::Year => "y",
                };
                form.append_pair("df", df);
            }
            form.finish()
        };

        let reply = ctx
            .transport
            .send(SearchHttpRequest {
                method: HttpMethod::Post,
                url: self.endpoint.clone(),
                headers: vec![
                    (
                        "content-type".to_owned(),
                        "application/x-www-form-urlencoded".to_owned(),
                    ),
                    ("accept".to_owned(), "text/html".to_owned()),
                ],
                body: encoded_form.into_bytes(),
                secret: None,
                timeout_ms: query.timeout_ms,
                epochs: ctx.epochs,
            })
            .await?;

        if !(200..300).contains(&reply.status) {
            return Err(http_status_error("duckduckgo", &reply, ctx.now_unix_ms));
        }

        let html = String::from_utf8_lossy(&reply.body);
        if html.contains("anomaly-modal") || html.contains("anomaly.js") {
            return Err(WebToolError::search_provider(
                "duckduckgo",
                Some(429),
                None,
                "DuckDuckGo returned a bot-challenge modal (429)",
            ));
        }

        let results = parse_duckduckgo_results(&html);
        Ok(SearchResponse {
            provider: SearchProviderId::DuckDuckGo,
            answer: None,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

/// Hard upper bound on `<a>` anchors scanned in one `DuckDuckGo` HTML response (`CS-37`).
const MAX_DDG_SCANNED_ANCHORS: usize = 2_048;

/// Hard upper bound on byte length cleaned for one anchor title (`CS-37`).
const MAX_DDG_TITLE_HTML_BYTES: usize = 4_096;

/// Parse results from either `DuckDuckGo` HTML (`result__a` / `result__snippet`) or Lite
/// (`result-link` / `result-snippet`) markup without regexes or `unsafe`.
pub fn parse_duckduckgo_results(html: &str) -> Vec<SearchResultItem> {
    let mut results = Vec::new();
    let mut seen_urls = Vec::new();
    let mut scanned_anchors = 0usize;

    let mut rest = html;
    while scanned_anchors < MAX_DDG_SCANNED_ANCHORS
        && results.len() < crate::search::HARD_MAX_SEARCH_RESULTS
    {
        let Some(tag_start) = find_next_anchor(rest) else {
            break;
        };
        scanned_anchors = scanned_anchors.saturating_add(1);

        let after_start = rest.get(tag_start..).unwrap_or_default();
        let Some(open_end) = after_start.find('>') else {
            break;
        };
        let open_tag = after_start.get(..=open_end).unwrap_or_default();
        let after_open = after_start
            .get(open_end.saturating_add(1)..)
            .unwrap_or_default();
        let Some(close_idx) = find_ascii_ignore_case(after_open, "</a>") else {
            break;
        };
        let inner = after_open.get(..close_idx).unwrap_or_default();
        let next_rest = after_open
            .get(close_idx.saturating_add(4)..)
            .unwrap_or_default();

        let is_result_anchor = open_tag.contains("result__a") || open_tag.contains("result-link");
        if is_result_anchor {
            if let Some(raw_href) = extract_attr_value(open_tag, "href") {
                if let Some(target_url) = unwrap_ddg_url(&raw_href) {
                    let bounded_inner = floor_prefix(inner, MAX_DDG_TITLE_HTML_BYTES);
                    let title = clean_inline_html(bounded_inner);
                    if !title.is_empty() && !seen_urls.iter().any(|seen| seen == &target_url) {
                        seen_urls.push(target_url.clone());
                        let lookahead_limit = find_next_result_marker(next_rest).unwrap_or(2048);
                        let window = floor_prefix(next_rest, lookahead_limit.min(2048));
                        let snippet = extract_ddg_snippet(window);
                        results.push(SearchResultItem {
                            title,
                            url: target_url,
                            snippet,
                            published_date: None,
                        });
                    }
                }
            }
        }

        rest = next_rest;
    }

    results
}

fn find_next_anchor(html: &str) -> Option<usize> {
    let mut search_from = 0usize;
    while let Some(rel) = find_ascii_ignore_case(html.get(search_from..)?, "<a") {
        let idx = search_from.saturating_add(rel);
        let next_byte = html.as_bytes().get(idx.saturating_add(2)).copied();
        if next_byte.is_some_and(|byte| byte.is_ascii_whitespace() || byte == b'>') {
            return Some(idx);
        }
        search_from = idx.saturating_add(2);
    }
    None
}

fn find_next_result_marker(window: &str) -> Option<usize> {
    let html_marker = window.find("result__a");
    let lite_marker = window.find("result-link");
    match (html_marker, lite_marker) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(pos), None) | (None, Some(pos)) => Some(pos),
        (None, None) => None,
    }
}

fn extract_ddg_snippet(window: &str) -> Option<String> {
    let class_pos = window
        .find("result__snippet")
        .or_else(|| window.find("result-snippet"))?;
    let after_class = window.get(class_pos..)?;
    let gt_rel = after_class.find('>')?;
    let content = after_class.get(gt_rel.saturating_add(1)..)?;
    let close_idx = content.find("</")?;
    let text = clean_inline_html(content.get(..close_idx)?);
    (!text.is_empty()).then_some(text)
}

fn unwrap_ddg_url(raw_href: &str) -> Option<String> {
    let decoded = decode_html_entities(raw_href);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("duckduckgo.com/y.js") {
        return None;
    }
    if let Some(uddg_pos) = trimmed.find("uddg=") {
        let after = trimmed.get(uddg_pos.saturating_add(5)..)?;
        let encoded = after.split('&').next()?;
        let unwrapped = percent_decode_str(encoded).decode_utf8().ok()?;
        if unwrapped.starts_with("http://") || unwrapped.starts_with("https://") {
            return Some(unwrapped.into_owned());
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("//") {
        return Some(format!("https://{rest}"));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Some(trimmed.to_owned());
    }
    None
}

fn extract_attr_value(tag: &str, attr_name: &str) -> Option<String> {
    let needle = format!("{attr_name}=");
    let pos = find_ascii_ignore_case(tag, &needle)?;
    let rest = tag.get(pos.saturating_add(needle.len())..)?.trim_start();
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        return after_quote.get(..end).map(str::to_owned);
    }
    if let Some(after_quote) = rest.strip_prefix('\'') {
        let end = after_quote.find('\'')?;
        return after_quote.get(..end).map(str::to_owned);
    }
    let end = rest
        .find(|ch: char| ch.is_whitespace() || ch == '>')
        .unwrap_or(rest.len());
    rest.get(..end).map(str::to_owned)
}

fn clean_inline_html(fragment: &str) -> String {
    let mut stripped = String::with_capacity(fragment.len());
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                stripped.push(' ');
            }
            other if !in_tag => stripped.push(other),
            _ => {}
        }
    }
    let decoded = decode_html_entities(&stripped);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_ascii_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let needle_bytes = needle.as_bytes();
    let (&first_byte, rest_needle) = needle_bytes.split_first()?;
    let hay_bytes = haystack.as_bytes();
    if needle_bytes.len() > hay_bytes.len() {
        return None;
    }
    let first_lower = first_byte.to_ascii_lowercase();
    let first_upper = first_byte.to_ascii_uppercase();
    let limit = hay_bytes.len().saturating_sub(needle_bytes.len());
    let mut idx = 0usize;
    while idx <= limit {
        let Some(&byte) = hay_bytes.get(idx) else {
            break;
        };
        if byte == first_lower || byte == first_upper {
            let after_first = idx.saturating_add(1);
            let end = idx.saturating_add(needle_bytes.len());
            if hay_bytes
                .get(after_first..end)
                .is_some_and(|slice| slice.eq_ignore_ascii_case(rest_needle))
                && haystack.is_char_boundary(idx)
            {
                return Some(idx);
            }
        }
        idx = idx.saturating_add(1);
    }
    None
}

fn floor_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary = boundary.saturating_sub(1);
    }
    text.get(..boundary).unwrap_or_default()
}
