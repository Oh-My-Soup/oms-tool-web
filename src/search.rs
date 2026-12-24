//! Multi-provider web search types, per-provider HTTP 429 cooldown tracker, and fallback chain
//! ([`SearchProviderChain`]).

pub mod adapters;
pub mod dedicated;
pub mod llm_native;
pub mod query;

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, PoisonError, RwLock},
};

use async_trait::async_trait;
use oms_contracts::SecretHandleId;
use oms_sdk::{Clock, SystemClock};
use serde::{Deserialize, Serialize};

use self::{
    adapters::{SearchFencingEpochs, SearchTransport},
    query::{ParsedSearchQuery, filter_search_citations, filter_search_results},
};
use crate::error::{WebToolError, scrub_web_error_message};

/// Default maximum search results returned per query.
pub const DEFAULT_MAX_SEARCH_RESULTS: usize = 10;

/// Hard upper bound on search results returned per query (`CS-37`).
pub const HARD_MAX_SEARCH_RESULTS: usize = 50;

/// Default timeout per search provider request (30 seconds).
pub const DEFAULT_SEARCH_TIMEOUT_MS: u64 = 30_000;

/// Default HTTP 429 cooldown window (5 minutes, matching `oh-my-soup`).
pub const DEFAULT_RATE_LIMIT_COOLDOWN_MS: u64 = 5 * 60 * 1_000;

/// Hard upper bound on a provider cooldown duration (30 minutes, `CS-37`).
pub const MAX_RATE_LIMIT_COOLDOWN_MS: u64 = 30 * 60 * 1_000;

/// Maximum tracked provider cooldown entries (`CS-37`).
pub const MAX_COOLDOWN_ENTRIES: usize = 64;

/// Stable identifier for every supported dedicated and LLM-native search provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchProviderId {
    Brave,
    Tavily,
    Exa,
    Perplexity,
    Kagi,
    Firecrawl,
    Parallel,
    Jina,
    Searxng,
    DuckDuckGo,
    Anthropic,
    OpenAi,
    Gemini,
    Xai,
    OpenRouter,
}

impl SearchProviderId {
    /// Canonical lowercase provider identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Brave => "brave",
            Self::Tavily => "tavily",
            Self::Exa => "exa",
            Self::Perplexity => "perplexity",
            Self::Kagi => "kagi",
            Self::Firecrawl => "firecrawl",
            Self::Parallel => "parallel",
            Self::Jina => "jina",
            Self::Searxng => "searxng",
            Self::DuckDuckGo => "duckduckgo",
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
            Self::Xai => "xai",
            Self::OpenRouter => "openrouter",
        }
    }

    /// Parse a provider identifier string (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "brave" => Some(Self::Brave),
            "tavily" => Some(Self::Tavily),
            "exa" => Some(Self::Exa),
            "perplexity" => Some(Self::Perplexity),
            "kagi" => Some(Self::Kagi),
            "firecrawl" => Some(Self::Firecrawl),
            "parallel" => Some(Self::Parallel),
            "jina" => Some(Self::Jina),
            "searxng" => Some(Self::Searxng),
            "duckduckgo" | "ddg" => Some(Self::DuckDuckGo),
            "anthropic" => Some(Self::Anthropic),
            "openai" => Some(Self::OpenAi),
            "gemini" => Some(Self::Gemini),
            "xai" => Some(Self::Xai),
            "openrouter" => Some(Self::OpenRouter),
            _ => None,
        }
    }
}

impl fmt::Display for SearchProviderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Recency window filter applied across search providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchRecency {
    Day,
    Week,
    Month,
    Year,
}

impl SearchRecency {
    /// Canonical lowercase recency token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Year => "year",
        }
    }
}

/// Structured search request passed to [`SearchProviderChain::execute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub query: String,
    pub recency: Option<SearchRecency>,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub max_results: usize,
    /// Optional explicit provider pin; `None` walks the fallback chain automatically.
    pub provider: Option<SearchProviderId>,
    pub timeout_ms: u64,
}

impl SearchQuery {
    /// Create a search query with default limits (`10` results, `30s` timeout).
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            recency: None,
            include_domains: Vec::new(),
            exclude_domains: Vec::new(),
            max_results: DEFAULT_MAX_SEARCH_RESULTS,
            provider: None,
            timeout_ms: DEFAULT_SEARCH_TIMEOUT_MS,
        }
    }

    /// Filter results to a recency window.
    pub const fn with_recency(mut self, recency: SearchRecency) -> Self {
        self.recency = Some(recency);
        self
    }

    /// Restrict results to these domains.
    pub fn with_include_domains(mut self, domains: Vec<String>) -> Self {
        self.include_domains = domains;
        self
    }

    /// Exclude results from these domains.
    pub fn with_exclude_domains(mut self, domains: Vec<String>) -> Self {
        self.exclude_domains = domains;
        self
    }

    /// Cap the maximum number of returned results (clamped to `1..=HARD_MAX_SEARCH_RESULTS`).
    pub const fn with_max_results(mut self, max_results: usize) -> Self {
        self.max_results = max_results;
        self
    }

    /// Pin execution to a single provider without automatic fallback.
    pub const fn with_provider(mut self, provider: SearchProviderId) -> Self {
        self.provider = Some(provider);
        self
    }

    /// Effective `max_results` clamped to `[1, HARD_MAX_SEARCH_RESULTS]`.
    pub fn clamped_max_results(&self) -> usize {
        self.max_results.clamp(1, HARD_MAX_SEARCH_RESULTS)
    }
}

/// Single normalized web search result item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResultItem {
    pub title: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_date: Option<String>,
}

/// Structured citation emitted by grounded/synthesized search providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchCitation {
    pub title: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cited_text: Option<String>,
}

/// Unified response returned by any [`SearchProviderAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub provider: SearchProviderId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    pub results: Vec<SearchResultItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<SearchCitation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_questions: Vec<String>,
}

impl SearchResponse {
    /// Whether this response carries renderable search content.
    pub fn has_content(&self) -> bool {
        self.answer
            .as_deref()
            .is_some_and(|text| !text.trim().is_empty())
            || !self.results.is_empty()
            || !self.citations.is_empty()
    }
}

/// Record of one provider candidate that failed or was skipped during fallback execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchFailureDetail {
    pub provider: SearchProviderId,
    pub label: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub skipped_cooldown: bool,
}

/// Execution context passed into [`SearchProviderAdapter::search`].
pub struct SearchContext<'a> {
    pub transport: &'a SearchTransport,
    pub epochs: SearchFencingEpochs,
    pub now_unix_ms: u64,
}

/// Trait implemented by every dedicated and LLM-native search provider adapter.
#[async_trait]
pub trait SearchProviderAdapter: Send + Sync + fmt::Debug {
    /// Stable provider identifier.
    fn id(&self) -> SearchProviderId;

    /// Human-readable display label.
    fn label(&self) -> &'static str;

    /// Whether this adapter requires no API key credential.
    fn is_keyless(&self) -> bool {
        false
    }

    /// Whether this adapter is an LLM-native grounded search provider.
    fn is_llm_native(&self) -> bool {
        false
    }

    /// Opaque [`SecretHandleId`] used by this provider, if credentialed (`R19`).
    fn secret_handle(&self) -> Option<&SecretHandleId> {
        None
    }

    /// Canonical `scheme://host:port` origin contacted by this provider.
    fn endpoint_origin(&self) -> String;

    /// Execute one search request through `ctx.transport`.
    async fn search(
        &self,
        query: &SearchQuery,
        parsed: &ParsedSearchQuery,
        ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError>;
}

/// Bounded per-provider HTTP 429 cooldown tracker backed by an injectable [`Clock`].
#[derive(Clone)]
pub struct CooldownTracker {
    clock: Arc<dyn Clock>,
    default_cooldown_ms: u64,
    until_ms: Arc<RwLock<BTreeMap<SearchProviderId, u64>>>,
}

impl fmt::Debug for CooldownTracker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_count = self.until_ms.read().map_or(0, |guard| guard.len());
        formatter
            .debug_struct("CooldownTracker")
            .field("default_cooldown_ms", &self.default_cooldown_ms)
            .field("tracked_providers", &active_count)
            .finish_non_exhaustive()
    }
}

impl Default for CooldownTracker {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock), DEFAULT_RATE_LIMIT_COOLDOWN_MS)
    }
}

impl CooldownTracker {
    /// Construct a cooldown tracker with an explicit [`Clock`] and default 429 cooldown duration.
    pub fn new(clock: Arc<dyn Clock>, default_cooldown_ms: u64) -> Self {
        Self {
            clock,
            default_cooldown_ms: default_cooldown_ms.clamp(1_000, MAX_RATE_LIMIT_COOLDOWN_MS),
            until_ms: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Record an HTTP 429 rate-limit cooldown for `provider`, respecting any `retry_after_ms` hint.
    pub fn record_rate_limit(&self, provider: SearchProviderId, retry_after_ms: Option<u64>) {
        let now_ms = self.clock.now_unix_ms();
        let duration_ms = retry_after_ms
            .map_or(self.default_cooldown_ms, |hint| {
                hint.max(self.default_cooldown_ms)
            })
            .min(MAX_RATE_LIMIT_COOLDOWN_MS);
        let expires_at = now_ms.saturating_add(duration_ms);

        let mut guard = self
            .until_ms
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, &mut until| until > now_ms);
        if guard.len() >= MAX_COOLDOWN_ENTRIES && !guard.contains_key(&provider) {
            if let Some(earliest_key) = guard
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(key, _)| *key)
            {
                guard.remove(&earliest_key);
            }
        }
        guard.insert(provider, expires_at);
    }

    /// Returns remaining cooldown milliseconds if `provider` is currently rate-limited, or `None`.
    pub fn remaining_cooldown_ms(&self, provider: SearchProviderId) -> Option<u64> {
        let now_ms = self.clock.now_unix_ms();
        let mut guard = self
            .until_ms
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let until = *guard.get(&provider)?;
        if until > now_ms {
            Some(until.saturating_sub(now_ms))
        } else {
            guard.remove(&provider);
            None
        }
    }

    /// Current Unix timestamp in milliseconds from this tracker's clock.
    pub fn now_unix_ms(&self) -> u64 {
        self.clock.now_unix_ms()
    }
}

/// Successful search outcome including fallback/cooldown diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchExecutionReport {
    pub response: SearchResponse,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<SearchFailureDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Ordered multi-provider fallback chain with per-provider 429 cooldown rotation.
#[derive(Debug, Clone)]
pub struct SearchProviderChain {
    providers: Vec<Arc<dyn SearchProviderAdapter>>,
    transport: SearchTransport,
    cooldowns: CooldownTracker,
    allow_keyless: bool,
    engines_only: bool,
}

impl SearchProviderChain {
    /// Create a new [`SearchProviderChain`] with an ordered provider list and transport.
    pub fn new(providers: Vec<Arc<dyn SearchProviderAdapter>>, transport: SearchTransport) -> Self {
        Self {
            providers,
            transport,
            cooldowns: CooldownTracker::default(),
            allow_keyless: true,
            engines_only: false,
        }
    }

    /// Attach a custom [`CooldownTracker`] (e.g., with a deterministic [`oms_sdk::FixedClock`]).
    pub fn with_cooldowns(mut self, cooldowns: CooldownTracker) -> Self {
        self.cooldowns = cooldowns;
        self
    }

    /// Allow or disallow keyless search providers (e.g. `DuckDuckGo`).
    pub const fn with_allow_keyless(mut self, allow: bool) -> Self {
        self.allow_keyless = allow;
        self
    }

    /// Restrict execution to dedicated search engines (disabling LLM-native search adapters).
    pub const fn with_engines_only(mut self, engines_only: bool) -> Self {
        self.engines_only = engines_only;
        self
    }

    /// Inspect configured providers in priority order.
    pub fn providers(&self) -> &[Arc<dyn SearchProviderAdapter>] {
        &self.providers
    }

    /// Borrow the active [`CooldownTracker`].
    pub const fn cooldowns(&self) -> &CooldownTracker {
        &self.cooldowns
    }

    /// Execute `query` across the configured provider chain, automatically skipping providers
    /// in HTTP 429 cooldown and rotating to the next candidate on failure.
    pub async fn execute(
        &self,
        query: &SearchQuery,
        epochs: SearchFencingEpochs,
    ) -> Result<SearchExecutionReport, WebToolError> {
        let trimmed_query = query.query.trim();
        if trimmed_query.is_empty() {
            return Err(WebToolError::InvalidArgument(
                "search query must not be empty".to_owned(),
            ));
        }

        let parsed = ParsedSearchQuery::from_request(query);
        let max_results = query.clamped_max_results();

        let candidates: Vec<&Arc<dyn SearchProviderAdapter>> = match query.provider {
            Some(pinned) => {
                let matching: Vec<_> = self
                    .providers
                    .iter()
                    .filter(|adapter| adapter.id() == pinned)
                    .collect();
                if matching.is_empty() {
                    return Err(WebToolError::InvalidArgument(format!(
                        "search provider `{pinned}` is not configured in this chain"
                    )));
                }
                matching
            }
            None => self.providers.iter().collect(),
        };

        if candidates.is_empty() {
            return Err(WebToolError::search_provider(
                "none",
                None,
                None,
                "no search providers configured",
            ));
        }

        let mut failures: Vec<SearchFailureDetail> = Vec::new();
        let ctx = SearchContext {
            transport: &self.transport,
            epochs,
            now_unix_ms: self.cooldowns.now_unix_ms(),
        };

        for adapter in candidates {
            if self.engines_only && adapter.is_llm_native() {
                if query.provider.is_some() {
                    return Err(WebToolError::InvalidArgument(format!(
                        "LLM-native search provider `{}` is disabled by engines_only policy",
                        adapter.id()
                    )));
                }
                continue;
            }

            if !self.allow_keyless && adapter.is_keyless() {
                failures.push(SearchFailureDetail {
                    provider: adapter.id(),
                    label: adapter.label().to_owned(),
                    reason: "skipped: keyless providers are disabled".to_owned(),
                    status: None,
                    skipped_cooldown: false,
                });
                continue;
            }

            // Automatic chain skips providers currently inside their HTTP 429 cooldown window.
            if query.provider.is_none() {
                if let Some(remaining_ms) = self.cooldowns.remaining_cooldown_ms(adapter.id()) {
                    failures.push(SearchFailureDetail {
                        provider: adapter.id(),
                        label: adapter.label().to_owned(),
                        reason: format!(
                            "skipped: rate-limited (429) cooldown active ({remaining_ms}ms remaining)"
                        ),
                        status: Some(429),
                        skipped_cooldown: true,
                    });
                    continue;
                }
            }

            match adapter.search(query, &parsed, &ctx).await {
                Ok(mut response) => {
                    response.results =
                        filter_search_results(response.results, &parsed, max_results);
                    response.citations =
                        filter_search_citations(response.citations, &parsed, max_results);

                    if !response.has_content() {
                        failures.push(SearchFailureDetail {
                            provider: adapter.id(),
                            label: adapter.label().to_owned(),
                            reason: "provider returned no matching results".to_owned(),
                            status: Some(204),
                            skipped_cooldown: false,
                        });
                        continue;
                    }

                    let mut notes = Vec::new();
                    if !failures.is_empty() {
                        let summary: Vec<String> = failures
                            .iter()
                            .map(|fail| format!("{} ({})", fail.label, fail.reason))
                            .collect();
                        notes.push(format!(
                            "Answered by {} after fallback from: {}",
                            adapter.label(),
                            summary.join("; ")
                        ));
                    }

                    return Ok(SearchExecutionReport {
                        response,
                        failures,
                        notes,
                    });
                }
                Err(error) => {
                    let status = error.http_status();
                    if status == Some(429) {
                        self.cooldowns
                            .record_rate_limit(adapter.id(), error.retry_after_ms());
                    }
                    failures.push(SearchFailureDetail {
                        provider: adapter.id(),
                        label: adapter.label().to_owned(),
                        reason: scrub_web_error_message(&error.to_string()),
                        status,
                        skipped_cooldown: false,
                    });
                }
            }
        }

        let summary: Vec<String> = failures
            .iter()
            .map(|fail| format!("{}: {}", fail.provider, fail.reason))
            .collect();
        Err(WebToolError::search_provider(
            "chain",
            failures.last().and_then(|fail| fail.status),
            None,
            format!("all search providers failed: {}", summary.join("; ")),
        ))
    }
}
