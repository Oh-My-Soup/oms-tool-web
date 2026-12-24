//! Dedicated search engine adapters:
//! Brave, Tavily, Exa, Perplexity, Kagi, Firecrawl, Parallel, Jina, `SearXNG`, and `DuckDuckGo`
//! HTML/Lite.
//!
//! All API keys are referenced strictly via opaque [`oms_contracts::SecretHandleId`] through
//! [`oms_sdk::HttpCredentialBroker`] (`R19`, zero raw API keys in structs).

mod api_engines;
mod crawler_engines;
mod open_engines;

pub use self::{
    api_engines::{
        BRAVE_DEFAULT_ENDPOINT, BraveSearchAdapter, EXA_DEFAULT_ENDPOINT, ExaSearchAdapter,
        ExaSearchMode, KAGI_DEFAULT_ENDPOINT, KagiSearchAdapter, PERPLEXITY_DEFAULT_ENDPOINT,
        PerplexitySearchAdapter, TAVILY_DEFAULT_ENDPOINT, TavilySearchAdapter,
    },
    crawler_engines::{
        FIRECRAWL_DEFAULT_ENDPOINT, FirecrawlSearchAdapter, JINA_DEFAULT_BASE_URL,
        JinaSearchAdapter, PARALLEL_DEFAULT_ENDPOINT, ParallelSearchAdapter,
    },
    open_engines::{
        DUCKDUCKGO_HTML_ENDPOINT, DUCKDUCKGO_LITE_ENDPOINT, DuckDuckGoFlavor,
        DuckDuckGoSearchAdapter, SearxngConfig, SearxngSearchAdapter, parse_duckduckgo_results,
    },
};
