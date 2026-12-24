//! Structured search query parser and domain/filter post-processor.

use url::Url;

use crate::search::{SearchCitation, SearchQuery, SearchResultItem};

/// Parsed search query combining free-text terms with inline `site:` / `-site:` / date directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSearchQuery {
    /// Original raw query string.
    pub raw: String,
    /// Query text with extracted `site:`/`-site:`/`after:`/`before:` directives stripped.
    pub plain_text: String,
    /// Effective included domains (normalized lowercase hostnames/prefixes).
    pub include_domains: Vec<String>,
    /// Effective excluded domains (normalized lowercase hostnames/prefixes).
    pub exclude_domains: Vec<String>,
    /// Optional inclusive `after:` ISO date (`YYYY-MM-DD`).
    pub after_date: Option<String>,
    /// Optional exclusive `before:` ISO date (`YYYY-MM-DD`).
    pub before_date: Option<String>,
}

impl ParsedSearchQuery {
    /// Parse a [`SearchQuery`] by extracting inline `site:`, `-site:`, `after:`, and `before:`
    /// directives and merging them with explicit `include_domains` / `exclude_domains` filters.
    pub fn from_request(req: &SearchQuery) -> Self {
        let mut include_domains: Vec<String> = req
            .include_domains
            .iter()
            .filter_map(|domain| normalize_domain(domain))
            .collect();
        let mut exclude_domains: Vec<String> = req
            .exclude_domains
            .iter()
            .filter_map(|domain| normalize_domain(domain))
            .collect();
        let mut after_date: Option<String> = None;
        let mut before_date: Option<String> = None;
        let mut kept_tokens: Vec<String> = Vec::new();

        for token in split_query_tokens(&req.query) {
            if let Some(raw_site) = strip_prefix_ignore_case(&token, "site:")
                .or_else(|| strip_prefix_ignore_case(&token, "domain:"))
            {
                if let Some(norm) = normalize_domain(raw_site) {
                    push_unique(&mut include_domains, norm);
                    continue;
                }
            }
            if let Some(raw_site) = strip_prefix_ignore_case(&token, "-site:")
                .or_else(|| strip_prefix_ignore_case(&token, "-domain:"))
            {
                if let Some(norm) = normalize_domain(raw_site) {
                    push_unique(&mut exclude_domains, norm);
                    continue;
                }
            }
            if let Some(raw_date) = strip_prefix_ignore_case(&token, "after:")
                .or_else(|| strip_prefix_ignore_case(&token, "since:"))
            {
                if let Some(iso) = normalize_iso_date(raw_date) {
                    after_date = Some(iso);
                    continue;
                }
            }
            if let Some(raw_date) = strip_prefix_ignore_case(&token, "before:")
                .or_else(|| strip_prefix_ignore_case(&token, "until:"))
            {
                if let Some(iso) = normalize_iso_date(raw_date) {
                    before_date = Some(iso);
                    continue;
                }
            }
            kept_tokens.push(token);
        }

        let plain_text = if kept_tokens.is_empty() {
            req.query.trim().to_owned()
        } else {
            kept_tokens.join(" ")
        };

        Self {
            raw: req.query.clone(),
            plain_text,
            include_domains,
            exclude_domains,
            after_date,
            before_date,
        }
    }

    /// Rebuild a Google-style query string that includes explicit domain filters inline
    /// (for engines without dedicated domain filter API fields).
    pub fn format_with_inline_domains(&self) -> String {
        let mut parts = Vec::new();
        if !self.plain_text.is_empty() {
            parts.push(self.plain_text.clone());
        }
        if self.include_domains.len() > 1 {
            let group = self
                .include_domains
                .iter()
                .map(|domain| format!("site:{domain}"))
                .collect::<Vec<_>>()
                .join(" OR ");
            parts.push(format!("({group})"));
        } else if let Some(single) = self.include_domains.first() {
            parts.push(format!("site:{single}"));
        }
        for excluded in &self.exclude_domains {
            parts.push(format!("-site:{excluded}"));
        }
        parts.join(" ")
    }

    /// Bare hostnames for `include_domains` (dropping any path suffix like `github.com/org`).
    pub fn include_hosts(&self) -> Vec<String> {
        bare_hosts(&self.include_domains)
    }

    /// Bare hostnames for `exclude_domains`.
    pub fn exclude_hosts(&self) -> Vec<String> {
        bare_hosts(&self.exclude_domains)
    }
}

/// Apply domain allow/deny filters and `max_results` truncation to returned search items.
pub fn filter_search_results(
    results: Vec<SearchResultItem>,
    parsed: &ParsedSearchQuery,
    max_results: usize,
) -> Vec<SearchResultItem> {
    results
        .into_iter()
        .filter(|item| matches_domain_filters(&item.url, parsed))
        .take(max_results)
        .collect()
}

/// Apply domain allow/deny filters and `max_results` truncation to returned search citations.
pub(super) fn filter_search_citations(
    citations: Vec<SearchCitation>,
    parsed: &ParsedSearchQuery,
    max_results: usize,
) -> Vec<SearchCitation> {
    citations
        .into_iter()
        .filter(|citation| matches_domain_filters(&citation.url, parsed))
        .take(max_results)
        .collect()
}

/// Check whether `raw_url` satisfies the parsed `include_domains` / `exclude_domains` constraints.
pub fn matches_domain_filters(raw_url: &str, parsed: &ParsedSearchQuery) -> bool {
    if parsed.include_domains.is_empty() && parsed.exclude_domains.is_empty() {
        return true;
    }
    let Ok(url) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    let path = url.path().to_ascii_lowercase();

    if !parsed.include_domains.is_empty()
        && !parsed
            .include_domains
            .iter()
            .any(|spec| host_and_path_matches(&host, &path, spec))
    {
        return false;
    }
    if parsed
        .exclude_domains
        .iter()
        .any(|spec| host_and_path_matches(&host, &path, spec))
    {
        return false;
    }
    true
}

fn host_and_path_matches(host: &str, path: &str, spec: &str) -> bool {
    let (spec_host, spec_path) = match spec.split_once('/') {
        Some((dom, rest)) => (dom, Some(format!("/{rest}"))),
        None => (spec, None),
    };
    let host_ok = host == spec_host
        || host
            .strip_suffix(spec_host)
            .is_some_and(|prefix| prefix.ends_with('.'));
    if !host_ok {
        return false;
    }
    match spec_path {
        Some(expected_prefix) => path.starts_with(&expected_prefix),
        None => true,
    }
}

fn bare_hosts(domains: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in domains {
        let host = entry.split_once('/').map_or(entry.as_str(), |(dom, _)| dom);
        if !host.is_empty() {
            push_unique(&mut out, host.to_owned());
        }
    }
    out
}

/// Normalize a domain or `host/path` specification (lowercase, strip scheme/wildcard/trailing slash).
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut cleaned = raw.trim().to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = cleaned.strip_prefix(scheme) {
            cleaned = rest.to_owned();
        }
    }
    if let Some(rest) = cleaned.strip_prefix("*.") {
        cleaned = rest.to_owned();
    }
    let trimmed = cleaned.trim_end_matches(['/', '.']);
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn normalize_iso_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let year = parts.next()?.parse::<u16>().ok()?;
    let month = parts
        .next()
        .map_or(Some(1u8), |val| val.parse::<u8>().ok())?;
    let day = parts
        .next()
        .map_or(Some(1u8), |val| val.parse::<u8>().ok())?;
    if parts.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

fn split_query_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in raw.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
        } else if ch.is_whitespace() && !in_quotes {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| value.get(prefix.len()..))
        .flatten()
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_and_explicit_domain_filters_and_filters_results() {
        let req = SearchQuery::new("rust async site:docs.rs -site:spam.example after:2024-06-01")
            .with_include_domains(vec!["rust-lang.org".to_owned()])
            .with_max_results(5);
        let parsed = ParsedSearchQuery::from_request(&req);

        assert_eq!(parsed.plain_text, "rust async");
        assert_eq!(parsed.include_domains, vec!["rust-lang.org", "docs.rs"]);
        assert_eq!(parsed.exclude_domains, vec!["spam.example"]);
        assert_eq!(parsed.after_date.as_deref(), Some("2024-06-01"));

        let items = vec![
            SearchResultItem {
                title: "Tokio".to_owned(),
                url: "https://docs.rs/tokio/latest/tokio/".to_owned(),
                snippet: None,
                published_date: None,
            },
            SearchResultItem {
                title: "Other".to_owned(),
                url: "https://unrelated.example/page".to_owned(),
                snippet: None,
                published_date: None,
            },
            SearchResultItem {
                title: "Spam".to_owned(),
                url: "https://spam.example/x".to_owned(),
                snippet: None,
                published_date: None,
            },
        ];

        let filtered = filter_search_results(items, &parsed, 5);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].title, "Tokio");
    }
}
