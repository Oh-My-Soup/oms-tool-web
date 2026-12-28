//! Bounded, terminal-sanitized, secret-scrubbed normalization for `Exa` `MCP` search,
//! contents, code-context, and `Websets` payloads (`CS-37`, `CS-54`, `CS-55`).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    exa::error::{
        ExaError, sanitize_and_scrub_bounded, sanitize_and_scrub_url, truncate_utf8_boundary,
    },
    search::{SearchProviderId, SearchResponse, SearchResultItem},
};

/// Default maximum normalized items extracted from one `Exa` payload (`CS-37`).
pub const DEFAULT_MAX_NORMALIZED_ITEMS: usize = 25;

/// Hard upper bound on normalized items extracted from one `Exa` payload (`CS-37`).
pub const HARD_MAX_NORMALIZED_ITEMS: usize = 250;

/// Default maximum bytes per normalized item title (`CS-37`).
pub const DEFAULT_MAX_TITLE_BYTES: usize = 512;

/// Hard upper bound on bytes per normalized item title (`CS-37`).
pub const HARD_MAX_TITLE_BYTES: usize = 2_048;

/// Default maximum bytes per normalized item URL (`CS-37`).
pub const DEFAULT_MAX_URL_BYTES: usize = 2_048;

/// Hard upper bound on bytes per normalized item URL (`CS-37`).
pub const HARD_MAX_URL_BYTES: usize = 4_096;

/// Default maximum bytes per normalized item body/text/summary field (`CS-37`).
pub const DEFAULT_MAX_TEXT_BYTES: usize = 8_192;

/// Hard upper bound on bytes per normalized item body/text/summary field (`CS-37`).
pub const HARD_MAX_TEXT_BYTES: usize = 32_768;

/// Default maximum highlights retained per normalized item (`CS-37`).
pub const DEFAULT_MAX_HIGHLIGHTS_PER_ITEM: usize = 8;

/// Hard upper bound on highlights retained per normalized item (`CS-37`).
pub const HARD_MAX_HIGHLIGHTS_PER_ITEM: usize = 32;

/// Default maximum bytes per normalized highlight entry (`CS-37`).
pub const DEFAULT_MAX_HIGHLIGHT_BYTES: usize = 1_024;

/// Hard upper bound on bytes per normalized highlight entry (`CS-37`).
pub const HARD_MAX_HIGHLIGHT_BYTES: usize = 4_096;

/// Default total cumulative text byte budget across an entire normalized payload (`CS-37`).
pub const DEFAULT_MAX_NORMALIZED_TOTAL_BYTES: usize = 64 * 1024;

/// Hard upper bound on total cumulative text byte budget across one normalized payload (`CS-37`).
pub const HARD_MAX_NORMALIZED_TOTAL_BYTES: usize = 256 * 1024;

const MAX_UNWRAP_DEPTH: usize = 4;
const MAX_ID_FIELD_BYTES: usize = 256;
const MAX_META_FIELD_BYTES: usize = 256;

/// Bounds governing [`normalize_exa_payload`] and [`normalize_exa_webset`] (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExaNormalizationLimits {
    /// Maximum items retained in `NormalizedExaPayload::items`.
    pub max_items: usize,
    /// Maximum bytes retained per title.
    pub max_title_bytes: usize,
    /// Maximum bytes retained per URL.
    pub max_url_bytes: usize,
    /// Maximum bytes retained per item text/summary or plain text payload.
    pub max_text_bytes: usize,
    /// Maximum highlight snippets retained per item.
    pub max_highlights_per_item: usize,
    /// Maximum bytes retained per highlight snippet.
    pub max_highlight_bytes: usize,
    /// Maximum cumulative bytes across all text fields in the normalized payload.
    pub max_total_bytes: usize,
}

impl Default for ExaNormalizationLimits {
    fn default() -> Self {
        Self {
            max_items: DEFAULT_MAX_NORMALIZED_ITEMS,
            max_title_bytes: DEFAULT_MAX_TITLE_BYTES,
            max_url_bytes: DEFAULT_MAX_URL_BYTES,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            max_highlights_per_item: DEFAULT_MAX_HIGHLIGHTS_PER_ITEM,
            max_highlight_bytes: DEFAULT_MAX_HIGHLIGHT_BYTES,
            max_total_bytes: DEFAULT_MAX_NORMALIZED_TOTAL_BYTES,
        }
    }
}

impl ExaNormalizationLimits {
    /// Clamp every field to safe hard ceilings (`CS-37`).
    pub fn clamped(self) -> Self {
        Self {
            max_items: self.max_items.clamp(1, HARD_MAX_NORMALIZED_ITEMS),
            max_title_bytes: self.max_title_bytes.clamp(32, HARD_MAX_TITLE_BYTES),
            max_url_bytes: self.max_url_bytes.clamp(64, HARD_MAX_URL_BYTES),
            max_text_bytes: self.max_text_bytes.clamp(64, HARD_MAX_TEXT_BYTES),
            max_highlights_per_item: self
                .max_highlights_per_item
                .clamp(1, HARD_MAX_HIGHLIGHTS_PER_ITEM),
            max_highlight_bytes: self.max_highlight_bytes.clamp(32, HARD_MAX_HIGHLIGHT_BYTES),
            max_total_bytes: self
                .max_total_bytes
                .clamp(256, HARD_MAX_NORMALIZED_TOTAL_BYTES),
        }
    }
}

/// Classification of the normalized `Exa` payload shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExaPayloadKind {
    /// Structured `Exa` search/contents result list (`results: [...]`).
    Search,
    /// `Exa` `Websets` item collection (`data: [...]` with webset item entries).
    WebsetItems,
    /// Single `Exa` `Websets` resource object.
    Webset,
    /// Plain `MCP` text block payload (for example code-context or markdown crawl output).
    Text,
    /// Unrecognized JSON payload safely rendered into bounded text.
    Generic,
}

/// Normalized, terminal-sanitized, secret-scrubbed `Exa` search or webset item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedExaItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub highlights: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webset_id: Option<String>,
}

/// Normalized, terminal-sanitized, secret-scrubbed `Exa` `Websets` resource metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedExaWebset {
    pub id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub search_count: usize,
    pub enrichment_count: usize,
}

/// Normalized, bounded, terminal-sanitized, secret-scrubbed `Exa` payload returned by
/// [`normalize_exa_payload`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedExaPayload {
    pub kind: ExaPayloadKind,
    #[serde(default)]
    pub items: Vec<NormalizedExaItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webset: Option<NormalizedExaWebset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_time_secs: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_dollars: Option<f64>,
    pub truncated: bool,
    pub total_bytes: usize,
}

impl NormalizedExaPayload {
    /// Render this normalized payload as clean, terminal-safe Markdown.
    pub fn format_markdown(&self) -> String {
        let mut out = String::new();
        if let Some(webset) = &self.webset {
            append_fmt(
                &mut out,
                format_args!(
                    "Webset `{}` (status: {}, searches: {}, enrichments: {})",
                    webset.id, webset.status, webset.search_count, webset.enrichment_count
                ),
            );
            if let Some(ext_id) = &webset.external_id {
                append_fmt(&mut out, format_args!("\nExternal ID: {ext_id}"));
            }
            if let Some(created) = &webset.created_at {
                append_fmt(&mut out, format_args!("\nCreated: {created}"));
            }
            return out;
        }

        if !self.items.is_empty() {
            for (idx, item) in self.items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                append_fmt(&mut out, format_args!("## {}\n", item.title));
                if let Some(url) = &item.url {
                    append_fmt(&mut out, format_args!("URL: {url}\n"));
                }
                if let Some(author) = &item.author {
                    append_fmt(&mut out, format_args!("Author: {author}\n"));
                }
                if let Some(date) = &item.published_date {
                    append_fmt(&mut out, format_args!("Published: {date}\n"));
                }
                if let Some(summary) = &item.summary {
                    append_fmt(&mut out, format_args!("Summary: {summary}\n"));
                }
                if let Some(body) = &item.text {
                    append_fmt(&mut out, format_args!("{body}\n"));
                }
                if !item.highlights.is_empty() {
                    out.push_str("Highlights:\n");
                    for highlight in &item.highlights {
                        append_fmt(&mut out, format_args!("- {highlight}\n"));
                    }
                }
            }
            if self.truncated {
                out.push_str("\n[output truncated to configured bounds]");
            }
            return out.trim_end().to_owned();
        }

        if let Some(text) = &self.text {
            if self.truncated {
                return format!("{text}\n\n[output truncated to configured bounds]");
            }
            return text.clone();
        }

        "No results found.".to_owned()
    }

    /// Convert this normalized payload into a [`SearchResponse`] for `oms-tool-web`'s unified
    /// [`crate::search::SearchProviderChain`].
    pub fn into_search_response(&self) -> SearchResponse {
        let mut results = Vec::with_capacity(self.items.len());
        let mut summaries = Vec::new();
        for item in &self.items {
            if let Some(summary) = &item.summary {
                if summaries.len() < 3 {
                    summaries.push(format!("**{}**: {summary}", item.title));
                }
            }
            let Some(url) = &item.url else {
                continue;
            };
            let snippet = if item.highlights.is_empty() {
                item.summary.clone().or_else(|| item.text.clone())
            } else {
                Some(item.highlights.join(" "))
            };
            results.push(SearchResultItem {
                title: item.title.clone(),
                url: url.clone(),
                snippet,
                published_date: item.published_date.clone(),
            });
        }

        let answer = if summaries.is_empty() {
            self.text.clone()
        } else {
            Some(summaries.join("\n\n"))
        };

        SearchResponse {
            provider: SearchProviderId::Exa,
            answer,
            results,
            citations: Vec::new(),
            related_questions: Vec::new(),
        }
    }
}

/// Normalize an arbitrary `Exa` `MCP` search, contents, code-context, or `Websets` JSON payload
/// into a strictly bounded, terminal-sanitized, secret-scrubbed [`NormalizedExaPayload`]
/// (`CS-37`, `CS-54`, `CS-55`).
pub fn normalize_exa_payload(
    payload: &Value,
    limits: &ExaNormalizationLimits,
) -> NormalizedExaPayload {
    let bounds = limits.clamped();
    let unwrapped = unwrap_mcp_payload(payload, 0);
    let mut budget = ByteBudget::new(bounds.max_total_bytes);

    if let Some(obj) = unwrapped.as_object() {
        // 1. Structured Exa search response (`results: [...]`)
        if let Some(results) = obj.get("results").and_then(Value::as_array) {
            let items = normalize_item_array(results, &bounds, &mut budget);
            let request_id = take_optional_field(
                obj.get("requestId").or_else(|| obj.get("request_id")),
                MAX_META_FIELD_BYTES,
                &mut budget,
            );
            let search_time_secs = obj
                .get("searchTime")
                .or_else(|| obj.get("search_time"))
                .and_then(Value::as_f64)
                .filter(|secs| secs.is_finite() && *secs >= 0.0);
            let cost_dollars = obj
                .get("costDollars")
                .and_then(|cost| cost.get("total"))
                .and_then(Value::as_f64)
                .filter(|cost| cost.is_finite() && *cost >= 0.0);
            return NormalizedExaPayload {
                kind: ExaPayloadKind::Search,
                items,
                text: None,
                webset: None,
                request_id,
                search_time_secs,
                cost_dollars,
                truncated: budget.truncated,
                total_bytes: budget.used,
            };
        }

        // 2. Websets items array (`data: [...]`)
        if let Some(data_items) = obj.get("data").and_then(Value::as_array) {
            let items = normalize_item_array(data_items, &bounds, &mut budget);
            return NormalizedExaPayload {
                kind: ExaPayloadKind::WebsetItems,
                items,
                text: None,
                webset: None,
                request_id: None,
                search_time_secs: None,
                cost_dollars: None,
                truncated: budget.truncated,
                total_bytes: budget.used,
            };
        }

        // 3. Single Webset resource object (`object == "webset"` or `id` + `status`)
        if looks_like_webset_object(obj) {
            if let Ok(webset) = normalize_exa_webset(&unwrapped, &bounds) {
                let bytes = webset.id.len().saturating_add(webset.status.len());
                return NormalizedExaPayload {
                    kind: ExaPayloadKind::Webset,
                    items: Vec::new(),
                    text: None,
                    webset: Some(webset),
                    request_id: None,
                    search_time_secs: None,
                    cost_dollars: None,
                    truncated: false,
                    total_bytes: bytes,
                };
            }
        }

        // 4. Plain MCP text content blocks (`content: [{ type: "text", text: "..." }]`)
        if let Some(content) = obj.get("content").and_then(Value::as_array) {
            let text_parts = extract_mcp_text_blocks(content);
            if !text_parts.is_empty() {
                let combined = text_parts.join("\n\n");
                let cap = bounds.max_text_bytes.min(budget.remaining());
                let (clean, cut) = sanitize_and_scrub_bounded(&combined, cap);
                budget.consume(clean.len(), cut);
                return NormalizedExaPayload {
                    kind: ExaPayloadKind::Text,
                    items: Vec::new(),
                    text: (!clean.is_empty()).then_some(clean),
                    webset: None,
                    request_id: None,
                    search_time_secs: None,
                    cost_dollars: None,
                    truncated: budget.truncated,
                    total_bytes: budget.used,
                };
            }
        }
    }

    // 5. Direct array of items
    if let Some(array) = unwrapped.as_array() {
        let items = normalize_item_array(array, &bounds, &mut budget);
        return NormalizedExaPayload {
            kind: ExaPayloadKind::Search,
            items,
            text: None,
            webset: None,
            request_id: None,
            search_time_secs: None,
            cost_dollars: None,
            truncated: budget.truncated,
            total_bytes: budget.used,
        };
    }

    // 6. Plain string or generic JSON fallback
    let cap = bounds.max_text_bytes.min(budget.remaining());
    let (rendered, json_truncated) = match &unwrapped {
        Value::Null => (String::new(), false),
        Value::String(text) => (text.clone(), false),
        other => render_bounded_json(other, cap.saturating_mul(2).clamp(1_024, 64 * 1024)),
    };
    let (clean, cut) = sanitize_and_scrub_bounded(&rendered, cap);
    budget.consume(clean.len(), cut || json_truncated);
    let kind = if unwrapped.is_string() {
        ExaPayloadKind::Text
    } else {
        ExaPayloadKind::Generic
    };
    NormalizedExaPayload {
        kind,
        items: Vec::new(),
        text: (!clean.is_empty()).then_some(clean),
        webset: None,
        request_id: None,
        search_time_secs: None,
        cost_dollars: None,
        truncated: budget.truncated,
        total_bytes: budget.used,
    }
}

/// Normalize a single `Exa` `Websets` resource object into a bounded, terminal-sanitized,
/// secret-scrubbed [`NormalizedExaWebset`].
pub fn normalize_exa_webset(
    value: &Value,
    limits: &ExaNormalizationLimits,
) -> Result<NormalizedExaWebset, ExaError> {
    let bounds = limits.clamped();
    let Some(obj) = value.as_object() else {
        return Err(ExaError::malformed_response(
            "expected JSON object for Exa Webset resource",
        ));
    };
    let Some(raw_id) = obj.get("id").and_then(Value::as_str) else {
        return Err(ExaError::malformed_response(
            "Exa Webset resource is missing string field `id`",
        ));
    };
    let (id, _) = sanitize_and_scrub_bounded(raw_id.trim(), MAX_ID_FIELD_BYTES);
    if id.is_empty() {
        return Err(ExaError::malformed_response(
            "Exa Webset resource `id` must not be empty",
        ));
    }

    let raw_status = obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let (status, _) = sanitize_and_scrub_bounded(raw_status.trim(), MAX_META_FIELD_BYTES);
    let status = if status.is_empty() {
        "unknown".to_owned()
    } else {
        status
    };

    let external_id = obj
        .get("externalId")
        .or_else(|| obj.get("external_id"))
        .and_then(Value::as_str)
        .map(|raw| sanitize_and_scrub_bounded(raw.trim(), bounds.max_title_bytes).0)
        .filter(|val| !val.is_empty());

    let created_at = obj
        .get("createdAt")
        .or_else(|| obj.get("created_at"))
        .and_then(Value::as_str)
        .map(|raw| sanitize_and_scrub_bounded(raw.trim(), MAX_META_FIELD_BYTES).0)
        .filter(|val| !val.is_empty());

    let updated_at = obj
        .get("updatedAt")
        .or_else(|| obj.get("updated_at"))
        .and_then(Value::as_str)
        .map(|raw| sanitize_and_scrub_bounded(raw.trim(), MAX_META_FIELD_BYTES).0)
        .filter(|val| !val.is_empty());

    let search_count = obj
        .get("searches")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let enrichment_count = obj
        .get("enrichments")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    Ok(NormalizedExaWebset {
        id,
        status,
        external_id,
        created_at,
        updated_at,
        search_count,
        enrichment_count,
    })
}

/// Incremental per-page normalizer for paginated `Exa` `Websets` items (`CS-37`).
///
/// Normalizes each page immediately under a shared cumulative [`ByteBudget`] and item ceiling
/// so raw upstream JSON pages are never retained across pagination hops.
pub(super) struct ExaItemNormalizer {
    bounds: ExaNormalizationLimits,
    budget: ByteBudget,
    items: Vec<NormalizedExaItem>,
}

impl ExaItemNormalizer {
    /// Construct an incremental normalizer whose effective item cap is clamped to both
    /// `limits.max_items` and `max_items`.
    pub(super) fn new(limits: ExaNormalizationLimits, max_items: usize) -> Self {
        let mut bounds = limits.clamped();
        bounds.max_items = max_items.clamp(1, bounds.max_items);
        let budget = ByteBudget::new(bounds.max_total_bytes);
        Self {
            bounds,
            budget,
            items: Vec::new(),
        }
    }

    /// Normalize and append a single page of raw `Websets` item JSON entries under the shared
    /// byte and item caps.
    pub(super) fn push_raw_items(&mut self, raw_items: &[Value]) {
        for raw in raw_items {
            if self.items.len() >= self.bounds.max_items || self.budget.remaining() == 0 {
                self.budget.mark_truncated();
                break;
            }
            if let Some(item) = normalize_single_item(raw, &self.bounds, &mut self.budget) {
                self.items.push(item);
            }
        }
    }

    /// Finalize into a bounded, terminal-sanitized, secret-scrubbed [`NormalizedExaPayload`].
    pub(super) fn finish(self) -> NormalizedExaPayload {
        NormalizedExaPayload {
            kind: ExaPayloadKind::WebsetItems,
            items: self.items,
            text: None,
            webset: None,
            request_id: None,
            search_time_secs: None,
            cost_dollars: None,
            truncated: self.budget.truncated,
            total_bytes: self.budget.used,
        }
    }
}

/// Track remaining byte budget with checked arithmetic (`CS-37`).
struct ByteBudget {
    limit: usize,
    used: usize,
    truncated: bool,
}

impl ByteBudget {
    const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            truncated: false,
        }
    }

    const fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    fn consume(&mut self, bytes: usize, was_cut: bool) {
        if was_cut {
            self.truncated = true;
        }
        match self.used.checked_add(bytes) {
            Some(next) if next <= self.limit => {
                self.used = next;
            }
            _ => {
                self.used = self.limit;
                self.truncated = true;
            }
        }
    }

    fn mark_truncated(&mut self) {
        self.truncated = true;
    }
}

fn unwrap_mcp_payload(payload: &Value, depth: usize) -> Value {
    if depth >= MAX_UNWRAP_DEPTH {
        return payload.clone();
    }
    let Some(obj) = payload.as_object() else {
        return payload.clone();
    };

    if has_structured_exa_shape(obj) {
        return payload.clone();
    }

    for wrapper_key in ["structuredContent", "result"] {
        if let Some(inner) = obj.get(wrapper_key) {
            let candidate = unwrap_mcp_payload(inner, depth.saturating_add(1));
            if candidate.as_object().is_some_and(has_structured_exa_shape) || candidate.is_array() {
                return candidate;
            }
        }
    }

    if let Some(inner_data) = obj.get("data") {
        if inner_data.is_object() {
            let candidate = unwrap_mcp_payload(inner_data, depth.saturating_add(1));
            if candidate.as_object().is_some_and(has_structured_exa_shape) {
                return candidate;
            }
        }
    }

    if let Some(content) = obj.get("content").and_then(Value::as_array) {
        for block in content {
            let Some(text) = block.get("text").and_then(Value::as_str) else {
                continue;
            };
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    let candidate = unwrap_mcp_payload(&parsed, depth.saturating_add(1));
                    if candidate.as_object().is_some_and(has_structured_exa_shape)
                        || candidate.is_array()
                    {
                        return candidate;
                    }
                }
            }
        }
    }

    payload.clone()
}

fn has_structured_exa_shape(obj: &serde_json::Map<String, Value>) -> bool {
    obj.get("results").is_some_and(Value::is_array)
        || obj.get("data").is_some_and(Value::is_array)
        || looks_like_webset_object(obj)
}

fn looks_like_webset_object(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.get("object").and_then(Value::as_str) == Some("webset") {
        return true;
    }
    obj.get("id").is_some_and(Value::is_string)
        && obj.get("status").is_some_and(Value::is_string)
        && (obj.contains_key("searches") || obj.contains_key("enrichments"))
}

fn extract_mcp_text_blocks(content: &[Value]) -> Vec<String> {
    let mut blocks = Vec::new();
    for entry in content {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let is_text = obj
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|kind| kind == "text");
        if !is_text {
            continue;
        }
        if let Some(text) = obj.get("text").and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                blocks.push(trimmed.to_owned());
            }
        }
    }
    blocks
}

fn normalize_item_array(
    raw_items: &[Value],
    bounds: &ExaNormalizationLimits,
    budget: &mut ByteBudget,
) -> Vec<NormalizedExaItem> {
    if raw_items.len() > bounds.max_items {
        budget.mark_truncated();
    }

    let mut items = Vec::with_capacity(raw_items.len().min(bounds.max_items));
    for raw in raw_items.iter().take(bounds.max_items) {
        if budget.remaining() == 0 {
            budget.mark_truncated();
            break;
        }
        if let Some(item) = normalize_single_item(raw, bounds, budget) {
            items.push(item);
        }
    }
    items
}

fn normalize_single_item(
    raw: &Value,
    bounds: &ExaNormalizationLimits,
    budget: &mut ByteBudget,
) -> Option<NormalizedExaItem> {
    let obj = raw.as_object()?;
    let props = obj.get("properties").and_then(Value::as_object);

    let id = take_optional_field(obj.get("id"), MAX_ID_FIELD_BYTES, budget);
    let webset_id = take_optional_field(
        obj.get("websetId").or_else(|| obj.get("webset_id")),
        MAX_ID_FIELD_BYTES,
        budget,
    );
    let entity_type = take_optional_field(
        props
            .and_then(|map| map.get("type"))
            .or_else(|| obj.get("object")),
        MAX_META_FIELD_BYTES,
        budget,
    );

    let url_raw = obj
        .get("url")
        .and_then(Value::as_str)
        .or_else(|| props.and_then(|map| map.get("url")).and_then(Value::as_str));
    let url = url_raw.and_then(|raw_url| {
        let cap = bounds.max_url_bytes.min(budget.remaining());
        if cap == 0 {
            budget.mark_truncated();
            return None;
        }
        let (clean, cut) = sanitize_and_scrub_url(raw_url, cap);
        budget.consume(clean.len(), cut);
        (!clean.is_empty()).then_some(clean)
    });

    let raw_title = extract_item_title(obj, props)
        .or(url.as_deref())
        .or(id.as_deref())
        .unwrap_or("Untitled");
    let title_cap = bounds.max_title_bytes.min(budget.remaining().max(16));
    let (title_clean, title_cut) = sanitize_and_scrub_bounded(raw_title.trim(), title_cap);
    let title = if title_clean.is_empty() {
        "Untitled".to_owned()
    } else {
        title_clean
    };
    budget.consume(title.len(), title_cut);

    let author = take_optional_field(
        obj.get("author")
            .or_else(|| props.and_then(|map| map.get("author"))),
        MAX_META_FIELD_BYTES,
        budget,
    );
    let published_date = take_optional_field(
        obj.get("publishedDate")
            .or_else(|| obj.get("published_date"))
            .or_else(|| props.and_then(|map| map.get("publishedDate"))),
        MAX_META_FIELD_BYTES,
        budget,
    );
    let summary = take_optional_field(
        obj.get("summary")
            .or_else(|| props.and_then(|map| map.get("description"))),
        bounds.max_text_bytes,
        budget,
    );
    let text = take_optional_field(
        obj.get("text")
            .or_else(|| props.and_then(|map| map.get("content"))),
        bounds.max_text_bytes,
        budget,
    );

    let mut highlights = Vec::new();
    if let Some(raw_highlights) = obj.get("highlights").and_then(Value::as_array) {
        if raw_highlights.len() > bounds.max_highlights_per_item {
            budget.mark_truncated();
        }
        for entry in raw_highlights.iter().take(bounds.max_highlights_per_item) {
            if budget.remaining() == 0 {
                budget.mark_truncated();
                break;
            }
            if let Some(raw_hl) = entry.as_str() {
                let cap = bounds.max_highlight_bytes.min(budget.remaining());
                let (clean, cut) = sanitize_and_scrub_bounded(raw_hl.trim(), cap);
                budget.consume(clean.len(), cut);
                if !clean.is_empty() {
                    highlights.push(clean);
                }
            }
        }
    }

    Some(NormalizedExaItem {
        id,
        title,
        url,
        author,
        published_date,
        summary,
        text,
        highlights,
        entity_type,
        webset_id,
    })
}

fn extract_item_title<'a>(
    obj: &'a serde_json::Map<String, Value>,
    props: Option<&'a serde_json::Map<String, Value>>,
) -> Option<&'a str> {
    if let Some(title) = obj
        .get("title")
        .or_else(|| obj.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        return Some(title);
    }
    let props_map = props?;
    for direct_key in ["title", "name"] {
        if let Some(title) = props_map
            .get(direct_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            return Some(title);
        }
    }
    for nested_key in ["company", "person", "article", "paper", "organization"] {
        if let Some(nested) = props_map.get(nested_key).and_then(Value::as_object) {
            for field in ["name", "title"] {
                if let Some(title) = nested
                    .get(field)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|val| !val.is_empty())
                {
                    return Some(title);
                }
            }
        }
    }
    None
}

fn take_optional_field(
    value: Option<&Value>,
    field_cap: usize,
    budget: &mut ByteBudget,
) -> Option<String> {
    let raw = value.and_then(Value::as_str)?.trim();
    if raw.is_empty() {
        return None;
    }
    let cap = field_cap.min(budget.remaining());
    if cap == 0 {
        budget.mark_truncated();
        return None;
    }
    let (clean, cut) = sanitize_and_scrub_bounded(raw, cap);
    let bounded = truncate_utf8_boundary(&clean, cap).to_owned();
    let final_cut = cut || bounded.len() < clean.len();
    budget.consume(bounded.len(), final_cut);
    (!bounded.is_empty()).then_some(bounded)
}

fn render_bounded_json(value: &Value, max_bytes: usize) -> (String, bool) {
    struct CappedWriter {
        buf: Vec<u8>,
        max_bytes: usize,
        truncated: bool,
    }

    impl std::io::Write for CappedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let remaining = self.max_bytes.saturating_sub(self.buf.len());
            if buf.len() > remaining {
                if let Some(head) = buf.get(..remaining) {
                    self.buf.extend_from_slice(head);
                }
                self.truncated = true;
                return Err(std::io::Error::other("bounded JSON output limit reached"));
            }
            self.buf.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut writer = CappedWriter {
        buf: Vec::with_capacity(max_bytes.min(4_096)),
        max_bytes,
        truncated: false,
    };
    if serde_json::to_writer(&mut writer, value).is_err() {
        writer.truncated = true;
    }
    let rendered = String::from_utf8_lossy(&writer.buf).into_owned();
    (rendered, writer.truncated)
}

fn append_fmt(out: &mut String, args: fmt::Arguments<'_>) {
    if fmt::write(out, args).is_err() {}
}
