//! SSRF-safe `fetch` URL reader tool implementing [`oms_sdk::Tool`] (`P0-17`).

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, NetworkProtocol,
    RedirectPolicy as ContractRedirectPolicy, SchedulingClass, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    error::{WebToolError, scrub_url_for_display},
    html::{
        DEFAULT_MAX_MARKDOWN_BYTES, HtmlConversionMode, HtmlToMarkdownOptions, html_to_markdown,
        looks_like_html,
    },
    http::{
        DEFAULT_MAX_REDIRECT_HOPS, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT,
        FetchRedirectPolicy, HttpMethod, SafeHttpClient, canonical_origin_str,
    },
    selector::{LineSelection, ParsedUrlTarget, apply_line_selection, parse_url_target},
    sites::{SitePlan, normalize_site_url, render_site_response},
    ssrf::{SsrfGuard, SsrfPolicy},
};

/// Canonical tool identifier for the URL reader.
pub const FETCH_TOOL_ID: &str = "fetch";

/// Default maximum lines returned when no explicit line selector is provided.
pub const DEFAULT_MAX_LINES: usize = 300;

/// Hard maximum lines returnable in one `fetch` response (`CS-37`).
pub const HARD_MAX_LINES: usize = 2_000;

/// Default maximum formatted text output bytes returned to the model (`CS-37`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard maximum formatted text output bytes returned to the model (`CS-37`).
pub const HARD_MAX_OUTPUT_BYTES: usize = 512 * 1024;

/// Configuration for [`FetchTool`].
#[derive(Debug, Clone)]
pub struct FetchConfig {
    /// Maximum HTTP response bytes downloaded from upstream (`CS-37`).
    pub max_response_bytes: usize,
    /// Maximum formatted text output bytes returned in the tool output (`CS-37`).
    pub max_output_bytes: usize,
    /// Default head line cap when no `:N-M` selector is supplied.
    pub default_max_lines: usize,
    /// Default per-request HTTP timeout.
    pub default_timeout: Duration,
    /// Whether high-value site normalizers (`GitHub`, `arXiv`, `crates.io`, …) are active.
    pub enable_site_handlers: bool,
    /// HTML conversion strategy (`Readability` or `Full`).
    pub html_mode: HtmlConversionMode,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            default_max_lines: DEFAULT_MAX_LINES,
            default_timeout: DEFAULT_REQUEST_TIMEOUT,
            enable_site_handlers: true,
            html_mode: HtmlConversionMode::Readability,
        }
    }
}

/// Structured details returned in `ToolOutput::details_json` by [`FetchTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchDetails {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_handler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub redirect_count: u8,
    pub raw: bool,
    pub truncated: bool,
    pub body_truncated: bool,
    pub bytes_read: usize,
    pub total_lines: usize,
    pub returned_lines: usize,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Direct output of [`FetchTool::fetch_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchOutput {
    pub text: String,
    pub details: FetchDetails,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchInput {
    url: String,
    #[serde(default)]
    raw: Option<bool>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    max_lines: Option<usize>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// SSRF-safe URL reader tool (`fetch`) implementing [`oms_sdk::Tool`].
#[derive(Debug, Clone)]
pub struct FetchTool {
    client: Arc<SafeHttpClient>,
    config: FetchConfig,
}

struct ResolvedFetchTarget {
    parsed_target: ParsedUrlTarget,
    raw_mode: bool,
    requested_url: Url,
    site_plan: Option<SitePlan>,
    target_url: Url,
}

impl FetchTool {
    /// Construct a [`FetchTool`] with strict production SSRF defaults, same-origin redirects
    /// (matching [`ContractRedirectPolicy::SameOriginOnly`]), and `reqwest` (`rustls-tls`).
    pub fn new(config: FetchConfig) -> Result<Self, WebToolError> {
        let guard = SsrfGuard::new(SsrfPolicy::strict());
        let client = SafeHttpClient::new(guard)?
            .with_redirect_policy(FetchRedirectPolicy::SameOriginOnly {
                max_hops: DEFAULT_MAX_REDIRECT_HOPS,
            })
            .with_max_response_bytes(config.max_response_bytes)
            .with_default_timeout(config.default_timeout);
        Ok(Self {
            client: Arc::new(client),
            config,
        })
    }

    /// Construct a [`FetchTool`] backed by a caller-supplied [`SafeHttpClient`] (for custom
    /// redirect policies, session cookie jars, or deterministic offline mock transports).
    pub fn with_client(client: Arc<SafeHttpClient>, config: FetchConfig) -> Self {
        Self { client, config }
    }

    /// Borrow the underlying [`SafeHttpClient`].
    pub fn client(&self) -> &SafeHttpClient {
        &self.client
    }

    fn resolve_target(
        &self,
        raw_target: &str,
        raw_override: Option<bool>,
    ) -> Result<ResolvedFetchTarget, WebToolError> {
        let parsed_target = parse_url_target(raw_target)?;
        let raw_mode = parsed_target.raw || raw_override.unwrap_or(false);

        let requested_url = self
            .client
            .guard()
            .validate_url_syntax(&parsed_target.url)?;

        let site_plan: Option<SitePlan> = if !raw_mode && self.config.enable_site_handlers {
            normalize_site_url(&requested_url)
        } else {
            None
        };

        let target_url = site_plan
            .as_ref()
            .map_or_else(|| requested_url.clone(), |plan| plan.fetch_url.clone());

        self.client.guard().validate_parsed_url(&target_url)?;

        Ok(ResolvedFetchTarget {
            parsed_target,
            raw_mode,
            requested_url,
            site_plan,
            target_url,
        })
    }

    fn contract_redirect_policy(&self) -> Result<ContractRedirectPolicy, SdkError> {
        match self.client.redirect_policy() {
            FetchRedirectPolicy::DenyAll => Ok(ContractRedirectPolicy::DenyAll),
            FetchRedirectPolicy::SameOriginOnly { .. } => {
                Ok(ContractRedirectPolicy::SameOriginOnly)
            }
            FetchRedirectPolicy::AllowListedOrigins { origins, .. } => {
                Ok(ContractRedirectPolicy::AllowListedOrigins {
                    origins: origins.clone(),
                })
            }
            FetchRedirectPolicy::FollowValidated { .. } => Err(SdkError::CapabilityDenied(
                "FetchRedirectPolicy::FollowValidated allows cross-origin redirects that cannot be represented in oms_contracts::RedirectPolicy; configure DenyAll, SameOriginOnly, or AllowListedOrigins"
                    .to_owned(),
            )),
        }
    }

    /// Execute a fetch directly (used by both [`Tool::execute`] and programmatic callers).
    pub async fn fetch_url(
        &self,
        raw_target: &str,
        raw_override: Option<bool>,
        max_bytes: Option<usize>,
        max_lines: Option<usize>,
        timeout_ms: Option<u64>,
    ) -> Result<FetchOutput, WebToolError> {
        let resolved = self.resolve_target(raw_target, raw_override)?;
        self.fetch_resolved(resolved, max_bytes, max_lines, timeout_ms)
            .await
    }

    async fn fetch_resolved(
        &self,
        resolved: ResolvedFetchTarget,
        max_bytes: Option<usize>,
        max_lines: Option<usize>,
        timeout_ms: Option<u64>,
    ) -> Result<FetchOutput, WebToolError> {
        let ResolvedFetchTarget {
            parsed_target,
            raw_mode,
            requested_url,
            site_plan,
            target_url,
        } = resolved;

        let mut request_headers = Vec::new();
        if let Some(plan) = &site_plan {
            request_headers.push(("accept".to_owned(), plan.accept_header.to_owned()));
        } else {
            request_headers.push((
                "accept".to_owned(),
                "text/markdown, text/html;q=0.9, application/json;q=0.8, text/plain;q=0.7, */*;q=0.5"
                    .to_owned(),
            ));
        }

        let timeout = timeout_ms.map(Duration::from_millis);
        let outcome = self
            .client
            .execute(
                HttpMethod::Get,
                target_url,
                request_headers,
                Vec::new(),
                timeout,
                max_bytes,
            )
            .await?;

        let content_type = outcome
            .header("content-type")
            .map_or_else(|| "application/octet-stream".to_owned(), normalize_mime);

        let mut notes = Vec::new();
        if let Some(plan) = &site_plan {
            notes.push(plan.note.clone());
        }
        if outcome.truncated {
            notes.push(format!(
                "Response body exceeded byte limit ({} bytes) and was truncated mid-stream",
                outcome.body.len()
            ));
        }

        let bytes_read = outcome.body.len();
        let final_url = outcome.final_url.clone();

        let (rendered_body, method, title) = if outcome.status == 204 {
            notes.push("HTTP 204 No Content".to_owned());
            (String::new(), "no_content".to_owned(), None)
        } else if looks_like_binary(&content_type, &outcome.body) {
            let notice = format!(
                "[Binary content: {content_type}, {bytes_read} bytes] {}",
                final_url.as_str()
            );
            (notice, "binary".to_owned(), None)
        } else {
            let text_body = decode_utf8_lossy_bounded(&outcome.body, outcome.truncated);
            render_document(
                &text_body,
                &content_type,
                &final_url,
                site_plan.as_ref(),
                raw_mode,
                self.config.html_mode,
            )
        };

        if outcome.status >= 400 {
            notes.push(format!("Upstream HTTP status {}", outcome.status));
        }

        let (selected_text, total_lines, returned_lines, mut output_truncated) =
            match &parsed_target.selection {
                LineSelection::All => {
                    let line_cap = max_lines
                        .unwrap_or(self.config.default_max_lines)
                        .clamp(1, HARD_MAX_LINES);
                    truncate_head_lines(&rendered_body, line_cap)
                }
                selection => {
                    let sliced = apply_line_selection(&rendered_body, selection);
                    (
                        sliced.text,
                        sliced.total_lines,
                        sliced.returned_lines,
                        false,
                    )
                }
            };

        let output_byte_cap = self.config.max_output_bytes.clamp(1, HARD_MAX_OUTPUT_BYTES);
        let final_body = if selected_text.len() > output_byte_cap {
            output_truncated = true;
            notes.push(format!("Output truncated to {output_byte_cap} bytes"));
            truncate_utf8_bytes(&selected_text, output_byte_cap)
        } else {
            selected_text
        };

        let formatted = if raw_mode && outcome.status < 400 && !final_body.is_empty() {
            final_body
        } else {
            let mut header = format!(
                "URL: {}\nStatus: {}\nContent-Type: {}\nMethod: {}\n",
                final_url.as_str(),
                outcome.status,
                content_type,
                method
            );
            if let Some(doc_title) = &title {
                header.push_str("Title: ");
                header.push_str(doc_title);
                header.push('\n');
            }
            if !notes.is_empty() {
                header.push_str("Notes: ");
                header.push_str(&notes.join("; "));
                header.push('\n');
            }
            header.push_str("\n---\n\n");
            header.push_str(&final_body);
            header
        };

        let details = FetchDetails {
            url: requested_url.to_string(),
            final_url: final_url.to_string(),
            status: outcome.status,
            content_type,
            method,
            site_handler: site_plan.map(|plan| plan.site.as_str().to_owned()),
            title,
            redirect_count: outcome.redirect_count,
            raw: raw_mode,
            truncated: outcome.truncated || output_truncated,
            body_truncated: outcome.truncated,
            bytes_read,
            total_lines,
            returned_lines,
            notes,
        };

        Ok(FetchOutput {
            text: formatted,
            details,
        })
    }
}

#[async_trait]
impl Tool for FetchTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: FETCH_TOOL_ID.to_owned(),
            description: "Fetch an HTTP(S) URL through an SSRF-safe reader and convert HTML/API pages into readable Markdown. Supports trailing `:raw`, `:N-M`, `:N+K`, `:-N` selectors and high-value site normalizers (GitHub, GitLab, arXiv, crates.io, docs.rs, npm, PyPI, MDN, StackOverflow, Wikipedia, IETF RFC, NVD, OSV).".to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "url": {
                        "type": "string",
                        "minLength": 1,
                        "description": "HTTP or HTTPS URL to fetch. Optionally append `:raw` and/or `:N-M` / `:-N` line selectors."
                    },
                    "raw": {
                        "type": "boolean",
                        "description": "Return raw response body without site rewriting or HTML-to-Markdown conversion."
                    },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": self.config.max_response_bytes,
                        "description": "Maximum response body bytes to download."
                    },
                    "max_lines": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": HARD_MAX_LINES,
                        "description": "Maximum lines to return when no line-range selector is provided."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional per-request timeout in milliseconds."
                    }
                },
                "required": ["url"]
            }),
            scheduling_class: SchedulingClass::Read,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Low,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: Vec::new(),
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: FetchInput = serde_json::from_value(arguments.clone()).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid fetch arguments: {error}"))
        })?;
        let resolved = self.resolve_target(&input.url, input.raw)?;
        let redirect_policy = self.contract_redirect_policy()?;
        let protocol = if resolved.target_url.scheme() == "https" {
            NetworkProtocol::Https
        } else {
            NetworkProtocol::Http
        };
        Ok(vec![CapabilitySpec::NetworkConnect {
            origin: canonical_origin_str(&resolved.target_url),
            protocol,
            redirect_policy,
        }])
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "fetch cancelled before execution".to_owned(),
            ));
        }

        let input: FetchInput =
            serde_json::from_value(invocation.arguments_json).map_err(|error| {
                SdkError::InvalidArgument(format!("invalid fetch arguments: {error}"))
            })?;

        // Fail closed before emitting progress or performing network I/O so unrepresentable
        // cross-origin redirect policies and disallowed URLs (such as embedded userinfo) never
        // bypass authority checks or leak into progress events.
        let _redirect_policy = self.contract_redirect_policy()?;
        let resolved = self.resolve_target(&input.url, input.raw)?;

        let safe_target_url = scrub_url_for_display(resolved.target_url.as_str());
        ctx.progress
            .emit(format!("fetching {safe_target_url}"), None, None)
            .await?;

        let result = self
            .fetch_resolved(resolved, input.max_bytes, input.max_lines, input.timeout_ms)
            .await?;

        let safe_final_url = scrub_url_for_display(&result.details.final_url);
        ctx.progress
            .emit(
                format!(
                    "fetched {safe_final_url} ({} bytes, status {})",
                    result.details.bytes_read, result.details.status
                ),
                Some(result.details.bytes_read as u64),
                Some(result.details.bytes_read as u64),
            )
            .await?;

        let details_json = serde_json::to_value(&result.details).map_err(|error| {
            SdkError::Internal(format!("failed to serialize fetch details: {error}"))
        })?;

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: result.text }],
            details_json,
            is_error: result.details.status >= 400,
            artifacts: Vec::new(),
        })
    }
}

fn normalize_mime(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .map_or_default(str::trim)
        .to_ascii_lowercase()
}

fn looks_like_binary(mime: &str, bytes: &[u8]) -> bool {
    if mime.starts_with("image/")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || matches!(
            mime,
            "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/wasm"
                | "application/octet-stream"
        )
    {
        // Still allow octet-stream if sample is clean UTF-8 text without NUL bytes.
        if mime != "application/octet-stream" {
            return true;
        }
    }
    let sample = bytes.get(..bytes.len().min(4096)).unwrap_or(bytes);
    if sample.contains(&0) {
        return true;
    }
    let text = String::from_utf8_lossy(sample);
    let replacement_count = text.chars().filter(|&ch| ch == '\u{FFFD}').count();
    let total_chars = text.chars().count();
    total_chars > 0 && replacement_count >= 3 && replacement_count.saturating_mul(100) > total_chars
}

fn decode_utf8_lossy_bounded(bytes: &[u8], truncated: bool) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(error) => {
            if truncated && error.error_len().is_none() {
                if let Some(valid) = bytes.get(..error.valid_up_to()) {
                    if let Ok(text) = std::str::from_utf8(valid) {
                        return text.to_owned();
                    }
                }
            }
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

fn render_document(
    body: &str,
    content_type: &str,
    final_url: &Url,
    site_plan: Option<&SitePlan>,
    raw_mode: bool,
    html_mode: HtmlConversionMode,
) -> (String, String, Option<String>) {
    if raw_mode {
        return (body.to_owned(), "raw".to_owned(), None);
    }

    if let Some(plan) = site_plan {
        if let Some(rendered) = render_site_response(plan, body, final_url) {
            return (rendered, format!("site:{}", plan.site.as_str()), None);
        }
    }

    let is_html = content_type == "text/html"
        || content_type == "application/xhtml+xml"
        || (content_type.is_empty() && looks_like_html(body))
        || (content_type == "text/plain" && looks_like_html(body));

    if is_html {
        let converted = html_to_markdown(
            body,
            &HtmlToMarkdownOptions {
                base_url: Some(final_url.clone()),
                mode: html_mode,
                max_output_bytes: DEFAULT_MAX_MARKDOWN_BYTES,
            },
        );
        return (
            converted.markdown,
            "html_readability".to_owned(),
            converted.title,
        );
    }

    if content_type.contains("json") {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
            if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
                return (pretty, "json".to_owned(), None);
            }
        }
    }

    (body.to_owned(), "text".to_owned(), None)
}

fn truncate_head_lines(text: &str, max_lines: usize) -> (String, usize, usize, bool) {
    let all_lines: Vec<&str> = text.lines().collect();
    let total = all_lines.len();
    if total <= max_lines {
        return (text.to_owned(), total, total, false);
    }
    let kept = all_lines.get(..max_lines).unwrap_or_default();
    (kept.join("\n"), total, kept.len(), true)
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary = boundary.saturating_sub(1);
    }
    text.get(..boundary).unwrap_or_default().to_owned()
}
