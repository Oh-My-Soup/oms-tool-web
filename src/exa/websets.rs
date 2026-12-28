//! Fail-closed `Exa` `Websets` client (`create`, `get`, `list`, `cancel`, `items`) with
//! strictly bounded pagination that fails closed if `next_cursor` remains after `max_pages`
//! (`R13`, `R19`, `B5`, `CS-37`, `CS-54`, `CS-55`).

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::Arc,
};

use oms_contracts::{CapabilitySpec, SecretHandleId};
use oms_sdk::{HttpCredentialBroker, SdkError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use crate::{
    exa::{
        error::{ExaError, encode_json_bounded, sanitize_and_scrub_url},
        normalize::{
            ExaItemNormalizer, ExaNormalizationLimits, NormalizedExaPayload, NormalizedExaWebset,
            normalize_exa_webset,
        },
        ssrf::ExaSsrfGuard,
        transport::{
            ExaAuth, ExaCallContext, ExaHttpRequest, ExaHttpTransport, ExaTransportLimits,
            required_exa_capabilities, verify_exa_capabilities,
        },
    },
    http::{HttpMethod, canonical_origin_str},
};

/// Canonical default `Exa` `Websets` v0 REST API base URL.
pub const EXA_WEBSETS_DEFAULT_ENDPOINT: &str = "https://api.exa.ai/websets/v0";

/// Canonical `CapabilitySpec::SecretUse` operation tag for `Exa` `Websets` requests.
pub const EXA_WEBSETS_SECRET_OPERATION: &str = "exa_websets";

/// Default number of items requested per `Websets` page.
pub const DEFAULT_WEBSET_PAGE_LIMIT: usize = 25;

/// Hard cap on items requested per `Websets` page (`CS-37`).
pub const HARD_MAX_WEBSET_PAGE_LIMIT: usize = 100;

/// Default maximum pages followed during bounded `Websets` pagination (`CS-37`).
pub const DEFAULT_MAX_WEBSET_PAGES: usize = 10;

/// Hard upper bound on pages followed during bounded `Websets` pagination (`CS-37`).
pub const HARD_MAX_WEBSET_PAGES: usize = 20;

/// Default maximum total items accumulated across paginated `Websets` calls (`CS-37`).
pub const DEFAULT_MAX_WEBSET_TOTAL_ITEMS: usize = 100;

/// Hard upper bound on total items accumulated across paginated `Websets` calls (`CS-37`).
pub const HARD_MAX_WEBSET_TOTAL_ITEMS: usize = 250;

/// Hard cap on `search.count` when creating a new `Webset` (`CS-37`).
pub const HARD_MAX_WEBSET_CREATE_COUNT: usize = 1_000;

/// Hard cap on `Webset` identifier byte length (`CS-37`).
pub const MAX_WEBSET_ID_BYTES: usize = 128;

/// Hard cap on pagination cursor byte length (`CS-37`).
pub const MAX_CURSOR_BYTES: usize = 512;

/// Hard cap on query byte length for creating a `Webset` (`CS-37`).
pub const MAX_WEBSET_QUERY_BYTES: usize = 4_096;

/// Hard cap on criteria entries per `Webset` search specification (`CS-37`).
pub const MAX_WEBSET_CRITERIA: usize = 16;

/// Hard cap on enrichment entries per `Webset` creation request (`CS-37`).
pub const MAX_WEBSET_ENRICHMENTS: usize = 16;

/// Hard cap on metadata key-value entries per `Webset` creation request (`CS-37`).
pub const MAX_WEBSET_METADATA_ENTRIES: usize = 16;

/// Search specification supplied when creating an `Exa` `Webset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExaWebsetSearchSpec {
    pub query: String,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub criteria: Vec<String>,
}

/// Optional enrichment specification attached when creating an `Exa` `Webset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExaWebsetEnrichmentSpec {
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Request payload for [`ExaWebsetsClient::create_webset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExaCreateWebsetRequest {
    pub search: ExaWebsetSearchSpec,
    pub external_id: Option<String>,
    pub enrichments: Vec<ExaWebsetEnrichmentSpec>,
    pub metadata: BTreeMap<String, String>,
    pub timeout_ms: Option<u64>,
}

impl ExaCreateWebsetRequest {
    /// Construct a bounded `Webset` creation request.
    pub fn new(query: impl Into<String>, count: usize) -> Self {
        Self {
            search: ExaWebsetSearchSpec {
                query: query.into(),
                count,
                entity: None,
                criteria: Vec::new(),
            },
            external_id: None,
            enrichments: Vec::new(),
            metadata: BTreeMap::new(),
            timeout_ms: None,
        }
    }
}

/// Pagination bounds for [`ExaWebsetsClient::list_websets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExaWebsetListRequest {
    pub initial_cursor: Option<String>,
    pub page_limit: usize,
    pub max_pages: usize,
    pub max_total_items: usize,
    pub timeout_ms: Option<u64>,
}

impl Default for ExaWebsetListRequest {
    fn default() -> Self {
        Self {
            initial_cursor: None,
            page_limit: DEFAULT_WEBSET_PAGE_LIMIT,
            max_pages: DEFAULT_MAX_WEBSET_PAGES,
            max_total_items: DEFAULT_MAX_WEBSET_TOTAL_ITEMS,
            timeout_ms: None,
        }
    }
}

/// Complete paginated result returned by [`ExaWebsetsClient::list_websets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExaWebsetListResult {
    pub websets: Vec<NormalizedExaWebset>,
    pub pages_fetched: usize,
}

/// Pagination bounds for [`ExaWebsetsClient::list_items`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExaWebsetItemsRequest {
    pub initial_cursor: Option<String>,
    pub page_limit: usize,
    pub max_pages: usize,
    pub max_total_items: usize,
    pub timeout_ms: Option<u64>,
}

impl Default for ExaWebsetItemsRequest {
    fn default() -> Self {
        Self {
            initial_cursor: None,
            page_limit: DEFAULT_WEBSET_PAGE_LIMIT,
            max_pages: DEFAULT_MAX_WEBSET_PAGES,
            max_total_items: DEFAULT_MAX_WEBSET_TOTAL_ITEMS,
            timeout_ms: None,
        }
    }
}

/// Complete paginated, normalized item collection returned by [`ExaWebsetsClient::list_items`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExaWebsetItemsResult {
    pub webset_id: String,
    pub pages_fetched: usize,
    pub payload: NormalizedExaPayload,
}

/// Configuration for [`ExaWebsetsClient`].
#[derive(Clone)]
pub struct ExaWebsetsConfig {
    base_url: Url,
    auth: ExaAuth,
    secret_operation: String,
    transport_limits: ExaTransportLimits,
    normalization_limits: ExaNormalizationLimits,
}

impl fmt::Debug for ExaWebsetsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (safe_url, _) = sanitize_and_scrub_url(self.base_url.as_str(), 256);
        formatter
            .debug_struct("ExaWebsetsConfig")
            .field("base_url", &safe_url)
            .field("auth", &self.auth)
            .field("secret_operation", &self.secret_operation)
            .field("transport_limits", &self.transport_limits)
            .field("normalization_limits", &self.normalization_limits)
            .finish()
    }
}

impl ExaWebsetsConfig {
    /// Construct a default `Exa` `Websets` config targeting [`EXA_WEBSETS_DEFAULT_ENDPOINT`] with
    /// an opaque [`SecretHandleId`] injected via `x-api-key`.
    pub fn new(secret_handle: SecretHandleId) -> Result<Self, ExaError> {
        let base_url = Url::parse(EXA_WEBSETS_DEFAULT_ENDPOINT).map_err(|err| {
            ExaError::invalid_argument(format!("invalid default Websets URL: {err}"))
        })?;
        Ok(Self {
            base_url,
            auth: ExaAuth::api_key(secret_handle),
            secret_operation: EXA_WEBSETS_SECRET_OPERATION.to_owned(),
            transport_limits: ExaTransportLimits::default(),
            normalization_limits: ExaNormalizationLimits::default(),
        })
    }

    /// Override the `Websets` base URL (must pass [`ExaSsrfGuard`] before dispatch).
    pub fn with_base_url(mut self, raw_url: &str) -> Result<Self, ExaError> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let parsed = Url::parse(trimmed).map_err(|err| {
            ExaError::invalid_argument(format!("invalid Websets base URL: {err}"))
        })?;
        self.base_url = parsed;
        Ok(self)
    }

    /// Override the [`ExaAuth`] credential descriptor (opaque [`SecretHandleId`] only).
    pub fn with_auth(mut self, auth: ExaAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Override the `CapabilitySpec::SecretUse` operation tag checked before dispatch.
    pub fn with_secret_operation(mut self, operation: impl Into<String>) -> Result<Self, ExaError> {
        let trimmed = operation.into().trim().to_owned();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(ExaError::invalid_argument(
                "secret operation must be 1..=128 bytes",
            ));
        }
        self.secret_operation = trimmed;
        Ok(self)
    }

    /// Override transport bounds.
    pub fn with_transport_limits(mut self, limits: ExaTransportLimits) -> Self {
        self.transport_limits = limits.clamped();
        self
    }

    /// Override payload normalization bounds.
    pub fn with_normalization_limits(mut self, limits: ExaNormalizationLimits) -> Self {
        self.normalization_limits = limits.clamped();
        self
    }

    /// Borrow the configured base [`Url`].
    pub const fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Borrow the required [`ExaAuth`].
    pub const fn auth(&self) -> &ExaAuth {
        &self.auth
    }
}

/// Fail-closed `Exa` `Websets` client backed by [`ExaHttpTransport`].
pub struct ExaWebsetsClient {
    config: ExaWebsetsConfig,
    transport: ExaHttpTransport,
}

impl fmt::Debug for ExaWebsetsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExaWebsetsClient")
            .field("config", &self.config)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl ExaWebsetsClient {
    /// Construct an [`ExaWebsetsClient`] validating `config.base_url` immediately against
    /// `ssrf_guard`.
    pub fn new(
        config: ExaWebsetsConfig,
        broker: Arc<dyn HttpCredentialBroker>,
        ssrf_guard: ExaSsrfGuard,
    ) -> Result<Self, ExaError> {
        ssrf_guard.validate_parsed_url(&config.base_url)?;
        let transport = ExaHttpTransport::new(broker, ssrf_guard, config.transport_limits);
        Ok(Self { config, transport })
    }

    /// Borrow the active [`ExaWebsetsConfig`].
    pub const fn config(&self) -> &ExaWebsetsConfig {
        &self.config
    }

    /// Canonical `scheme://host:port` origin contacted by this client.
    pub fn endpoint_origin(&self) -> String {
        canonical_origin_str(&self.config.base_url)
    }

    /// Capabilities required in `granted_capabilities` to invoke this client.
    pub fn required_capabilities(&self) -> Result<Vec<CapabilitySpec>, ExaError> {
        required_exa_capabilities(
            &self.config.base_url,
            Some(&self.config.auth),
            &self.config.secret_operation,
        )
    }

    /// Verify fail-closed that `granted_capabilities` satisfies this client's required
    /// `NetworkConnect(RedirectPolicy::DenyAll)` and `SecretUse` capabilities.
    pub fn verify_capabilities(
        &self,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(), SdkError> {
        verify_exa_capabilities(
            granted_capabilities,
            &self.config.base_url,
            Some(&self.config.auth),
            &self.config.secret_operation,
        )
    }

    /// Create a new `Webset` (`POST /websets`).
    pub async fn create_webset(
        &self,
        request: &ExaCreateWebsetRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<NormalizedExaWebset, ExaError> {
        let query = request.search.query.trim();
        if query.is_empty() {
            return Err(ExaError::invalid_argument(
                "Webset search query must not be empty",
            ));
        }
        if query.len() > MAX_WEBSET_QUERY_BYTES {
            return Err(ExaError::capacity_exceeded(format!(
                "Webset search query exceeded {MAX_WEBSET_QUERY_BYTES} bytes"
            )));
        }
        if request.search.count == 0 || request.search.count > HARD_MAX_WEBSET_CREATE_COUNT {
            return Err(ExaError::invalid_argument(format!(
                "Webset search count must be in 1..={HARD_MAX_WEBSET_CREATE_COUNT}"
            )));
        }
        if request.search.criteria.len() > MAX_WEBSET_CRITERIA {
            return Err(ExaError::capacity_exceeded(format!(
                "Webset criteria exceeded maximum of {MAX_WEBSET_CRITERIA}"
            )));
        }
        if request.enrichments.len() > MAX_WEBSET_ENRICHMENTS {
            return Err(ExaError::capacity_exceeded(format!(
                "Webset enrichments exceeded maximum of {MAX_WEBSET_ENRICHMENTS}"
            )));
        }
        if request.metadata.len() > MAX_WEBSET_METADATA_ENTRIES {
            return Err(ExaError::capacity_exceeded(format!(
                "Webset metadata exceeded maximum of {MAX_WEBSET_METADATA_ENTRIES} entries"
            )));
        }

        let mut search_obj = Map::new();
        search_obj.insert("query".to_owned(), json!(query));
        search_obj.insert("count".to_owned(), json!(request.search.count));
        if let Some(entity) = &request.search.entity {
            let trimmed = entity.trim();
            if trimmed.len() > 128 {
                return Err(ExaError::invalid_argument(
                    "Webset search entity must be at most 128 bytes",
                ));
            }
            if !trimmed.is_empty() {
                search_obj.insert("entity".to_owned(), json!({ "type": trimmed }));
            }
        }
        if !request.search.criteria.is_empty() {
            let mut criteria = Vec::with_capacity(request.search.criteria.len());
            for crit in &request.search.criteria {
                let trimmed = crit.trim();
                if trimmed.is_empty() || trimmed.len() > 1_024 {
                    return Err(ExaError::invalid_argument(
                        "Webset criterion must be 1..=1024 bytes",
                    ));
                }
                criteria.push(json!({ "description": trimmed }));
            }
            search_obj.insert("criteria".to_owned(), Value::Array(criteria));
        }

        let mut body_obj = Map::new();
        body_obj.insert("search".to_owned(), Value::Object(search_obj));
        if let Some(ext_id) = &request.external_id {
            let trimmed = ext_id.trim();
            if trimmed.is_empty() || trimmed.len() > MAX_WEBSET_ID_BYTES {
                return Err(ExaError::invalid_argument(format!(
                    "Webset external_id must be 1..={MAX_WEBSET_ID_BYTES} bytes"
                )));
            }
            body_obj.insert("externalId".to_owned(), json!(trimmed));
        }
        if !request.enrichments.is_empty() {
            let mut enrichments = Vec::with_capacity(request.enrichments.len());
            for item in &request.enrichments {
                let desc = item.description.trim();
                if desc.is_empty() || desc.len() > 1_024 {
                    return Err(ExaError::invalid_argument(
                        "Webset enrichment description must be 1..=1024 bytes",
                    ));
                }
                let mut entry = Map::new();
                entry.insert("description".to_owned(), json!(desc));
                if let Some(fmt_val) = &item.format {
                    let trimmed = fmt_val.trim();
                    if !trimmed.is_empty() {
                        entry.insert("format".to_owned(), json!(trimmed));
                    }
                }
                enrichments.push(Value::Object(entry));
            }
            body_obj.insert("enrichments".to_owned(), Value::Array(enrichments));
        }
        if !request.metadata.is_empty() {
            for (key, val) in &request.metadata {
                if key.trim().is_empty() || key.len() > 128 || val.len() > 1_024 {
                    return Err(ExaError::invalid_argument(
                        "Webset metadata keys must be 1..=128 bytes and values <= 1024 bytes",
                    ));
                }
            }
            body_obj.insert("metadata".to_owned(), json!(request.metadata));
        }

        let url = self.build_endpoint_url(&["websets"], None, None)?;
        let payload = self
            .send_json_request(
                HttpMethod::Post,
                url,
                Some(Value::Object(body_obj)),
                call_ctx,
                request.timeout_ms,
            )
            .await?;
        normalize_exa_webset(&payload, &self.config.normalization_limits)
    }

    /// Retrieve a `Webset` by identifier (`GET /websets/{webset_id}`).
    pub async fn get_webset(
        &self,
        webset_id: &str,
        call_ctx: ExaCallContext<'_>,
        timeout_ms_override: Option<u64>,
    ) -> Result<NormalizedExaWebset, ExaError> {
        let valid_id = validate_webset_id(webset_id)?;
        let url = self.build_endpoint_url(&["websets", valid_id], None, None)?;
        let payload = self
            .send_json_request(HttpMethod::Get, url, None, call_ctx, timeout_ms_override)
            .await?;
        normalize_exa_webset(&payload, &self.config.normalization_limits)
    }

    /// Cancel an active `Webset` (`POST /websets/{webset_id}/cancel`).
    pub async fn cancel_webset(
        &self,
        webset_id: &str,
        call_ctx: ExaCallContext<'_>,
        timeout_ms_override: Option<u64>,
    ) -> Result<NormalizedExaWebset, ExaError> {
        let valid_id = validate_webset_id(webset_id)?;
        let url = self.build_endpoint_url(&["websets", valid_id, "cancel"], None, None)?;
        let payload = self
            .send_json_request(
                HttpMethod::Post,
                url,
                Some(json!({})),
                call_ctx,
                timeout_ms_override,
            )
            .await?;
        normalize_exa_webset(&payload, &self.config.normalization_limits)
    }

    /// List `Websets` across bounded pages (`GET /websets`), failing closed with
    /// [`ExaError::PaginationExhausted`] if `next_cursor` or `has_more` remains after `max_pages`.
    pub async fn list_websets(
        &self,
        request: &ExaWebsetListRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<ExaWebsetListResult, ExaError> {
        validate_pagination_bounds(
            request.page_limit,
            request.max_pages,
            request.max_total_items,
        )?;
        let mut cursor = match &request.initial_cursor {
            Some(raw) => Some(validate_cursor(raw)?.to_owned()),
            None => None,
        };

        let mut seen_cursors = HashSet::new();
        if let Some(first_cursor) = &cursor {
            seen_cursors.insert(first_cursor.clone());
        }

        let mut websets = Vec::new();
        let mut pages_fetched: usize = 0;

        loop {
            let url =
                self.build_endpoint_url(&["websets"], Some(request.page_limit), cursor.as_deref())?;
            let page = self
                .send_json_request(HttpMethod::Get, url, None, call_ctx, request.timeout_ms)
                .await?;
            pages_fetched = pages_fetched
                .checked_add(1)
                .ok_or_else(|| ExaError::capacity_exceeded("page counter overflow"))?;

            let Some(entries) = page.get("data").and_then(Value::as_array) else {
                return Err(ExaError::malformed_response(
                    "Websets list page is missing `data` array",
                ));
            };
            let next_total = websets
                .len()
                .checked_add(entries.len())
                .ok_or_else(|| ExaError::capacity_exceeded("webset item count overflow"))?;
            if next_total > request.max_total_items {
                return Err(ExaError::capacity_exceeded(format!(
                    "Websets list exceeded max_total_items limit of {}",
                    request.max_total_items
                )));
            }

            for entry in entries {
                websets.push(normalize_exa_webset(
                    entry,
                    &self.config.normalization_limits,
                )?);
            }

            match extract_next_cursor(&page)? {
                None => {
                    return Ok(ExaWebsetListResult {
                        websets,
                        pages_fetched,
                    });
                }
                Some(next_cursor) => {
                    if pages_fetched >= request.max_pages {
                        return Err(ExaError::PaginationExhausted {
                            operation: "list_websets",
                            pages_fetched,
                            max_pages: request.max_pages,
                        });
                    }
                    if !seen_cursors.insert(next_cursor.clone()) {
                        return Err(ExaError::malformed_response(
                            "Websets pagination returned a repeated cursor",
                        ));
                    }
                    cursor = Some(next_cursor);
                }
            }
        }
    }

    /// List items belonging to a `Webset` across bounded pages (`GET /websets/{webset_id}/items`),
    /// failing closed with [`ExaError::PaginationExhausted`] if `next_cursor` or `has_more`
    /// remains after `max_pages`.
    pub async fn list_items(
        &self,
        webset_id: &str,
        request: &ExaWebsetItemsRequest,
        call_ctx: ExaCallContext<'_>,
    ) -> Result<ExaWebsetItemsResult, ExaError> {
        let valid_id = validate_webset_id(webset_id)?;
        validate_pagination_bounds(
            request.page_limit,
            request.max_pages,
            request.max_total_items,
        )?;
        let mut cursor = match &request.initial_cursor {
            Some(raw) => Some(validate_cursor(raw)?.to_owned()),
            None => None,
        };

        let mut seen_cursors = HashSet::new();
        if let Some(first_cursor) = &cursor {
            seen_cursors.insert(first_cursor.clone());
        }

        let mut normalizer =
            ExaItemNormalizer::new(self.config.normalization_limits, request.max_total_items);
        let mut items_seen: usize = 0;
        let mut pages_fetched: usize = 0;

        loop {
            let url = self.build_endpoint_url(
                &["websets", valid_id, "items"],
                Some(request.page_limit),
                cursor.as_deref(),
            )?;
            let page = self
                .send_json_request(HttpMethod::Get, url, None, call_ctx, request.timeout_ms)
                .await?;
            pages_fetched = pages_fetched
                .checked_add(1)
                .ok_or_else(|| ExaError::capacity_exceeded("page counter overflow"))?;

            let Some(entries) = page.get("data").and_then(Value::as_array) else {
                return Err(ExaError::malformed_response(
                    "Websets items page is missing `data` array",
                ));
            };
            items_seen = items_seen
                .checked_add(entries.len())
                .ok_or_else(|| ExaError::capacity_exceeded("webset item count overflow"))?;
            if items_seen > request.max_total_items {
                return Err(ExaError::capacity_exceeded(format!(
                    "Websets items exceeded max_total_items limit of {}",
                    request.max_total_items
                )));
            }
            normalizer.push_raw_items(entries);

            match extract_next_cursor(&page)? {
                None => {
                    return Ok(ExaWebsetItemsResult {
                        webset_id: valid_id.to_owned(),
                        pages_fetched,
                        payload: normalizer.finish(),
                    });
                }
                Some(next_cursor) => {
                    if pages_fetched >= request.max_pages {
                        return Err(ExaError::PaginationExhausted {
                            operation: "list_items",
                            pages_fetched,
                            max_pages: request.max_pages,
                        });
                    }
                    if !seen_cursors.insert(next_cursor.clone()) {
                        return Err(ExaError::malformed_response(
                            "Websets items pagination returned a repeated cursor",
                        ));
                    }
                    cursor = Some(next_cursor);
                }
            }
        }
    }

    fn build_endpoint_url(
        &self,
        segments: &[&str],
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Url, ExaError> {
        let mut url = self.config.base_url.clone();
        {
            let mut path_segments = url
                .path_segments_mut()
                .map_err(|()| ExaError::invalid_argument("Websets base URL cannot be a base"))?;
            path_segments.pop_if_empty();
            for segment in segments {
                path_segments.push(segment);
            }
        }
        if limit.is_some() || cursor.is_some() {
            let mut query_pairs = url.query_pairs_mut();
            if let Some(page_limit) = limit {
                query_pairs.append_pair("limit", &page_limit.to_string());
            }
            if let Some(cursor_val) = cursor {
                query_pairs.append_pair("cursor", cursor_val);
            }
        }
        Ok(url)
    }

    async fn send_json_request(
        &self,
        method: HttpMethod,
        url: Url,
        body: Option<Value>,
        call_ctx: ExaCallContext<'_>,
        timeout_ms_override: Option<u64>,
    ) -> Result<Value, ExaError> {
        let (headers, body_bytes) = match body {
            Some(payload) => {
                let encoded = encode_json_bounded(
                    &payload,
                    self.transport.limits().max_request_bytes,
                    "Exa Websets JSON request",
                )?;
                (
                    vec![
                        ("content-type".to_owned(), "application/json".to_owned()),
                        ("accept".to_owned(), "application/json".to_owned()),
                    ],
                    encoded,
                )
            }
            None => (
                vec![("accept".to_owned(), "application/json".to_owned())],
                Vec::new(),
            ),
        };

        let accepted_ops = [self.config.secret_operation.as_str()];
        let response = self
            .transport
            .send(ExaHttpRequest {
                method,
                url,
                headers,
                body: body_bytes,
                auth: Some(&self.config.auth),
                accepted_operations: &accepted_ops,
                call_ctx,
                timeout_ms_override,
            })
            .await?;

        if !(200..300).contains(&response.status) {
            return Err(ExaError::http_status(response.status, &response.body));
        }

        serde_json::from_slice(&response.body).map_err(|err| {
            ExaError::malformed_response(format!("invalid Websets JSON response: {err}"))
        })
    }
}

fn validate_webset_id(raw: &str) -> Result<&str, ExaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBSET_ID_BYTES {
        return Err(ExaError::invalid_argument(format!(
            "webset_id must be 1..={MAX_WEBSET_ID_BYTES} bytes"
        )));
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ExaError::invalid_argument(
            "webset_id may contain only ASCII alphanumeric, `-`, and `_` characters",
        ));
    }
    Ok(trimmed)
}

fn validate_cursor(raw: &str) -> Result<&str, ExaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CURSOR_BYTES {
        return Err(ExaError::invalid_argument(format!(
            "pagination cursor must be 1..={MAX_CURSOR_BYTES} bytes"
        )));
    }
    if trimmed.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(ExaError::invalid_argument(
            "pagination cursor contains forbidden whitespace or control bytes",
        ));
    }
    Ok(trimmed)
}

fn validate_pagination_bounds(
    page_limit: usize,
    max_pages: usize,
    max_total_items: usize,
) -> Result<(), ExaError> {
    if page_limit == 0 || page_limit > HARD_MAX_WEBSET_PAGE_LIMIT {
        return Err(ExaError::invalid_argument(format!(
            "page_limit must be in 1..={HARD_MAX_WEBSET_PAGE_LIMIT}"
        )));
    }
    if max_pages == 0 || max_pages > HARD_MAX_WEBSET_PAGES {
        return Err(ExaError::invalid_argument(format!(
            "max_pages must be in 1..={HARD_MAX_WEBSET_PAGES}"
        )));
    }
    if max_total_items == 0 || max_total_items > HARD_MAX_WEBSET_TOTAL_ITEMS {
        return Err(ExaError::invalid_argument(format!(
            "max_total_items must be in 1..={HARD_MAX_WEBSET_TOTAL_ITEMS}"
        )));
    }
    Ok(())
}

/// Extract and validate `nextCursor` / `next_cursor` and `hasMore` / `has_more` fail-closed.
fn extract_next_cursor(page: &Value) -> Result<Option<String>, ExaError> {
    let has_more = page
        .get("hasMore")
        .or_else(|| page.get("has_more"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let raw_cursor = page
        .get("nextCursor")
        .or_else(|| page.get("next_cursor"))
        .and_then(|val| match val {
            Value::Null => None,
            Value::String(text) => {
                let trimmed = text.trim();
                (!trimmed.is_empty()).then_some(trimmed)
            }
            _ => Some("\x00"),
        });

    if let Some(cursor) = raw_cursor {
        let valid = validate_cursor(cursor)
            .map_err(|err| ExaError::malformed_response(format!("invalid next_cursor: {err}")))?;
        return Ok(Some(valid.to_owned()));
    }

    if has_more {
        return Err(ExaError::malformed_response(
            "Websets page reported has_more=true without a valid next_cursor",
        ));
    }

    Ok(None)
}
