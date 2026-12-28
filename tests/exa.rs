//! Behavior-focused integration and security tests for `Exa` `MCP` and `Websets` (`tool-web-exa`).

#![cfg(feature = "tool-web-exa")]

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, HttpBrokerRequest, HttpBrokerResponse, LogicalCallId,
    NetworkProtocol, RedirectPolicy, SecretHandleId, SessionId, ToolInvocation, ToolProgressUpdate,
    TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, EpochSnapshot, HttpCredentialBroker,
    ProgressReporter, ProgressSink, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_web::{
    DnsResolver, EXA_MCP_SECRET_OPERATION, EXA_MCP_TOOL_ID, EXA_WEBSETS_SECRET_OPERATION,
    EXA_WEBSETS_TOOL_ID, ExaAuth, ExaCallContext, ExaCreateWebsetRequest, ExaError, ExaMcpClient,
    ExaMcpCodeContextRequest, ExaMcpConfig, ExaMcpContentsRequest, ExaMcpSearchAdapter,
    ExaMcpSearchRequest, ExaMcpSearchType, ExaMcpTool, ExaNormalizationLimits, ExaPayloadKind,
    ExaSsrfGuard, ExaSsrfPolicy, ExaTransportLimits, ExaWebsetItemsRequest, ExaWebsetListRequest,
    ExaWebsetsClient, ExaWebsetsConfig, ExaWebsetsTool, FetchConfig, FetchTool, SafeHttpClient,
    SearchContext, SearchFencingEpochs, SearchProviderAdapter, SearchProviderChain,
    SearchProviderId, SearchQuery, SearchResponse, SearchResultItem, SearchTransport, SsrfGuard,
    SsrfPolicy, SsrfViolationKind, StaticDnsResolver, WebSearchTool, WebSearchToolConfig,
    WebToolError, build_rpc_server_with_exa, normalize_exa_payload,
    search::query::ParsedSearchQuery, verify_exa_capabilities,
};
use oms_wire::{WireError, proto::WireFaultCode};
use serde_json::{Value, json};
use url::Url;

type PinnedHandler = Arc<
    dyn Fn(&HttpBrokerRequest, &[SocketAddr]) -> Result<HttpBrokerResponse, SdkError> + Send + Sync,
>;

struct RecordingPinnedBroker {
    handler: PinnedHandler,
    pinned_calls: AtomicUsize,
    unpinned_calls: AtomicUsize,
    seen_requests: Mutex<Vec<(HttpBrokerRequest, Vec<SocketAddr>)>>,
}

impl RecordingPinnedBroker {
    fn new(handler: PinnedHandler) -> Arc<Self> {
        Arc::new(Self {
            handler,
            pinned_calls: AtomicUsize::new(0),
            unpinned_calls: AtomicUsize::new(0),
            seen_requests: Mutex::new(Vec::new()),
        })
    }

    fn pinned_call_count(&self) -> usize {
        self.pinned_calls.load(Ordering::SeqCst)
    }

    fn unpinned_call_count(&self) -> usize {
        self.unpinned_calls.load(Ordering::SeqCst)
    }

    fn captured_requests(&self) -> Vec<(HttpBrokerRequest, Vec<SocketAddr>)> {
        self.seen_requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        panic!("unpinned execute_http must never be called by Exa transport");
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        self.pinned_calls.fetch_add(1, Ordering::SeqCst);
        self.seen_requests
            .lock()
            .unwrap()
            .push((req.clone(), pinned_addrs.to_vec()));
        (self.handler)(&req, pinned_addrs)
    }
}

/// Broker that omits `execute_http_pinned` to prove fail-closed denial without unpinned fallback.
struct UnpinnedOnlyBroker {
    unpinned_calls: AtomicUsize,
}

impl UnpinnedOnlyBroker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            unpinned_calls: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

#[derive(Debug)]
struct CountingResolver {
    inner: StaticDnsResolver,
    calls: AtomicUsize,
}

impl CountingResolver {
    fn new(inner: StaticDnsResolver) -> Arc<Self> {
        Arc::new(Self {
            inner,
            calls: AtomicUsize::new(0),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DnsResolver for CountingResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(host, port).await
    }
}

#[derive(Debug)]
struct MismatchedPortResolver {
    wrong_port: u16,
}

#[async_trait]
impl DnsResolver for MismatchedPortResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
        Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            self.wrong_port,
        )])
    }
}

#[derive(Debug)]
struct SlowDnsResolver {
    delay: Duration,
}

#[async_trait]
impl DnsResolver for SlowDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
        tokio::time::sleep(self.delay).await;
        Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            port,
        )])
    }
}

fn public_exa_resolver() -> Arc<StaticDnsResolver> {
    Arc::new(
        StaticDnsResolver::new()
            .with_record(
                "mcp.exa.ai",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            )
            .with_record(
                "api.exa.ai",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))],
            ),
    )
}

fn json_response(status: u16, body: &Value, url: &str) -> HttpBrokerResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    HttpBrokerResponse {
        status,
        headers,
        body: serde_json::to_vec(body).unwrap(),
        final_url: url.to_owned(),
        redirect_count: 0,
    }
}

fn mock_tool_context(cancel: CancelSignal) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("exa tests do not touch host fs")),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel,
        earlier_settled: EarlierSettled::default(),
    }
}

fn tool_invocation(
    tool_id: &str,
    arguments_json: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(42),
        tool_id: tool_id.to_owned(),
        arguments_json,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::new(1),
        binding: None,
        granted_capabilities,
    }
}

#[tokio::test]
async fn exa_mcp_search_handles_json_and_sse_and_structured_content_payloads() {
    let handle = SecretHandleId::new("exa-mcp-key").unwrap();
    let call_counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&call_counter);

    let broker = RecordingPinnedBroker::new(Arc::new(move |req, pinned_addrs| {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(
            req.secret_handle.as_ref().map(SecretHandleId::as_str),
            Some("exa-mcp-key")
        );
        assert_eq!(req.credential_header.as_deref(), Some("x-api-key"));
        assert_eq!(
            pinned_addrs,
            &[SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );
        assert!(!req.url.contains("exaApiKey"));

        let parsed_body: Value = serde_json::from_slice(&req.body).unwrap();
        let req_id = parsed_body["id"].as_str().unwrap().to_owned();
        let step = counter_clone.fetch_add(1, Ordering::SeqCst);

        if step == 0 {
            let reply = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "structuredContent": {
                        "results": [
                            {
                                "id": "res-1",
                                "title": "Rust Async Guide",
                                "url": "https://docs.example.org/async",
                                "author": "Rust Team",
                                "publishedDate": "2026-01-10",
                                "summary": "Comprehensive async guide.",
                                "highlights": ["Structured concurrency with Tokio"]
                            }
                        ],
                        "requestId": "req-json-1",
                        "searchTime": 0.42,
                        "costDollars": { "total": 0.005 }
                    }
                }
            });
            Ok(json_response(200, &reply, &req.url))
        } else {
            let embedded = json!({
                "results": [
                    {
                        "title": "SSE Embedded Result",
                        "url": "https://sse.example.org/item",
                        "text": "Delivered via text/event-stream"
                    }
                ]
            });
            let sse_event = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        { "type": "text", "text": embedded.to_string() }
                    ]
                }
            });
            let sse_body = format!(
                "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{}}}}\n\n\
                 data: {sse_event}\n\n\
                 data: [DONE]\n\n"
            );
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_owned(), "text/event-stream".to_owned());
            Ok(HttpBrokerResponse {
                status: 200,
                headers,
                body: sse_body.into_bytes(),
                final_url: req.url.clone(),
                redirect_count: 0,
            })
        }
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let config = ExaMcpConfig::new(handle).unwrap();
    let client = ExaMcpClient::new(config, broker.clone(), guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let mut req = ExaMcpSearchRequest::new("rust async runtime");
    req.search_type = ExaMcpSearchType::Fast;
    req.include_domains = vec!["docs.example.org".to_owned()];

    let first = client.search(&req, ctx).await.unwrap();
    assert_eq!(first.kind, ExaPayloadKind::Search);
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].title, "Rust Async Guide");
    assert_eq!(
        first.items[0].url.as_deref(),
        Some("https://docs.example.org/async")
    );
    assert_eq!(first.request_id.as_deref(), Some("req-json-1"));
    assert!(!first.truncated);

    let second = client.search(&req, ctx).await.unwrap();
    assert_eq!(second.kind, ExaPayloadKind::Search);
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].title, "SSE Embedded Result");
    assert_eq!(broker.pinned_call_count(), 2);
    assert_eq!(broker.unpinned_call_count(), 0);
    let captured = broker.captured_requests();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0].0.url, "https://mcp.exa.ai/mcp");
    assert_eq!(captured[1].0.url, "https://mcp.exa.ai/mcp");
}

#[tokio::test]
async fn exa_mcp_contents_code_context_and_list_tools_execute_over_pinned_broker() {
    let handle = SecretHandleId::new("exa-mcp-tools-key").unwrap();
    let broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let req_id = body["id"].as_str().unwrap().to_owned();
        let method = body["method"].as_str().unwrap();

        let result = match method {
            "tools/list" => json!({
                "tools": [
                    {
                        "name": "web_search_exa",
                        "description": "Search the web",
                        "inputSchema": { "type": "object" }
                    },
                    {
                        "name": "get_code_context_exa",
                        "description": "Retrieve code examples",
                        "inputSchema": { "type": "object" }
                    }
                ]
            }),
            "tools/call" => {
                let tool_name = body["params"]["name"].as_str().unwrap();
                match tool_name {
                    "crawling_exa" => json!({
                        "content": [{ "type": "text", "text": "Extracted page markdown content." }]
                    }),
                    "get_code_context_exa" => json!({
                        "content": [{ "type": "text", "text": "fn main() { println!(\"ok\"); }" }]
                    }),
                    other => panic!("unexpected MCP tool `{other}`"),
                }
            }
            other => panic!("unexpected JSON-RPC method `{other}`"),
        };

        Ok(json_response(
            200,
            &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
            &req.url,
        ))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client =
        ExaMcpClient::new(ExaMcpConfig::new(handle).unwrap(), broker.clone(), guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let tools = client.list_tools(ctx).await.unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "web_search_exa");

    let contents_req = ExaMcpContentsRequest::new(vec!["https://example.org/docs".to_owned()]);
    let contents = client.contents(&contents_req, ctx).await.unwrap();
    assert_eq!(contents.kind, ExaPayloadKind::Text);
    assert_eq!(
        contents.text.as_deref(),
        Some("Extracted page markdown content.")
    );

    let code_req = ExaMcpCodeContextRequest::new("tokio select macro");
    let code = client.code_context(&code_req, ctx).await.unwrap();
    assert_eq!(code.kind, ExaPayloadKind::Text);
    assert!(code.text.as_deref().unwrap().contains("fn main()"));
    assert_eq!(broker.pinned_call_count(), 3);
}

#[tokio::test]
async fn exa_mcp_rejects_mismatched_json_rpc_id_and_protocol_errors_with_scrubbed_diagnostics() {
    let handle = SecretHandleId::new("exa-mcp-err-key").unwrap();
    let step = Arc::new(AtomicUsize::new(0));
    let step_clone = Arc::clone(&step);

    let broker = RecordingPinnedBroker::new(Arc::new(move |req, _pinned| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let req_id = body["id"].as_str().unwrap().to_owned();
        let idx = step_clone.fetch_add(1, Ordering::SeqCst);
        if idx == 0 {
            Ok(json_response(
                200,
                &json!({ "jsonrpc": "2.0", "id": "wrong-id-999", "result": {} }),
                &req.url,
            ))
        } else {
            Ok(json_response(
                200,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "\x1b[31mAuth failed\x1b[0m for x-api-key: exa_live_supersecret999"
                    }
                }),
                &req.url,
            ))
        }
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client = ExaMcpClient::new(ExaMcpConfig::new(handle).unwrap(), broker, guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let mismatch_err = client.list_tools(ctx).await.unwrap_err();
    assert!(matches!(mismatch_err, ExaError::MalformedResponse(_)));

    let rpc_err = client.list_tools(ctx).await.unwrap_err();
    match rpc_err {
        ExaError::JsonRpc { code, message } => {
            assert_eq!(code, -32001);
            assert!(!message.contains('\x1b'));
            assert!(!message.contains("exa_live_supersecret999"));
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected JsonRpc error, got {other:?}"),
    }
}

#[tokio::test]
async fn exa_websets_create_get_list_cancel_and_items_paginate_across_multiple_pages() {
    let handle = SecretHandleId::new("exa-websets-key").unwrap();
    let broker = RecordingPinnedBroker::new(Arc::new(|req, pinned| {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(
            pinned,
            &[SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)),
                443
            )]
        );
        let parsed = Url::parse(&req.url).unwrap();
        let path = parsed.path();
        let cursor = parsed
            .query_pairs()
            .find(|(key, _)| key == "cursor")
            .map(|(_, val)| val.into_owned());

        let payload = match (req.method.as_str(), path, cursor.as_deref()) {
            ("POST", "/websets/v0/websets", None) => json!({
                "id": "ws_alpha_01",
                "object": "webset",
                "status": "running",
                "externalId": "ext-1",
                "searches": [{ "id": "s1" }],
                "enrichments": []
            }),
            ("GET", "/websets/v0/websets/ws_alpha_01", None) => json!({
                "id": "ws_alpha_01",
                "object": "webset",
                "status": "idle",
                "searches": [{ "id": "s1" }],
                "enrichments": [{ "id": "e1" }]
            }),
            ("POST", "/websets/v0/websets/ws_alpha_01/cancel", None) => json!({
                "id": "ws_alpha_01",
                "object": "webset",
                "status": "canceled",
                "searches": [],
                "enrichments": []
            }),
            ("GET", "/websets/v0/websets", None) => json!({
                "data": [{ "id": "ws_1", "object": "webset", "status": "idle" }],
                "hasMore": true,
                "nextCursor": "cur-page-2"
            }),
            ("GET", "/websets/v0/websets", Some("cur-page-2")) => json!({
                "data": [{ "id": "ws_2", "object": "webset", "status": "running" }],
                "hasMore": false,
                "nextCursor": null
            }),
            ("GET", "/websets/v0/websets/ws_alpha_01/items", None) => json!({
                "data": [{
                    "id": "item_1",
                    "object": "webset_item",
                    "websetId": "ws_alpha_01",
                    "properties": {
                        "type": "company",
                        "url": "https://acme.example.com",
                        "company": { "name": "Acme Robotics" },
                        "description": "Industrial robotics"
                    }
                }],
                "hasMore": true,
                "nextCursor": "items-cur-2"
            }),
            ("GET", "/websets/v0/websets/ws_alpha_01/items", Some("items-cur-2")) => json!({
                "data": [{
                    "id": "item_2",
                    "object": "webset_item",
                    "websetId": "ws_alpha_01",
                    "properties": {
                        "type": "company",
                        "url": "https://beta.example.com",
                        "company": { "name": "Beta AI" },
                        "description": "Verification tooling"
                    }
                }],
                "hasMore": false
            }),
            other => panic!("unexpected websets route: {other:?}"),
        };
        Ok(json_response(200, &payload, &req.url))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client =
        ExaWebsetsClient::new(ExaWebsetsConfig::new(handle).unwrap(), broker, guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let mut create_req = ExaCreateWebsetRequest::new("Rust verification startups", 10);
    create_req.external_id = Some("ext-1".to_owned());
    let created = client.create_webset(&create_req, ctx).await.unwrap();
    assert_eq!(created.id, "ws_alpha_01");
    assert_eq!(created.status, "running");

    let fetched = client.get_webset("ws_alpha_01", ctx, None).await.unwrap();
    assert_eq!(fetched.status, "idle");
    assert_eq!(fetched.enrichment_count, 1);

    let listed = client
        .list_websets(
            &ExaWebsetListRequest {
                max_pages: 3,
                ..ExaWebsetListRequest::default()
            },
            ctx,
        )
        .await
        .unwrap();
    assert_eq!(listed.pages_fetched, 2);
    assert_eq!(listed.websets.len(), 2);

    let items = client
        .list_items(
            "ws_alpha_01",
            &ExaWebsetItemsRequest {
                max_pages: 3,
                ..ExaWebsetItemsRequest::default()
            },
            ctx,
        )
        .await
        .unwrap();
    assert_eq!(items.pages_fetched, 2);
    assert_eq!(items.payload.kind, ExaPayloadKind::WebsetItems);
    assert_eq!(items.payload.items.len(), 2);
    assert_eq!(items.payload.items[0].title, "Acme Robotics");
    assert_eq!(items.payload.items[1].title, "Beta AI");

    let canceled = client
        .cancel_webset("ws_alpha_01", ctx, None)
        .await
        .unwrap();
    assert_eq!(canceled.status, "canceled");
}

#[tokio::test]
async fn exa_websets_pagination_fails_closed_when_next_cursor_remains_after_max_pages() {
    let handle = SecretHandleId::new("exa-websets-page-cap").unwrap();
    let page_seq = Arc::new(AtomicUsize::new(0));
    let seq_clone = Arc::clone(&page_seq);

    let broker = RecordingPinnedBroker::new(Arc::new(move |req, _pinned| {
        let num = seq_clone.fetch_add(1, Ordering::SeqCst) + 1;
        let parsed = Url::parse(&req.url).unwrap();
        let body = if parsed.path().ends_with("/items") {
            json!({
                "data": [{ "id": format!("item_{num}"), "title": format!("Item {num}") }],
                "hasMore": true,
                "nextCursor": format!("cursor-{num}")
            })
        } else {
            json!({
                "data": [{ "id": format!("ws_{num}"), "status": "running" }],
                "hasMore": true,
                "nextCursor": format!("ws-cursor-{num}")
            })
        };
        Ok(json_response(200, &body, &req.url))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client =
        ExaWebsetsClient::new(ExaWebsetsConfig::new(handle).unwrap(), broker, guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let list_err = client
        .list_websets(
            &ExaWebsetListRequest {
                max_pages: 2,
                ..ExaWebsetListRequest::default()
            },
            ctx,
        )
        .await
        .unwrap_err();
    assert_eq!(
        list_err,
        ExaError::PaginationExhausted {
            operation: "list_websets",
            pages_fetched: 2,
            max_pages: 2,
        }
    );

    let items_err = client
        .list_items(
            "ws_overflow_01",
            &ExaWebsetItemsRequest {
                max_pages: 2,
                ..ExaWebsetItemsRequest::default()
            },
            ctx,
        )
        .await
        .unwrap_err();
    assert_eq!(
        items_err,
        ExaError::PaginationExhausted {
            operation: "list_items",
            pages_fetched: 2,
            max_pages: 2,
        }
    );
}

#[tokio::test]
async fn exa_websets_rejects_path_traversal_ids_repeated_cursors_and_missing_cursor_on_has_more() {
    let handle = SecretHandleId::new("exa-websets-validate").unwrap();
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_clone = Arc::clone(&mode);

    let broker = RecordingPinnedBroker::new(Arc::new(move |req, _pinned| {
        let step = mode_clone.fetch_add(1, Ordering::SeqCst);
        let body = if step < 2 {
            // Repeats the exact same cursor across pages -> must fail closed.
            json!({
                "data": [{ "id": "item_loop", "title": "Loop" }],
                "hasMore": true,
                "nextCursor": "same-cursor"
            })
        } else {
            // Reports hasMore: true with no nextCursor -> must fail closed.
            json!({
                "data": [{ "id": "item_bad", "title": "Bad" }],
                "hasMore": true
            })
        };
        Ok(json_response(200, &body, &req.url))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client =
        ExaWebsetsClient::new(ExaWebsetsConfig::new(handle).unwrap(), broker, guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    for bad_id in ["", "../admin", "ws/123", "ws?a=1", "ws#frag", "ws 123"] {
        assert!(
            matches!(
                client.get_webset(bad_id, ctx, None).await,
                Err(ExaError::InvalidArgument(_))
            ),
            "expected invalid webset_id rejection for `{bad_id}`"
        );
    }

    let repeat_err = client
        .list_items(
            "ws_repeat",
            &ExaWebsetItemsRequest {
                max_pages: 4,
                ..ExaWebsetItemsRequest::default()
            },
            ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(repeat_err, ExaError::MalformedResponse(_)));

    let missing_cursor_err = client
        .list_items("ws_missing_cur", &ExaWebsetItemsRequest::default(), ctx)
        .await
        .unwrap_err();
    assert!(matches!(missing_cursor_err, ExaError::MalformedResponse(_)));
}

#[tokio::test]
async fn empty_granted_capabilities_fails_closed_with_capability_denied_before_dns_or_network_io() {
    let handle = SecretHandleId::new("exa-cap-check").unwrap();
    let resolver = CountingResolver::new(
        StaticDnsResolver::new()
            .with_record(
                "mcp.exa.ai",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            )
            .with_record(
                "api.exa.ai",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))],
            ),
    );
    let broker = RecordingPinnedBroker::new(Arc::new(|_req, _pinned| {
        panic!("broker must not be invoked when capabilities are denied");
    }));

    let mcp_guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), resolver.clone());
    let mcp_client = Arc::new(
        ExaMcpClient::new(
            ExaMcpConfig::new(handle.clone()).unwrap(),
            broker.clone(),
            mcp_guard,
        )
        .unwrap(),
    );
    let ws_guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), resolver.clone());
    let ws_client = Arc::new(
        ExaWebsetsClient::new(
            ExaWebsetsConfig::new(handle.clone()).unwrap(),
            broker.clone(),
            ws_guard,
        )
        .unwrap(),
    );

    let empty_ctx = ExaCallContext::new(&[], EpochSnapshot::default());

    let mcp_err = mcp_client
        .search(&ExaMcpSearchRequest::new("rust"), empty_ctx)
        .await
        .unwrap_err();
    assert!(matches!(
        mcp_err,
        ExaError::Sdk(SdkError::CapabilityDenied(_))
    ));

    let ws_err = ws_client
        .get_webset("ws_1", empty_ctx, None)
        .await
        .unwrap_err();
    assert!(matches!(
        ws_err,
        ExaError::Sdk(SdkError::CapabilityDenied(_))
    ));

    let mcp_tool = ExaMcpTool::new(Arc::clone(&mcp_client));
    let mcp_tool_err = mcp_tool
        .execute(
            tool_invocation(
                EXA_MCP_TOOL_ID,
                json!({ "action": "search", "query": "rust" }),
                Vec::new(),
            ),
            mock_tool_context(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(mcp_tool_err, SdkError::CapabilityDenied(_)));

    let ws_tool = ExaWebsetsTool::new(Arc::clone(&ws_client));
    let ws_tool_err = ws_tool
        .execute(
            tool_invocation(
                EXA_WEBSETS_TOOL_ID,
                json!({ "action": "get", "webset_id": "ws_1" }),
                Vec::new(),
            ),
            mock_tool_context(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(ws_tool_err, SdkError::CapabilityDenied(_)));

    assert_eq!(resolver.call_count(), 0);
    assert_eq!(broker.pinned_call_count(), 0);
    assert_eq!(broker.unpinned_call_count(), 0);
}

#[test]
fn missing_deny_all_network_connect_or_secret_use_fails_closed_with_capability_denied() {
    let endpoint = Url::parse("https://mcp.exa.ai/mcp").unwrap();
    let handle = SecretHandleId::new("exa-secret-1").unwrap();
    let other_handle = SecretHandleId::new("exa-secret-other").unwrap();
    let auth = ExaAuth::api_key(handle.clone());

    let valid_net = CapabilitySpec::NetworkConnect {
        origin: "https://mcp.exa.ai".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    };
    let valid_secret = CapabilitySpec::SecretUse {
        secret_handle: handle.clone(),
        destination_origin: "https://mcp.exa.ai:443".to_owned(),
        operation: EXA_MCP_SECRET_OPERATION.to_owned(),
    };

    // Valid grant pair succeeds (canonical origin matches with or without explicit :443).
    verify_exa_capabilities(
        &[valid_net.clone(), valid_secret.clone()],
        &endpoint,
        Some(&auth),
        EXA_MCP_SECRET_OPERATION,
    )
    .unwrap();

    // Non-DenyAll redirect policy is rejected fail-closed.
    let same_origin_net = CapabilitySpec::NetworkConnect {
        origin: "https://mcp.exa.ai".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    };
    assert!(matches!(
        verify_exa_capabilities(
            &[same_origin_net, valid_secret.clone()],
            &endpoint,
            Some(&auth),
            EXA_MCP_SECRET_OPERATION,
        ),
        Err(SdkError::CapabilityDenied(_))
    ));

    // Missing SecretUse is rejected fail-closed.
    assert!(matches!(
        verify_exa_capabilities(
            std::slice::from_ref(&valid_net),
            &endpoint,
            Some(&auth),
            EXA_MCP_SECRET_OPERATION,
        ),
        Err(SdkError::CapabilityDenied(_))
    ));

    // Wrong SecretHandleId is rejected fail-closed.
    let wrong_handle_secret = CapabilitySpec::SecretUse {
        secret_handle: other_handle,
        destination_origin: "https://mcp.exa.ai".to_owned(),
        operation: EXA_MCP_SECRET_OPERATION.to_owned(),
    };
    assert!(matches!(
        verify_exa_capabilities(
            &[valid_net.clone(), wrong_handle_secret],
            &endpoint,
            Some(&auth),
            EXA_MCP_SECRET_OPERATION,
        ),
        Err(SdkError::CapabilityDenied(_))
    ));

    // Wrong SecretUse operation is rejected fail-closed.
    let wrong_op_secret = CapabilitySpec::SecretUse {
        secret_handle: handle,
        destination_origin: "https://mcp.exa.ai".to_owned(),
        operation: EXA_WEBSETS_SECRET_OPERATION.to_owned(),
    };
    assert!(matches!(
        verify_exa_capabilities(
            &[valid_net, wrong_op_secret],
            &endpoint,
            Some(&auth),
            EXA_MCP_SECRET_OPERATION,
        ),
        Err(SdkError::CapabilityDenied(_))
    ));
}

#[test]
fn ssrf_guard_enforces_https_default_and_blocks_all_non_global_ipv4_ipv6_and_internal_hostnames() {
    let guard = ExaSsrfGuard::default();

    let blocked_ssrf_urls = [
        ("http://mcp.exa.ai/mcp", SsrfViolationKind::DisallowedScheme),
        ("http://127.0.0.1/mcp", SsrfViolationKind::DisallowedScheme),
        ("file:///etc/passwd", SsrfViolationKind::DisallowedScheme),
        ("ftp://mcp.exa.ai/mcp", SsrfViolationKind::DisallowedScheme),
        (
            "https://user:pass@mcp.exa.ai/mcp",
            SsrfViolationKind::EmbeddedUserinfo,
        ),
        (
            "https://mcp.exa.ai/mcp#frag",
            SsrfViolationKind::InvalidAuthority,
        ),
        (
            "https://mcp.exa.ai:0/mcp",
            SsrfViolationKind::InvalidAuthority,
        ),
        ("https://127.0.0.1/mcp", SsrfViolationKind::LoopbackAddress),
        ("https://[::1]/mcp", SsrfViolationKind::LoopbackAddress),
        ("https://10.0.0.1/mcp", SsrfViolationKind::PrivateAddress),
        ("https://172.16.0.1/mcp", SsrfViolationKind::PrivateAddress),
        ("https://192.168.1.1/mcp", SsrfViolationKind::PrivateAddress),
        ("https://100.64.0.1/mcp", SsrfViolationKind::CgnatAddress),
        (
            "https://100.100.100.200/mcp",
            SsrfViolationKind::CgnatAddress,
        ),
        (
            "https://169.254.169.254/latest/meta-data/",
            SsrfViolationKind::LinkLocalOrMetadata,
        ),
        (
            "https://[fe80::1]/mcp",
            SsrfViolationKind::LinkLocalOrMetadata,
        ),
        ("https://[fc00::1]/mcp", SsrfViolationKind::PrivateAddress),
        (
            "https://[fd00:ec2::254]/mcp",
            SsrfViolationKind::PrivateAddress,
        ),
        ("https://[fec0::1]/mcp", SsrfViolationKind::PrivateAddress),
        ("https://224.0.0.1/mcp", SsrfViolationKind::MulticastAddress),
        ("https://[ff02::1]/mcp", SsrfViolationKind::MulticastAddress),
        ("https://0.0.0.0/mcp", SsrfViolationKind::UnspecifiedAddress),
        ("https://[::]/mcp", SsrfViolationKind::UnspecifiedAddress),
        ("https://192.0.2.1/mcp", SsrfViolationKind::ReservedAddress),
        (
            "https://192.88.99.1/mcp",
            SsrfViolationKind::ReservedAddress,
        ),
        ("https://198.18.0.1/mcp", SsrfViolationKind::ReservedAddress),
        ("https://240.0.0.1/mcp", SsrfViolationKind::ReservedAddress),
        (
            "https://[::ffff:127.0.0.1]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[::ffff:93.184.216.34]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[::ffff:0:127.0.0.1]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[::127.0.0.1]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[64:ff9b::169.254.169.254]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[64:ff9b:1::93.184.216.34]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[2002:7f00:0001::1]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[2002:5db8:d822::1]/mcp",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "https://[2001:0000:4136:e378:8000:63bf:a247:27dd]/mcp",
            SsrfViolationKind::ReservedAddress,
        ),
        (
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[2001:0000:4136:e378:8000:63bf:80ff:fffe]/mcp",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "https://[2001:db8::1]/mcp",
            SsrfViolationKind::ReservedAddress,
        ),
        ("https://[3fff::1]/mcp", SsrfViolationKind::ReservedAddress),
        ("https://intranet/mcp", SsrfViolationKind::BlockedHostname),
        ("https://localhost/mcp", SsrfViolationKind::BlockedHostname),
        (
            "https://sub.localhost/mcp",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "https://svc.internal/mcp",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "https://printer.local/mcp",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "https://host.localdomain/mcp",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "https://1.0.0.127.in-addr.arpa/mcp",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "https://metadata.google.internal/computeMetadata/v1/",
            SsrfViolationKind::BlockedHostname,
        ),
        (
            "https://metadata.custom.example/v1",
            SsrfViolationKind::BlockedHostname,
        ),
    ];

    for (raw, expected_kind) in blocked_ssrf_urls {
        let err = guard
            .validate_url_syntax(raw)
            .expect_err(&format!("expected SSRF block for `{raw}`"));
        match err {
            ExaError::SsrfBlocked { kind, .. } => {
                assert_eq!(kind, expected_kind, "wrong violation kind for `{raw}`");
            }
            other => panic!("expected SsrfBlocked for `{raw}`, got `{other:?}`"),
        }
    }

    // Raw API key in URL query string is rejected fail-closed.
    assert!(matches!(
        guard.validate_url_syntax("https://mcp.exa.ai/mcp?exaApiKey=raw_secret_123"),
        Err(ExaError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn ssrf_guard_blocks_non_loopback_dns_rebinding_port_mismatch_and_slow_dns_timeout() {
    // 1. Even with loopback_for_tests enabled, a non-loopback domain resolving to loopback MUST fail.
    let rebind_resolver = Arc::new(
        StaticDnsResolver::new()
            .with_record("rebind.example.com", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            .with_record(
                "rebind-v6.example.com",
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            )
            .with_record("localhost", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    );
    let loopback_guard =
        ExaSsrfGuard::with_resolver(ExaSsrfPolicy::loopback_for_tests(), rebind_resolver);

    let rebind_v4 = Url::parse("https://rebind.example.com/mcp").unwrap();
    assert!(matches!(
        loopback_guard.validate_and_resolve(&rebind_v4).await,
        Err(ExaError::SsrfBlocked {
            kind: SsrfViolationKind::LoopbackAddress,
            ..
        })
    ));

    let rebind_v6 = Url::parse("https://rebind-v6.example.com/mcp").unwrap();
    assert!(matches!(
        loopback_guard.validate_and_resolve(&rebind_v6).await,
        Err(ExaError::SsrfBlocked {
            kind: SsrfViolationKind::LoopbackAddress,
            ..
        })
    ));

    // Direct localhost over http IS permitted under explicit test loopback opt-in.
    let direct_local = Url::parse("http://localhost:8080/mcp").unwrap();
    let validated = loopback_guard
        .validate_and_resolve(&direct_local)
        .await
        .unwrap();
    assert_eq!(
        validated.pinned_addrs,
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)]
    );

    // Plaintext http to non-loopback host remains blocked even under test loopback opt-in.
    assert!(matches!(
        loopback_guard.validate_url_syntax("http://rebind.example.com/mcp"),
        Err(ExaError::SsrfBlocked {
            kind: SsrfViolationKind::DisallowedScheme,
            ..
        })
    ));

    // 2. Mismatched resolved port is rejected fail-closed.
    let mismatch_guard = ExaSsrfGuard::with_resolver(
        ExaSsrfPolicy::strict(),
        Arc::new(MismatchedPortResolver { wrong_port: 8443 }),
    );
    let mcp_url = Url::parse("https://mcp.exa.ai/mcp").unwrap();
    assert!(matches!(
        mismatch_guard.validate_and_resolve(&mcp_url).await,
        Err(ExaError::SsrfBlocked {
            kind: SsrfViolationKind::InvalidAuthority,
            ..
        })
    ));

    // 3. Slow DNS lookup hits bounded DNS timeout.
    let slow_guard = ExaSsrfGuard::with_resolver(
        ExaSsrfPolicy::strict(),
        Arc::new(SlowDnsResolver {
            delay: Duration::from_secs(5),
        }),
    )
    .with_dns_timeout(Duration::from_millis(25));
    assert!(matches!(
        slow_guard.validate_and_resolve(&mcp_url).await,
        Err(ExaError::TimedOut(_))
    ));
}

#[tokio::test]
async fn unpinned_broker_fails_closed_with_capability_denied_without_falling_back_to_execute_http()
{
    let handle = SecretHandleId::new("exa-pin-required").unwrap();
    let broker = UnpinnedOnlyBroker::new();
    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client =
        ExaMcpClient::new(ExaMcpConfig::new(handle).unwrap(), broker.clone(), guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let err = client
        .search(&ExaMcpSearchRequest::new("pinned only"), ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, ExaError::Sdk(SdkError::CapabilityDenied(_))));
    assert!(err.is_capability_denied());
    assert_eq!(broker.unpinned_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redirect_count_or_3xx_status_is_rejected_fail_closed_under_deny_all() {
    let handle = SecretHandleId::new("exa-no-redirect").unwrap();

    for (status, redirect_count) in [(302, 0), (307, 0), (200, 1)] {
        let broker = RecordingPinnedBroker::new(Arc::new(move |req, _pinned| {
            Ok(HttpBrokerResponse {
                status,
                headers: BTreeMap::new(),
                body: b"{}".to_vec(),
                final_url: req.url.clone(),
                redirect_count,
            })
        }));
        let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
        let client =
            ExaMcpClient::new(ExaMcpConfig::new(handle.clone()).unwrap(), broker, guard).unwrap();
        let grants = client.required_capabilities().unwrap();
        let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

        let err = client.list_tools(ctx).await.unwrap_err();
        assert!(
            matches!(err, ExaError::RedirectDenied(_)),
            "expected RedirectDenied for status={status}, redirect_count={redirect_count}, got {err:?}"
        );
        assert!(matches!(SdkError::from(err), SdkError::CapabilityDenied(_)));
    }
}

#[test]
fn opaque_secret_handle_debug_and_url_checks_never_expose_raw_api_keys() {
    let handle = SecretHandleId::new("exa-opaque-handle-01").unwrap();
    let auth = ExaAuth::with_header(
        handle.clone(),
        "authorization",
        Some("Bearer raw_prefix_must_not_appear_in_debug ".to_owned()),
    )
    .unwrap();
    let debug_str = format!("{auth:?}");
    assert!(debug_str.contains("exa-opaque-handle-01"));
    assert!(!debug_str.contains("raw_prefix_must_not_appear_in_debug"));

    // Reserved headers are rejected for credential injection.
    assert!(ExaAuth::with_header(handle, "host", None).is_err());
}

#[test]
fn normalize_exa_payload_and_error_diagnostics_strip_terminal_escapes_scrub_secrets_and_truncate_utf8_safely()
 {
    let hostile = json!({
        "results": [
            {
                "id": "id-\x1b[2J1",
                "title": "\x1b]52;c;evil\x07\u{202E}Safe Title \u{1F980}\u{1F980}\u{1F980} exa_live_secret998877",
                "url": "https://alice:hunter2@docs.example.com/page?exaApiKey=exa_query_secret&q=rust#access_token=frag_sec",
                "author": "Author \x1b_apc_payload\x1b\\ Bearer super_secret_token_42",
                "text": "Overview x-api-key: raw_exa_secret_12345 sk-openai999 \u{2066}visible\u{200F} \u{65E5}\u{672C}\u{8A9E}",
                "highlights": [
                    "\u{009B}31mHighlight tvly-secret555\x1b[0m",
                    "Second highlight"
                ]
            },
            {
                "title": "Second item cut by max_items",
                "url": "https://docs.example.com/second"
            }
        ]
    });

    let limits = ExaNormalizationLimits {
        max_items: 1,
        max_title_bytes: 48,
        max_url_bytes: 256,
        max_text_bytes: 256,
        max_highlights_per_item: 1,
        max_highlight_bytes: 128,
        max_total_bytes: 1_024,
    };

    let normalized = normalize_exa_payload(&hostile, &limits);
    assert_eq!(normalized.kind, ExaPayloadKind::Search);
    assert!(normalized.truncated);
    assert_eq!(normalized.items.len(), 1);
    assert_eq!(normalized.items[0].highlights.len(), 1);

    let item = &normalized.items[0];
    let serialized = serde_json::to_string(&normalized).unwrap();
    for forbidden in [
        "\x1b",
        "\u{009B}",
        "\u{202E}",
        "\u{2066}",
        "\u{200F}",
        "exa_live_secret998877",
        "hunter2",
        "exa_query_secret",
        "frag_sec",
        "super_secret_token_42",
        "raw_exa_secret_12345",
        "sk-openai999",
        "tvly-secret555",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "forbidden pattern `{forbidden}` survived normalization: {serialized}"
        );
    }

    assert!(item.title.len() <= 48);
    assert!(item.url.as_deref().unwrap().contains("q=rust"));
    assert!(item.url.as_deref().unwrap().contains("[REDACTED]"));
    assert!(item.text.as_deref().unwrap().contains("visible"));

    // Error diagnostics also strip terminal escapes and scrub secrets on UTF-8 boundaries.
    let err = ExaError::http_status(
        401,
        b"\x1b[31mUnauthorized\x1b[0m \xF0\x9F\xA6\x80 exaApiKey=secret_99887766",
    );
    let rendered = err.to_string();
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains("secret_99887766"));
    assert!(rendered.contains("[REDACTED]"));

    // UTF-8-safe truncation never panics or splits multi-byte codepoints at any byte limit.
    let multibyte = "\u{1F980}\u{65E5}\u{672C}\u{8A9E}🦀";
    for limit in 0..=multibyte.len() {
        let (cut, _) = oms_tool_web::exa::sanitize_and_scrub_bounded(multibyte, limit);
        assert!(cut.len() <= limit);
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
    }
}

#[tokio::test]
async fn exa_mcp_search_adapter_and_tools_wire_into_web_search_and_rpc_server() {
    let handle = SecretHandleId::new("exa-wired-key").unwrap();
    let broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let req_id = body["id"].as_str().unwrap().to_owned();
        Ok(json_response(
            200,
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "results": [
                        {
                            "title": "Wired Exa MCP Hit",
                            "url": "https://wired.example.org/hit",
                            "summary": "Returned through ExaMcpSearchAdapter"
                        }
                    ]
                }
            }),
            &req.url,
        ))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let mcp_client = Arc::new(
        ExaMcpClient::new(
            ExaMcpConfig::new(handle.clone()).unwrap(),
            broker.clone(),
            guard.clone(),
        )
        .unwrap(),
    );
    let grants = mcp_client.required_capabilities().unwrap();

    // Adapter with valid grants answers through SearchProviderChain.
    let adapter = Arc::new(ExaMcpSearchAdapter::new(
        Arc::clone(&mcp_client),
        grants.clone(),
    ));
    let http = Arc::new(SafeHttpClient::new(SsrfGuard::new(SsrfPolicy::strict())).unwrap());
    let chain = Arc::new(SearchProviderChain::new(
        vec![adapter],
        SearchTransport::keyless_only(http),
    ));
    let report = chain
        .execute(
            &SearchQuery::new("oms exa mcp"),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(report.response.provider, SearchProviderId::Exa);
    assert_eq!(report.response.results.len(), 1);
    assert_eq!(report.response.results[0].title, "Wired Exa MCP Hit");

    // ExaMcpTool succeeds with explicit grants and fails closed on pre-cancelled context.
    let mcp_tool = Arc::new(ExaMcpTool::new(Arc::clone(&mcp_client)));
    let output = mcp_tool
        .execute(
            tool_invocation(
                EXA_MCP_TOOL_ID,
                json!({ "action": "search", "query": "oms exa mcp" }),
                grants,
            ),
            mock_tool_context(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!output.is_error);
    match &output.content_blocks[0] {
        ContentBlock::Text { text } => assert!(text.contains("Wired Exa MCP Hit")),
        other => panic!("expected text block, got {other:?}"),
    }

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    let cancelled = mcp_tool
        .execute(
            tool_invocation(
                EXA_MCP_TOOL_ID,
                json!({ "action": "list_tools" }),
                Vec::new(),
            ),
            mock_tool_context(cancel_rx),
        )
        .await
        .unwrap_err();
    assert!(matches!(cancelled, SdkError::Cancelled(_)));

    // Oversized request body fails closed before hitting the broker.
    let tiny_config = ExaMcpConfig::new(handle.clone())
        .unwrap()
        .with_transport_limits(ExaTransportLimits {
            max_request_bytes: 256,
            ..ExaTransportLimits::default()
        });
    let tiny_client = ExaMcpClient::new(tiny_config, broker.clone(), guard.clone()).unwrap();
    let tiny_grants = tiny_client.required_capabilities().unwrap();
    let big_query = "a".repeat(512);
    let cap_err = tiny_client
        .search(
            &ExaMcpSearchRequest::new(big_query),
            ExaCallContext::new(&tiny_grants, EpochSnapshot::default()),
        )
        .await
        .unwrap_err();
    assert!(matches!(cap_err, ExaError::CapacityExceeded(_)));

    // Oversized response body fails closed before JSON parsing.
    let huge_broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: vec![b' '; 512],
            final_url: req.url.clone(),
            redirect_count: 0,
        })
    }));
    let small_resp_config = ExaMcpConfig::new(handle.clone())
        .unwrap()
        .with_transport_limits(ExaTransportLimits {
            max_response_bytes: 256,
            ..ExaTransportLimits::default()
        });
    let small_resp_client =
        ExaMcpClient::new(small_resp_config, huge_broker, guard.clone()).unwrap();
    let small_resp_grants = small_resp_client.required_capabilities().unwrap();
    let resp_cap_err = small_resp_client
        .list_tools(ExaCallContext::new(
            &small_resp_grants,
            EpochSnapshot::default(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(resp_cap_err, ExaError::CapacityExceeded(_)));

    // ExaMcpSearchAdapter with empty grants fails closed inside SearchProviderChain.
    let denied_adapter = Arc::new(ExaMcpSearchAdapter::new(
        Arc::clone(&mcp_client),
        Vec::new(),
    ));
    let denied_http = Arc::new(SafeHttpClient::new(SsrfGuard::new(SsrfPolicy::strict())).unwrap());
    let denied_chain = SearchProviderChain::new(
        vec![denied_adapter],
        SearchTransport::keyless_only(denied_http),
    );
    let chain_err = denied_chain
        .execute(
            &SearchQuery::new("denied search"),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap_err();
    assert!(
        chain_err
            .to_string()
            .contains("granted_capabilities is empty")
    );

    // ExaWebsetsTool succeeds with valid grants and wires cleanly into RpcToolServer.
    let ws_broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        Ok(json_response(
            200,
            &json!({
                "id": "ws_tool_01",
                "object": "webset",
                "status": "running",
                "searches": [],
                "enrichments": []
            }),
            &req.url,
        ))
    }));
    let ws_client = Arc::new(
        ExaWebsetsClient::new(ExaWebsetsConfig::new(handle).unwrap(), ws_broker, guard).unwrap(),
    );
    let ws_grants = ws_client.required_capabilities().unwrap();
    let ws_tool = Arc::new(ExaWebsetsTool::new(ws_client));
    let ws_out = ws_tool
        .execute(
            tool_invocation(
                EXA_WEBSETS_TOOL_ID,
                json!({ "action": "create", "query": "rust tools", "count": 5 }),
                ws_grants,
            ),
            mock_tool_context(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!ws_out.is_error);
    match &ws_out.content_blocks[0] {
        ContentBlock::Text { text } => assert!(text.contains("ws_tool_01")),
        other => panic!("expected text block, got {other:?}"),
    }

    let fetch_tool = Arc::new(FetchTool::new(FetchConfig::default()).unwrap());
    let search_tool = Arc::new(WebSearchTool::new(chain, WebSearchToolConfig::default()));
    let _rpc_server =
        build_rpc_server_with_exa(fetch_tool, search_tool, Some(mcp_tool), Some(ws_tool));
}

struct CountingProgressSink {
    events: AtomicUsize,
}

impl CountingProgressSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.events.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ProgressSink for CountingProgressSink {
    async fn report(&self, _update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.events.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Debug)]
struct StaticFallbackAdapter;

#[async_trait]
impl SearchProviderAdapter for StaticFallbackAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Brave
    }

    fn label(&self) -> &'static str {
        "FallbackBrave"
    }

    fn endpoint_origin(&self) -> String {
        "https://api.search.brave.com:443".to_owned()
    }

    async fn search(
        &self,
        _query: &SearchQuery,
        _parsed: &ParsedSearchQuery,
        _ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        Ok(SearchResponse {
            provider: SearchProviderId::Brave,
            answer: Some("Fallback provider succeeded".to_owned()),
            results: vec![SearchResultItem {
                title: "Fallback Result".to_owned(),
                url: "https://fallback.example.org/doc".to_owned(),
                snippet: Some("Rotated cleanly after Exa MCP isError".to_owned()),
                published_date: None,
            }],
            citations: Vec::new(),
            related_questions: Vec::new(),
        })
    }
}

#[test]
fn scrubbing_redacts_json_colon_percent_encoded_queries_pem_keys_wire_errors_and_preserves_long_tokens()
 {
    let pem_full = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtokenpayload\n-----END RSA PRIVATE KEY-----";
    let pem_truncated = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwgg";

    let raw_payload = json!({
        "results": [{
            "title": "https://docs.example.org/very/long/benign/continuous/path/segment/index.html?view=full&section=overview",
            "url": "https://docs.example.org/page?exa%41piKey=raw_exa_99&api%5Fkey=raw_api_88&q=rust#access%5Ftoken=raw_frag_77",
            "text": format!(
                "{{\"access_token\": \"acc_secret_1\", \"client_secret\": \"csec_2\", \"secret\": \"sec_3\", \"token\": \"tok_4\"}} \\\"password\\\": \\\"pw_5\\\" sk_live_stripe1234 sk_test_stripe5678 xoxb-slack9999 glpat-gitlab8888 {pem_full} tail {pem_truncated}"
            )
        }]
    });

    let limits = ExaNormalizationLimits {
        max_title_bytes: 48,
        max_url_bytes: 256,
        max_text_bytes: 1_024,
        ..ExaNormalizationLimits::default()
    };
    let normalized = normalize_exa_payload(&raw_payload, &limits);
    assert_eq!(normalized.items.len(), 1);
    let item = &normalized.items[0];

    // Long continuous benign title (> 2 * max_title_bytes) is truncated, NOT wiped to "Untitled".
    assert_ne!(item.title, "Untitled");
    assert!(item.title.starts_with("https://docs.example.org/"));
    assert!(item.title.len() <= 48);

    // Percent-encoded sensitive query/fragment keys are redacted while benign params survive.
    let url = item.url.as_deref().unwrap();
    assert!(url.contains("q=rust"));
    assert!(url.contains("[REDACTED]"));

    let serialized = serde_json::to_string(&normalized).unwrap();
    for leaked in [
        "raw_exa_99",
        "raw_api_88",
        "raw_frag_77",
        "acc_secret_1",
        "csec_2",
        "sec_3",
        "tok_4",
        "pw_5",
        "sk_live_stripe1234",
        "sk_test_stripe5678",
        "xoxb-slack9999",
        "glpat-gitlab8888",
        "MIIEowIBAAKCAQEAtokenpayload",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwgg",
    ] {
        assert!(
            !serialized.contains(leaked),
            "credential `{leaked}` leaked in normalized payload: {serialized}"
        );
    }

    // JSON/colon secrets also scrub in HTTP error diagnostics and long benign tokens aren't wiped.
    let http_err = ExaError::http_status(
        401,
        br#"{"access_token":"json_acc_99","client_secret":"json_csec_88","password":"json_pw_77"}"#,
    );
    let rendered = http_err.to_string();
    assert!(!rendered.contains("json_acc_99"));
    assert!(!rendered.contains("json_csec_88"));
    assert!(!rendered.contains("json_pw_77"));
    assert!(rendered.contains("[REDACTED]"));

    let long_benign = format!("https://example.org/{}", "a".repeat(20_000));
    let long_diag = oms_tool_web::exa::sanitize_and_scrub_diagnostic(&long_benign);
    assert!(long_diag.starts_with("https://example.org/"));
    assert!(long_diag.ends_with("..."));
    assert!(long_diag.len() <= oms_tool_web::exa::MAX_ERROR_DIAGNOSTIC_BYTES);

    // Broker Wire / ConnectionLost errors are sanitized and scrubbed while preserving variants.
    let wire_err =
        ExaError::from_broker_sdk_error(SdkError::ConnectionLost(WireError::ConnectionClosed(
            "\x1b[31mclosed https://alice:secret_pw@mcp.exa.ai/?exaApiKey=wire_tok_1\x1b[0m"
                .to_owned(),
        )));
    assert!(matches!(
        wire_err,
        ExaError::Sdk(SdkError::ConnectionLost(_))
    ));
    let wire_str = wire_err.to_string();
    assert!(!wire_str.contains('\x1b'));
    assert!(!wire_str.contains("secret_pw"));
    assert!(!wire_str.contains("wire_tok_1"));

    let remote_err = ExaError::from_broker_sdk_error(SdkError::Wire(WireError::RemoteFault {
        code: WireFaultCode::InternalError,
        message: "\x1b[2Jfailed with client_secret: fault_secret_42".to_owned(),
    }));
    assert!(matches!(remote_err, ExaError::Sdk(SdkError::Wire(_))));
    assert!(!remote_err.to_string().contains('\x1b'));
    assert!(!remote_err.to_string().contains("fault_secret_42"));
}

#[tokio::test]
async fn mcp_tools_call_is_error_true_fails_closed_and_triggers_search_provider_chain_fallback() {
    let handle = SecretHandleId::new("exa-is-error-key").unwrap();
    let broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let req_id = body["id"].as_str().unwrap().to_owned();
        Ok(json_response(
            200,
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": "\x1b[31mUpstream quota exceeded\x1b[0m x-api-key: exa_leaked_key_999"
                    }]
                }
            }),
            &req.url,
        ))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let client =
        Arc::new(ExaMcpClient::new(ExaMcpConfig::new(handle).unwrap(), broker, guard).unwrap());
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let err = client
        .search(&ExaMcpSearchRequest::new("rust"), ctx)
        .await
        .unwrap_err();
    match &err {
        ExaError::ToolError { tool, message } => {
            assert_eq!(tool, "web_search_exa");
            assert!(!message.contains('\x1b'));
            assert!(!message.contains("exa_leaked_key_999"));
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected ExaError::ToolError, got {other:?}"),
    }

    // ExaMcpTool fails closed instead of returning Ok(ToolOutput { is_error: false }).
    let tool = ExaMcpTool::new(Arc::clone(&client));
    let tool_err = tool
        .execute(
            tool_invocation(
                EXA_MCP_TOOL_ID,
                json!({ "action": "search", "query": "rust" }),
                grants.clone(),
            ),
            mock_tool_context(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(tool_err, SdkError::Internal(_)));

    // SearchProviderChain rotates cleanly to the next provider on Exa MCP isError: true.
    let exa_adapter = Arc::new(ExaMcpSearchAdapter::new(client, grants));
    let fallback_adapter = Arc::new(StaticFallbackAdapter);
    let http = Arc::new(SafeHttpClient::new(SsrfGuard::new(SsrfPolicy::strict())).unwrap());
    let chain = SearchProviderChain::new(
        vec![exa_adapter, fallback_adapter],
        SearchTransport::keyless_only(http),
    );
    let report = chain
        .execute(&SearchQuery::new("rust"), SearchFencingEpochs::default())
        .await
        .unwrap();
    assert_eq!(report.response.provider, SearchProviderId::Brave);
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].provider, SearchProviderId::Exa);
    assert!(!report.failures[0].reason.contains("exa_leaked_key_999"));
}

#[tokio::test]
async fn http_localhost_resolving_to_non_loopback_ip_is_rejected_even_under_loopback_test_opt_in() {
    let poisoned_localhost = Arc::new(StaticDnsResolver::new().with_record(
        "localhost",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let guard =
        ExaSsrfGuard::with_resolver(ExaSsrfPolicy::loopback_for_tests(), poisoned_localhost);

    let plaintext_local_url = Url::parse("http://localhost:8080/mcp").unwrap();
    assert!(matches!(
        guard.validate_and_resolve(&plaintext_local_url).await,
        Err(ExaError::SsrfBlocked { .. })
    ));

    let tls_local_url = Url::parse("https://localhost:8443/mcp").unwrap();
    assert!(matches!(
        guard.validate_and_resolve(&tls_local_url).await,
        Err(ExaError::SsrfBlocked { .. })
    ));
}

#[tokio::test]
async fn websets_list_items_normalizes_incrementally_per_page_and_respects_normalization_max_items()
{
    let handle = SecretHandleId::new("exa-ws-norm-cap").unwrap();
    let broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        let parsed = Url::parse(&req.url).unwrap();
        let cursor = parsed
            .query_pairs()
            .find(|(key, _)| key == "cursor")
            .map(|(_, val)| val.into_owned());
        let body = match cursor.as_deref() {
            None => json!({
                "data": [
                    { "id": "i1", "title": "Item 1" },
                    { "id": "i2", "title": "Item 2" },
                    { "id": "i3", "title": "Item 3" }
                ],
                "hasMore": true,
                "nextCursor": "p2"
            }),
            Some("p2") => json!({
                "data": [
                    { "id": "i4", "title": "Item 4" },
                    { "id": "i5", "title": "Item 5" },
                    { "id": "i6", "title": "Item 6" }
                ],
                "hasMore": false
            }),
            other => panic!("unexpected cursor: {other:?}"),
        };
        Ok(json_response(200, &body, &req.url))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let config = ExaWebsetsConfig::new(handle)
        .unwrap()
        .with_normalization_limits(ExaNormalizationLimits {
            max_items: 3,
            ..ExaNormalizationLimits::default()
        });
    let client = ExaWebsetsClient::new(config, broker, guard).unwrap();
    let grants = client.required_capabilities().unwrap();
    let ctx = ExaCallContext::new(&grants, EpochSnapshot::default());

    let result = client
        .list_items(
            "ws_cap_test",
            &ExaWebsetItemsRequest {
                page_limit: 3,
                max_pages: 4,
                max_total_items: 10,
                ..ExaWebsetItemsRequest::default()
            },
            ctx,
        )
        .await
        .unwrap();

    assert_eq!(result.pages_fetched, 2);
    assert_eq!(result.payload.items.len(), 3);
    assert!(result.payload.truncated);
    assert_eq!(result.payload.items[0].title, "Item 1");
    assert_eq!(result.payload.items[2].title, "Item 3");
}

#[tokio::test]
async fn web_search_tool_declared_capabilities_authorize_exa_mcp_adapter_and_denied_tool_emits_zero_progress()
 {
    let handle = SecretHandleId::new("exa-web-search-cap").unwrap();
    let broker = RecordingPinnedBroker::new(Arc::new(|req, _pinned| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let req_id = body["id"].as_str().unwrap().to_owned();
        Ok(json_response(
            200,
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "results": [{
                        "title": "Authorized via WebSearchTool descriptor",
                        "url": "https://docs.example.org/websearch",
                        "summary": "Worked with web_search:exa grant"
                    }]
                }
            }),
            &req.url,
        ))
    }));

    let guard = ExaSsrfGuard::with_resolver(ExaSsrfPolicy::strict(), public_exa_resolver());
    let mcp_client = Arc::new(
        ExaMcpClient::new(
            ExaMcpConfig::new(handle.clone()).unwrap(),
            broker.clone(),
            guard.clone(),
        )
        .unwrap(),
    );

    // Derive required_capabilities directly from WebSearchTool::descriptor() (`web_search:exa`).
    let placeholder_adapter = Arc::new(ExaMcpSearchAdapter::new(
        Arc::clone(&mcp_client),
        Vec::new(),
    ));
    let http = Arc::new(SafeHttpClient::new(SsrfGuard::new(SsrfPolicy::strict())).unwrap());
    let probe_chain = Arc::new(SearchProviderChain::new(
        vec![placeholder_adapter],
        SearchTransport::keyless_only(Arc::clone(&http)),
    ));
    let probe_tool = WebSearchTool::new(probe_chain, WebSearchToolConfig::default());
    let web_search_grants = probe_tool.descriptor().required_capabilities;

    let authorized_adapter = Arc::new(ExaMcpSearchAdapter::new(
        Arc::clone(&mcp_client),
        web_search_grants,
    ));
    let live_chain = SearchProviderChain::new(
        vec![authorized_adapter],
        SearchTransport::keyless_only(http),
    );
    let report = live_chain
        .execute(
            &SearchQuery::new("web search grant compatibility"),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(report.response.provider, SearchProviderId::Exa);
    assert_eq!(report.response.results.len(), 1);
    assert_eq!(
        report.response.results[0].title,
        "Authorized via WebSearchTool descriptor"
    );

    // Denied ExaMcpTool call emits ZERO progress frames.
    let progress_sink = CountingProgressSink::new();
    let mcp_tool = ExaMcpTool::new(mcp_client);
    let denied_ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("no fs")),
        progress: ProgressReporter::new(LogicalCallId::new(9), progress_sink.clone()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };
    let denied = mcp_tool
        .execute(
            tool_invocation(
                EXA_MCP_TOOL_ID,
                json!({ "action": "search", "query": "blocked" }),
                Vec::new(),
            ),
            denied_ctx,
        )
        .await
        .unwrap_err();
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));
    assert_eq!(progress_sink.count(), 0);

    // ExaWebsetsTool input schema advertises enrichments and metadata matching Create input.
    let ws_client = Arc::new(
        ExaWebsetsClient::new(ExaWebsetsConfig::new(handle).unwrap(), broker, guard).unwrap(),
    );
    let ws_tool = ExaWebsetsTool::new(ws_client);
    let props = ws_tool.descriptor().input_schema_json["properties"]
        .as_object()
        .unwrap()
        .clone();
    assert!(props.contains_key("enrichments"));
    assert!(props.contains_key("metadata"));
}
