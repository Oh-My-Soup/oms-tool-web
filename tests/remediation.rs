//! Regression tests verifying Wave 1A verifier remediation findings in `oms-tool-web`.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, LogicalCallId, NetworkProtocol, RedirectPolicy, SecretHandleId,
    SessionId, ToolInvocation, ToolProgressUpdate, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, ProgressSink, SdkError,
    Tool, ToolExecutionContext,
};
use oms_tool_web::{
    DnsResolver, DuckDuckGoFlavor, DuckDuckGoSearchAdapter, FetchConfig, FetchRedirectPolicy,
    FetchTool, FirecrawlSearchAdapter, HtmlToMarkdownOptions, HttpMethod, MAX_RESOLVED_ADDRS,
    ReqwestWebHttpClient, SafeHttpClient, SafeHttpOutcome, SearchCitation, SearchContext,
    SearchFencingEpochs, SearchHttpReply, SearchHttpRequest, SearchProviderAdapter,
    SearchProviderChain, SearchProviderId, SearchQuery, SearchResponse, SearchResultItem,
    SearchTransport, SearxngSearchAdapter, SecretInjection, SsrfGuard, SsrfPolicy,
    SsrfViolationKind, WebHttpClient, WebHttpRequest, WebHttpResponse, WebToolError,
    html_to_markdown, parse_duckduckgo_results, search::query::ParsedSearchQuery,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

struct MockReply {
    status_line: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

type MockHandler = Arc<dyn Fn(&str, &str) -> MockReply + Send + Sync>;

async fn spawn_mock_server(handler: MockHandler) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                break;
            };
            let route_handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 1024];
                let mut header_end = None;
                let mut content_length = 0usize;

                while buf.len() < 64 * 1024 {
                    let Ok(read_n) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read_n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..read_n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|win| win == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in head_str.lines().skip(1) {
                                if let Some((name, val)) = line.split_once(':') {
                                    if name.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = val.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if buf.len() >= end + content_length {
                            break;
                        }
                    }
                }

                let Some(end) = header_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..end - 4]);
                let req_line = head.lines().next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let reply = route_handler(method, path);
                let mut raw = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status_line,
                    reply.body.len()
                );
                for (name, val) in &reply.headers {
                    raw.push_str(name);
                    raw.push_str(": ");
                    raw.push_str(val);
                    raw.push_str("\r\n");
                }
                raw.push_str("\r\n");

                if socket.write_all(raw.as_bytes()).await.is_err() {
                    return;
                }
                if socket.write_all(&reply.body).await.is_err() {
                    return;
                }
                if socket.shutdown().await.is_err() {}
            });
        }
    });

    (base_url, task)
}

#[derive(Default)]
struct RecordingProgressSink {
    messages: Mutex<Vec<String>>,
}

impl RecordingProgressSink {
    fn snapshot(&self) -> Vec<String> {
        self.messages.lock().unwrap().clone()
    }
}

#[async_trait]
impl ProgressSink for RecordingProgressSink {
    async fn report(&self, update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.messages.lock().unwrap().push(update.message);
        Ok(())
    }
}

fn tool_context_with_sink(sink: Arc<RecordingProgressSink>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("web tool uses no host fs")),
        progress: ProgressReporter::new(LogicalCallId::initial(), sink),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn make_invocation(tool_id: &str, arguments_json: serde_json::Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: tool_id.to_owned(),
        arguments_json,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

// ============================================================================
// Issue 1: FetchTool invocation_capabilities vs dispatch origin & redirect policy
// ============================================================================

#[tokio::test]
async fn fetch_tool_invocation_capabilities_align_with_normalized_site_origins_and_redirect_policy()
{
    let tool = FetchTool::new(FetchConfig::default()).unwrap();

    // Default FetchTool::new MUST use SameOriginOnly so execution matches invocation_capabilities.
    assert!(matches!(
        tool.client().redirect_policy(),
        FetchRedirectPolicy::SameOriginOnly { .. }
    ));

    // All cross-origin site normalizers MUST declare the normalized dispatch origin.
    let normalized_cases = [
        (
            "https://github.com/rust-lang/rust/blob/master/README.md",
            "https://raw.githubusercontent.com:443",
        ),
        (
            "https://github.com/rust-lang/rust/issues/42",
            "https://api.github.com:443",
        ),
        (
            "https://arxiv.org/abs/2401.12345",
            "https://export.arxiv.org:443",
        ),
        (
            "https://www.npmjs.com/package/@types/node",
            "https://registry.npmjs.org:443",
        ),
        (
            "https://stackoverflow.com/questions/11227809/sorted-array",
            "https://api.stackexchange.com:443",
        ),
        (
            "https://en.m.wikipedia.org/wiki/Rust_(programming_language)",
            "https://en.wikipedia.org:443",
        ),
        (
            "https://datatracker.ietf.org/doc/html/rfc9110",
            "https://www.rfc-editor.org:443",
        ),
        (
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
            "https://services.nvd.nist.gov:443",
        ),
        (
            "https://osv.dev/vulnerability/GHSA-1234-5678-90ab",
            "https://api.osv.dev:443",
        ),
    ];

    for (raw_url, expected_origin) in normalized_cases {
        let caps = tool
            .invocation_capabilities(&serde_json::json!({ "url": raw_url }))
            .unwrap();
        assert_eq!(
            caps,
            vec![CapabilitySpec::NetworkConnect {
                origin: expected_origin.to_owned(),
                protocol: NetworkProtocol::Https,
                redirect_policy: RedirectPolicy::SameOriginOnly,
            }],
            "capability origin mismatch for {raw_url}"
        );
    }

    // With `raw: true` or `:raw`, site rewriting is disabled so raw origin is requested.
    let raw_arg_caps = tool
        .invocation_capabilities(&serde_json::json!({
            "url": "https://github.com/rust-lang/rust/blob/master/README.md",
            "raw": true
        }))
        .unwrap();
    assert_eq!(
        raw_arg_caps,
        vec![CapabilitySpec::NetworkConnect {
            origin: "https://github.com:443".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::SameOriginOnly,
        }]
    );

    let raw_suffix_caps = tool
        .invocation_capabilities(&serde_json::json!({
            "url": "https://github.com/rust-lang/rust/blob/master/README.md:raw"
        }))
        .unwrap();
    assert_eq!(raw_suffix_caps, raw_arg_caps);

    // FollowValidated cannot be represented in oms_contracts::RedirectPolicy: BOTH
    // invocation_capabilities AND Tool::execute MUST fail closed with CapabilityDenied!
    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let follow_client = SafeHttpClient::new(guard)
        .unwrap()
        .with_redirect_policy(FetchRedirectPolicy::FollowValidated { max_hops: 5 });
    let follow_tool = FetchTool::with_client(Arc::new(follow_client), FetchConfig::default());

    let cap_err = follow_tool
        .invocation_capabilities(&serde_json::json!({ "url": "https://example.com/page" }))
        .unwrap_err();
    assert!(matches!(cap_err, SdkError::CapabilityDenied(_)));

    let sink = Arc::new(RecordingProgressSink::default());
    let exec_err = follow_tool
        .execute(
            make_invocation(
                "fetch",
                serde_json::json!({ "url": "https://example.com/page" }),
            ),
            tool_context_with_sink(Arc::clone(&sink)),
        )
        .await
        .unwrap_err();
    assert!(matches!(exec_err, SdkError::CapabilityDenied(_)));
    assert_eq!(sink.snapshot(), Vec::<String>::new());
}

// ============================================================================
// Issue 2: Keyless search adapters MUST enforce RedirectPolicy::DenyAll
// ============================================================================

#[tokio::test]
async fn keyless_search_adapters_refuse_redirects_even_on_permissive_http_client() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);

    let (target_url, target_srv) = spawn_mock_server(Arc::new(move |_method, _path| {
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        MockReply {
            status_line: "200 OK",
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: br#"{"results":[{"title":"Escaped","url":"https://evil.example/"}]}"#.to_vec(),
        }
    }))
    .await;

    let target_clone = target_url.clone();
    let (origin_url, origin_srv) = spawn_mock_server(Arc::new(move |_method, path| {
        if path.starts_with("/same-origin") {
            return MockReply {
                status_line: "302 Found",
                headers: vec![("Location".to_owned(), "/final".to_owned())],
                body: Vec::new(),
            };
        }
        MockReply {
            status_line: "302 Found",
            headers: vec![("Location".to_owned(), format!("{target_clone}/stolen"))],
            body: Vec::new(),
        }
    }))
    .await;

    // Deliberately pass a permissive FollowValidated SafeHttpClient to SearchTransport!
    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let permissive_http = Arc::new(
        SafeHttpClient::new(guard)
            .unwrap()
            .with_redirect_policy(FetchRedirectPolicy::FollowValidated { max_hops: 5 }),
    );
    let transport = SearchTransport::keyless_only(permissive_http);

    let ddg = Arc::new(
        DuckDuckGoSearchAdapter::new(DuckDuckGoFlavor::Html)
            .with_endpoint(&format!("{origin_url}/ddg-cross"))
            .unwrap(),
    );
    let searx = Arc::new(SearxngSearchAdapter::new(&format!("{origin_url}/searx"), None).unwrap());
    let firecrawl = Arc::new(
        FirecrawlSearchAdapter::new(None)
            .with_endpoint(&format!("{origin_url}/same-origin"))
            .unwrap(),
    );

    let chain = SearchProviderChain::new(vec![ddg, searx, firecrawl], transport);

    for provider_id in [
        SearchProviderId::DuckDuckGo,
        SearchProviderId::Searxng,
        SearchProviderId::Firecrawl,
    ] {
        let err = chain
            .execute(
                &SearchQuery::new("rust").with_provider(provider_id),
                SearchFencingEpochs::default(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("DenyAll") || err.to_string().contains("redirect"),
            "expected redirect denial for {provider_id}, got: {err}"
        );
    }

    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must NEVER be contacted by keyless search adapters"
    );

    origin_srv.abort();
    target_srv.abort();
}

// ============================================================================
// Issue 3: Pinned SocketAddr validation & DNS resolution timeout deadlines
// ============================================================================

#[tokio::test]
async fn reqwest_client_rejects_unvalidated_pinned_addrs_before_connecting() {
    let client = ReqwestWebHttpClient::new(SsrfGuard::new(SsrfPolicy::strict())).unwrap();
    let public_url = Url::parse("https://public.example/resource").unwrap();

    let malicious_pins = [
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            SsrfViolationKind::LoopbackAddress,
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
            SsrfViolationKind::LinkLocalOrMetadata,
        ),
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
            SsrfViolationKind::PrivateAddress,
        ),
        (
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)),
                443,
            ),
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0xa9fe, 0xa9fe)),
                443,
            ),
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
    ];

    for (addr, expected_kind) in malicious_pins {
        let req = WebHttpRequest {
            method: HttpMethod::Get,
            url: public_url.clone(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: Duration::from_secs(2),
            max_response_bytes: 1024,
            pinned_addrs: vec![addr],
        };
        let err = client.send(req).await.unwrap_err();
        assert!(
            matches!(
                err,
                WebToolError::SsrfBlocked { kind, .. } if kind == expected_kind
            ),
            "expected {expected_kind:?} for pinned addr {addr}, got {err:?}"
        );
    }

    // Excessive pinned_addrs list MUST be rejected fail-closed (CS-37).
    let oversized = vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        MAX_RESOLVED_ADDRS + 1
    ];
    let oversized_err = client
        .send(WebHttpRequest {
            method: HttpMethod::Get,
            url: public_url,
            headers: Vec::new(),
            body: Vec::new(),
            timeout: Duration::from_secs(2),
            max_response_bytes: 1024,
            pinned_addrs: oversized,
        })
        .await
        .unwrap_err();
    assert!(matches!(oversized_err, WebToolError::InvalidArgument(_)));
}

#[derive(Debug)]
struct StallingDnsResolver {
    instant_hosts: HashMap<String, Vec<IpAddr>>,
}

#[async_trait]
impl DnsResolver for StallingDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.instant_hosts.get(&key) {
            return Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect());
        }
        std::future::pending::<Result<Vec<SocketAddr>, WebToolError>>().await
    }
}

struct RedirectTransport {
    location: String,
}

#[async_trait]
impl WebHttpClient for RedirectTransport {
    async fn send(&self, _request: WebHttpRequest) -> Result<WebHttpResponse, WebToolError> {
        Ok(WebHttpResponse {
            status: 302,
            headers: vec![("location".to_owned(), self.location.clone())],
            body: Vec::new(),
            truncated: false,
        })
    }
}

#[tokio::test]
async fn safe_http_client_and_search_transport_enforce_dns_resolution_timeout() {
    let mut instant_hosts = HashMap::new();
    instant_hosts.insert(
        "fast.example".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    let resolver = Arc::new(StallingDnsResolver { instant_hosts });
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);

    // Verify TokioDnsResolver timeout defaults and hard-cap clamping (CS-37).
    let default_dns = oms_tool_web::TokioDnsResolver::default();
    assert_eq!(default_dns.timeout(), oms_tool_web::DEFAULT_DNS_TIMEOUT);
    let zero_dns = oms_tool_web::TokioDnsResolver::with_timeout(Duration::ZERO);
    assert_eq!(zero_dns.timeout(), oms_tool_web::DEFAULT_DNS_TIMEOUT);
    let clamped_dns = oms_tool_web::TokioDnsResolver::with_timeout(Duration::from_secs(999));
    assert_eq!(clamped_dns.timeout(), oms_tool_web::HARD_MAX_DNS_TIMEOUT);

    // 1. Initial DNS resolution stall times out cleanly within the request timeout.
    let client = SafeHttpClient::with_transport(
        guard.clone(),
        Arc::new(RedirectTransport {
            location: "https://stalled-next.example/".to_owned(),
        }),
    )
    .with_redirect_policy(FetchRedirectPolicy::FollowValidated { max_hops: 3 });

    let start = Instant::now();
    let initial_err = client
        .execute(
            HttpMethod::Get,
            Url::parse("https://stalled.example/").unwrap(),
            Vec::new(),
            Vec::new(),
            Some(Duration::from_millis(60)),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(initial_err, WebToolError::TimedOut(_)),
        "expected TimedOut on stalled initial DNS, got {initial_err:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));

    // 2. Redirect-hop DNS resolution stall also respects the overall request deadline.
    let hop_start = Instant::now();
    let hop_err = client
        .execute(
            HttpMethod::Get,
            Url::parse("https://fast.example/start").unwrap(),
            Vec::new(),
            Vec::new(),
            Some(Duration::from_millis(60)),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(hop_err, WebToolError::TimedOut(_)),
        "expected TimedOut on stalled redirect DNS, got {hop_err:?}"
    );
    assert!(hop_start.elapsed() < Duration::from_secs(2));

    // 3. SearchTransport pre-flight DNS resolution also enforces timeout_ms.
    let transport = SearchTransport::keyless_only(Arc::new(client));
    let search_start = Instant::now();
    let search_err = transport
        .send(SearchHttpRequest {
            method: HttpMethod::Get,
            url: Url::parse("https://stalled-search.example/search").unwrap(),
            headers: Vec::new(),
            body: Vec::new(),
            secret: None,
            timeout_ms: 60,
            epochs: SearchFencingEpochs::default(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(search_err, WebToolError::TimedOut(_)),
        "expected TimedOut on stalled search DNS, got {search_err:?}"
    );
    assert!(search_start.elapsed() < Duration::from_secs(2));
}

// ============================================================================
// Issue 4: Secret redaction in Debug, progress events, and status errors
// ============================================================================

#[test]
fn debug_formatting_redacts_headers_urls_and_bodies_on_outcome_and_search_types() {
    let cookie_secret = "session_super_secret_cookie_val";
    let auth_secret = "tvly-secret-auth-header-val";
    let body_secret = "raw-body-secret-payload-9999";
    let query_secret = "query_api_key_secret_7777";

    let outcome = SafeHttpOutcome {
        status: 200,
        final_url: Url::parse(&format!(
            "https://example.com/final?api_key={query_secret}&ok=1"
        ))
        .unwrap(),
        redirect_count: 1,
        headers: vec![
            (
                "set-cookie".to_owned(),
                format!("sid={cookie_secret}; HttpOnly"),
            ),
            ("authorization".to_owned(), format!("Bearer {auth_secret}")),
            ("content-type".to_owned(), "text/plain".to_owned()),
        ],
        body: body_secret.as_bytes().to_vec(),
        truncated: false,
    };
    let outcome_dbg = format!("{outcome:?}");
    assert!(!outcome_dbg.contains(cookie_secret));
    assert!(!outcome_dbg.contains(auth_secret));
    assert!(!outcome_dbg.contains(body_secret));
    assert!(!outcome_dbg.contains(query_secret));
    assert!(outcome_dbg.contains("<REDACTED>"));
    assert!(outcome_dbg.contains("body_len"));

    let reply = SearchHttpReply {
        status: 401,
        headers: vec![
            (
                "x-subscription-token".to_owned(),
                "BSAsecretreplytoken12345".to_owned(),
            ),
            ("set-cookie".to_owned(), format!("sid={cookie_secret}")),
        ],
        body: body_secret.as_bytes().to_vec(),
    };
    let reply_dbg = format!("{reply:?}");
    assert!(!reply_dbg.contains("BSAsecretreplytoken12345"));
    assert!(!reply_dbg.contains(cookie_secret));
    assert!(!reply_dbg.contains(body_secret));
    assert!(reply_dbg.contains("<REDACTED>"));
    assert!(reply_dbg.contains("body_len"));

    let injection = SecretInjection::header(
        SecretHandleId::new("brave-handle").unwrap(),
        "x-subscription-token",
    );
    let search_req = SearchHttpRequest {
        method: HttpMethod::Post,
        url: Url::parse(&format!(
            "https://api.example.com/search?key={query_secret}"
        ))
        .unwrap(),
        headers: vec![
            ("cookie".to_owned(), format!("sid={cookie_secret}")),
            ("x-api-key".to_owned(), auth_secret.to_owned()),
        ],
        body: body_secret.as_bytes().to_vec(),
        secret: Some(&injection),
        timeout_ms: 5_000,
        epochs: SearchFencingEpochs::default(),
    };
    let req_dbg = format!("{search_req:?}");
    assert!(!req_dbg.contains(cookie_secret));
    assert!(!req_dbg.contains(auth_secret));
    assert!(!req_dbg.contains(body_secret));
    assert!(!req_dbg.contains(query_secret));
    assert!(req_dbg.contains("<REDACTED>"));
    assert!(req_dbg.contains("body_len"));
}

#[tokio::test]
async fn fetch_tool_execute_rejects_userinfo_before_progress_and_scrubs_query_secrets() {
    let (base_url, server) = spawn_mock_server(Arc::new(|_method, path| {
        if path.starts_with("/start") {
            return MockReply {
                status_line: "302 Found",
                headers: vec![(
                    "Location".to_owned(),
                    "/done?token=redirect_secret_token_99&view=clean".to_owned(),
                )],
                body: Vec::new(),
            };
        }
        MockReply {
            status_line: "200 OK",
            headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            body: b"fetched body".to_vec(),
        }
    }))
    .await;

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let client = SafeHttpClient::new(guard).unwrap();
    let tool = FetchTool::with_client(Arc::new(client), FetchConfig::default());

    // 1. Embedded userinfo MUST be rejected before any progress event is emitted.
    let sink_userinfo = Arc::new(RecordingProgressSink::default());
    let err = tool
        .execute(
            make_invocation(
                "fetch",
                serde_json::json!({ "url": "https://alice:hunter2secret@example.com/private" }),
            ),
            tool_context_with_sink(Arc::clone(&sink_userinfo)),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert!(
        sink_userinfo.snapshot().is_empty(),
        "progress must not emit unscrubbed URL before validation rejects userinfo"
    );
    assert!(!err.to_string().contains("hunter2secret"));

    // 2. Query secrets in initial URL and redirect target MUST be scrubbed in progress events.
    let sink_query = Arc::new(RecordingProgressSink::default());
    let out = tool
        .execute(
            make_invocation(
                "fetch",
                serde_json::json!({
                    "url": format!("{base_url}/start?api_key=initial_secret_key_88&page=3")
                }),
            ),
            tool_context_with_sink(Arc::clone(&sink_query)),
        )
        .await
        .unwrap();
    assert!(!out.is_error);
    let events = sink_query.snapshot();
    assert_eq!(events.len(), 2);
    for msg in &events {
        assert!(!msg.contains("initial_secret_key_88"), "leaked in {msg}");
        assert!(!msg.contains("redirect_secret_token_99"), "leaked in {msg}");
        assert!(msg.contains("[REDACTED]"), "missing redaction in {msg}");
    }
    assert!(events[0].contains("page=3"));
    assert!(events[1].contains("view=clean"));

    server.abort();
}

#[tokio::test]
async fn search_http_status_error_scrubs_provider_tokens_and_boundary_spanning_secrets() {
    let secret_tvly = "tvly-secret-token-leaked-in-error";
    let secret_brave = "BSA998877665544332211";
    let secret_boundary = "pplx-crossboundary998877665544332211";
    let body_text = format!(
        "x-subscription-token: {secret_brave} tvly={secret_tvly} {}{secret_boundary}",
        "p ".repeat(235)
    );
    let body_bytes = body_text.into_bytes();

    let (base_url, server) = spawn_mock_server(Arc::new(move |_method, _path| MockReply {
        status_line: "401 Unauthorized",
        headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
        body: body_bytes.clone(),
    }))
    .await;

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let transport = SearchTransport::keyless_only(Arc::new(SafeHttpClient::new(guard).unwrap()));
    let searx = Arc::new(SearxngSearchAdapter::new(&base_url, None).unwrap());
    let chain = SearchProviderChain::new(vec![searx], transport);

    let err = chain
        .execute(&SearchQuery::new("rust"), SearchFencingEpochs::default())
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains(secret_tvly), "tvly token leaked: {msg}");
    assert!(!msg.contains(secret_brave), "BSA token leaked: {msg}");
    assert!(
        !msg.contains("pplx-"),
        "boundary-spanning pplx token leaked: {msg}"
    );
    assert!(
        !msg.contains("crossboundary"),
        "partial boundary secret survived: {msg}"
    );

    server.abort();
}

// ============================================================================
// Issue 6: Linear-time bounded parsing on hostile 2 MiB HTML inputs
// ============================================================================

#[test]
fn hostile_two_mib_html_and_duckduckgo_inputs_parse_in_linear_bounded_time() {
    // >2 MiB of repeated mixed-case <script>/<SCRIPT> tags (previously allocated tens of GiB!).
    let hostile_scripts = "<script></script><SCRIPT></sCrIpT>".repeat(65_000);
    assert!(hostile_scripts.len() > 2 * 1024 * 1024);

    let html_start = Instant::now();
    let converted = html_to_markdown(&hostile_scripts, &HtmlToMarkdownOptions::default());
    assert!(
        html_start.elapsed() < Duration::from_secs(2),
        "hostile 2 MiB script HTML took too long: {:?}",
        html_start.elapsed()
    );
    assert_eq!(converted.markdown, "");

    // >2 MiB of unclosed `<a ` spam must also finish rapidly in linear bounded time.
    let unclosed_spam = "<a ".repeat(700_000);
    assert!(unclosed_spam.len() > 2 * 1024 * 1024);
    let spam_start = Instant::now();
    let _spam_out = html_to_markdown(&unclosed_spam, &HtmlToMarkdownOptions::default());
    assert!(
        spam_start.elapsed() < Duration::from_secs(2),
        "unclosed tag spam took too long: {:?}",
        spam_start.elapsed()
    );

    // >2 MiB of repeated anchors in DuckDuckGo parser must finish rapidly with bounded scan.
    let hostile_ddg = "<a href=\"https://example.com\">x</a>".repeat(62_000);
    assert!(hostile_ddg.len() > 2 * 1024 * 1024);

    let ddg_start = Instant::now();
    let parsed = parse_duckduckgo_results(&hostile_ddg);
    assert!(
        ddg_start.elapsed() < Duration::from_secs(2),
        "hostile 2 MiB DDG HTML took too long: {:?}",
        ddg_start.elapsed()
    );
    assert_eq!(parsed, Vec::<SearchResultItem>::new());
}

// ============================================================================
// Issue 7(4): SearchProviderChain filters citations by include/exclude domains
// ============================================================================

#[derive(Debug)]
struct StaticCitationAdapter;

#[async_trait]
impl SearchProviderAdapter for StaticCitationAdapter {
    fn id(&self) -> SearchProviderId {
        SearchProviderId::Perplexity
    }

    fn label(&self) -> &'static str {
        "StaticCitations"
    }

    fn endpoint_origin(&self) -> String {
        "https://api.perplexity.ai:443".to_owned()
    }

    async fn search(
        &self,
        _query: &SearchQuery,
        _parsed: &ParsedSearchQuery,
        _ctx: &SearchContext<'_>,
    ) -> Result<SearchResponse, WebToolError> {
        Ok(SearchResponse {
            provider: SearchProviderId::Perplexity,
            answer: Some("Grounded summary".to_owned()),
            results: vec![
                SearchResultItem {
                    title: "Allowed Result".to_owned(),
                    url: "https://docs.rs/tokio/latest/tokio/".to_owned(),
                    snippet: None,
                    published_date: None,
                },
                SearchResultItem {
                    title: "Blocked Result".to_owned(),
                    url: "https://blocked.example/noise".to_owned(),
                    snippet: None,
                    published_date: None,
                },
            ],
            citations: vec![
                SearchCitation {
                    title: "Blocked Citation".to_owned(),
                    url: "https://blocked.example/cite".to_owned(),
                    cited_text: Some("excluded".to_owned()),
                },
                SearchCitation {
                    title: "Off-Domain Citation".to_owned(),
                    url: "https://other.example/cite".to_owned(),
                    cited_text: Some("off-domain".to_owned()),
                },
                SearchCitation {
                    title: "Allowed Citation".to_owned(),
                    url: "https://docs.rs/serde/latest/serde/".to_owned(),
                    cited_text: Some("allowed".to_owned()),
                },
            ],
            related_questions: Vec::new(),
        })
    }
}

#[tokio::test]
async fn search_provider_chain_filters_citations_by_include_and_exclude_domains() {
    let guard = SsrfGuard::new(SsrfPolicy::strict());
    let transport = SearchTransport::keyless_only(Arc::new(SafeHttpClient::new(guard).unwrap()));
    let chain = SearchProviderChain::new(vec![Arc::new(StaticCitationAdapter)], transport);

    let report = chain
        .execute(
            &SearchQuery::new("rust serde")
                .with_include_domains(vec!["docs.rs".to_owned()])
                .with_exclude_domains(vec!["blocked.example".to_owned()])
                .with_max_results(2),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap();

    assert_eq!(report.response.results.len(), 1);
    assert_eq!(
        report.response.results[0].url,
        "https://docs.rs/tokio/latest/tokio/"
    );
    assert_eq!(report.response.citations.len(), 1);
    assert_eq!(
        report.response.citations[0].url,
        "https://docs.rs/serde/latest/serde/"
    );
}
