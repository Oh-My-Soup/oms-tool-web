//! Deterministic offline integration tests for `oms-tool-web`.
//!
//! Covers:
//! - Real local `tokio::net::TcpListener` mock HTTP servers with `ReqwestWebHttpClient` (`rustls-tls`)
//! - SSRF private-IP / IPv6-mapped / redirect-to-metadata / hop-limit / downgrade blocking
//! - Bounded response body streaming truncation (`CS-37`)
//! - Per-session cookie jar across redirects (`Domain`, `Secure`, `HttpOnly`)
//! - HTML-to-Markdown conversion & `:raw` / `:N-M` / `:-N` selectors via `FetchTool`
//! - High-value site URL normalizers & structured API renderers
//! - All 10 dedicated + 5 LLM-native search adapters through `ScopedHttpCredentialBroker` (`R19`)
//! - `SearchProviderChain` fallback + HTTP 429 cooldown rotation + `FixedClock` recovery
//! - Secret redaction in `Debug`, `Display`, and upstream error responses (`CS-54`, `CS-56`)

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, LogicalCallId, RedirectPolicy, SecretHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, FixedClock, ProgressReporter, Tool,
    ToolExecutionContext,
};
use oms_security_runtime::{BrokerSecretEntry, LiveEpochFence, ScopedHttpCredentialBroker};
use oms_tool_web::{
    BraveSearchAdapter, CooldownTracker, DuckDuckGoFlavor, DuckDuckGoSearchAdapter,
    ExaSearchAdapter, ExaSearchMode, FetchConfig, FetchRedirectPolicy, FetchTool,
    FirecrawlSearchAdapter, JinaSearchAdapter, KagiSearchAdapter, LlmNativeSearchAdapter,
    LlmNativeSearchConfig, LlmNativeSearchKind, ParallelSearchAdapter, PerplexitySearchAdapter,
    ReqwestWebHttpClient, SafeHttpClient, SearchFencingEpochs, SearchProviderAdapter,
    SearchProviderChain, SearchProviderId, SearchQuery, SearchRecency, SearchTransport,
    SearxngSearchAdapter, SessionCookieJar, SsrfGuard, SsrfPolicy, SsrfViolationKind,
    StaticDnsResolver, TavilySearchAdapter, WebHttpClient, WebHttpRequest, WebHttpResponse,
    WebSearchTool, WebSearchToolConfig, WebToolError,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

// ============================================================================
// Local Offline TCP Mock HTTP Server Helper
// ============================================================================

struct MockRouteReply {
    status_line: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

type RouteHandler =
    Arc<dyn Fn(&str, &str, &HashMap<String, String>, &[u8]) -> MockRouteReply + Send + Sync>;

async fn spawn_mock_http_server(handler: RouteHandler) -> (String, tokio::task::JoinHandle<()>) {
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
                let mut buf = Vec::with_capacity(4096);
                let mut temp = [0u8; 2048];
                let mut header_end = None;
                let mut content_length = 0usize;

                while buf.len() < 128 * 1024 {
                    let Ok(read_n) = socket.read(&mut temp).await else {
                        return;
                    };
                    if read_n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&temp[..read_n]);
                    if header_end.is_none() {
                        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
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
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
                    }
                }
                let body_end = (end + content_length).min(buf.len());
                let body = &buf[end..body_end];

                let reply = route_handler(method, path, &headers, body);
                let mut raw_resp = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status_line,
                    reply.body.len()
                );
                for (name, val) in &reply.headers {
                    raw_resp.push_str(name);
                    raw_resp.push_str(": ");
                    raw_resp.push_str(val);
                    raw_resp.push_str("\r\n");
                }
                raw_resp.push_str("\r\n");

                if socket.write_all(raw_resp.as_bytes()).await.is_err() {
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

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn mock_tool_context() -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("web tool uses no host fs")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn tool_invocation(tool_id: &str, arguments_json: serde_json::Value) -> ToolInvocation {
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
// Injectable Mock WebHttpClient for Site Normalizers
// ============================================================================

struct MapWebHttpClient {
    responses: HashMap<String, WebHttpResponse>,
}

#[async_trait]
impl WebHttpClient for MapWebHttpClient {
    async fn send(&self, request: WebHttpRequest) -> Result<WebHttpResponse, WebToolError> {
        let key = request.url.to_string();
        self.responses
            .get(&key)
            .cloned()
            .ok_or_else(|| WebToolError::transport(format!("unexpected mock URL: {key}")))
    }
}

// ============================================================================
// Deliverable 1 Tests: SSRF, Redirects, Cookies, HTML->MD, Selectors, Sites
// ============================================================================

#[tokio::test]
async fn fetch_tool_blocks_private_loopback_metadata_and_redirect_to_metadata() {
    let (base_url, server) =
        spawn_mock_http_server(Arc::new(|_method, path, _headers, _body| match path {
            "/to-metadata" => MockRouteReply {
                status_line: "302 Found",
                headers: vec![(
                    "Location".to_owned(),
                    "http://169.254.169.254/latest/meta-data/iam/security-credentials/".to_owned(),
                )],
                body: Vec::new(),
            },
            "/to-ipv6-mapped" => MockRouteReply {
                status_line: "302 Found",
                headers: vec![(
                    "Location".to_owned(),
                    "http://[::ffff:127.0.0.1]/admin".to_owned(),
                )],
                body: Vec::new(),
            },
            "/loop" => MockRouteReply {
                status_line: "302 Found",
                headers: vec![("Location".to_owned(), "/loop".to_owned())],
                body: Vec::new(),
            },
            _ => MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                body: b"ok".to_vec(),
            },
        }))
        .await;

    // Strict default FetchTool MUST refuse local loopback outright!
    let strict_tool = FetchTool::new(FetchConfig::default()).unwrap();
    let loopback_err = strict_tool
        .fetch_url(&format!("{base_url}/ok"), None, None, None, None)
        .await
        .unwrap_err();
    assert!(matches!(
        loopback_err,
        WebToolError::SsrfBlocked {
            kind: SsrfViolationKind::LoopbackAddress,
            ..
        }
    ));

    // Even with the test-only loopback toggle enabled to reach our local mock server,
    // a redirect to cloud metadata or IPv4-mapped IPv6 MUST STILL be blocked!
    let test_guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let client = SafeHttpClient::new(test_guard)
        .unwrap()
        .with_redirect_policy(FetchRedirectPolicy::FollowValidated { max_hops: 3 });
    let test_tool = FetchTool::with_client(Arc::new(client), FetchConfig::default());

    let meta_err = test_tool
        .fetch_url(&format!("{base_url}/to-metadata"), None, None, None, None)
        .await
        .unwrap_err();
    assert!(matches!(
        meta_err,
        WebToolError::SsrfBlocked {
            kind: SsrfViolationKind::LinkLocalOrMetadata,
            ..
        }
    ));

    let v6_err = test_tool
        .fetch_url(
            &format!("{base_url}/to-ipv6-mapped"),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        v6_err,
        WebToolError::SsrfBlocked {
            kind: SsrfViolationKind::Ipv4MappedIpv6Bypass,
            ..
        }
    ));

    let loop_err = test_tool
        .fetch_url(&format!("{base_url}/loop"), None, None, None, None)
        .await
        .unwrap_err();
    assert!(matches!(loop_err, WebToolError::RedirectRefused(_)));

    server.abort();
}

#[tokio::test]
async fn fetch_tool_renders_html_selectors_cookies_and_truncates_oversized_bodies() {
    let huge_body = "x".repeat(4096);
    let huge_clone = huge_body.clone();
    let (base_url, server) =
        spawn_mock_http_server(Arc::new(move |_method, path, headers, _body| match path {
            "/login-redir" => MockRouteReply {
                status_line: "302 Found",
                headers: vec![
                    (
                        "Set-Cookie".to_owned(),
                        "session_id=abc123; Path=/; HttpOnly".to_owned(),
                    ),
                    ("Location".to_owned(), "/article".to_owned()),
                ],
                body: Vec::new(),
            },
            "/article" => {
                let has_cookie = headers
                    .get("cookie")
                    .is_some_and(|val| val.contains("session_id=abc123"));
                let badge = if has_cookie {
                    "COOKIE_OK"
                } else {
                    "COOKIE_MISSING"
                };
                let html = format!(
                    "<!DOCTYPE html><html><head><title>Integration Page</title>\
                     <script>window.secret='no';</script><style>h1{{color:blue;}}</style></head>\
                     <body><nav>Site Nav</nav><noscript>No JS</noscript><main>\
                     <h1>Main Heading ({badge})</h1>\
                     <p>Paragraph with &amp; entity and <a href=\"/ref\">ref link</a>.</p>\
                     <pre><code class=\"language-rust\">let sum = 1 + 2;</code></pre>\
                     <table><thead><tr><th>ColA</th><th>ColB</th></tr></thead>\
                     <tbody><tr><td>R1C1</td><td>R1C2</td></tr></tbody></table>\
                     </main></body></html>"
                );
                MockRouteReply {
                    status_line: "200 OK",
                    headers: vec![(
                        "Content-Type".to_owned(),
                        "text/html; charset=utf-8".to_owned(),
                    )],
                    body: html.into_bytes(),
                }
            }
            "/lines" => MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                body: b"alpha\nbeta\ngamma\ndelta\nepsilon".to_vec(),
            },
            "/huge" => MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                body: huge_clone.as_bytes().to_vec(),
            },
            _ => MockRouteReply {
                status_line: "404 Not Found",
                headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                body: b"not found".to_vec(),
            },
        }))
        .await;

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let transport = Arc::new(ReqwestWebHttpClient::new(guard.clone()).unwrap());
    let jar = SessionCookieJar::new();
    let safe_client = SafeHttpClient::with_transport(guard, transport)
        .with_cookie_jar(Some(jar))
        .with_max_response_bytes(512);
    let fetch_tool = FetchTool::with_client(
        Arc::new(safe_client),
        FetchConfig {
            max_response_bytes: 512,
            ..FetchConfig::default()
        },
    );

    // Redirect sets HttpOnly cookie, follow-up hop sends cookie and converts HTML -> Markdown.
    let tool_out = fetch_tool
        .execute(
            tool_invocation(
                "fetch",
                serde_json::json!({ "url": format!("{base_url}/login-redir") }),
            ),
            mock_tool_context(),
        )
        .await
        .unwrap();
    assert!(!tool_out.is_error);
    let text = match &tool_out.content_blocks[0] {
        oms_contracts::ContentBlock::Text { text } => text,
        other => panic!("expected text block, got {other:?}"),
    };
    assert!(text.contains("# Main Heading (COOKIE_OK)"));
    assert!(text.contains(&format!("[ref link]({base_url}/ref)")));
    assert!(text.contains("```rust\nlet sum = 1 + 2;\n```"));
    assert!(text.contains("| ColA | ColB |"));
    assert!(!text.contains("window.secret"));
    assert!(!text.contains("Site Nav"));
    assert!(!text.contains("No JS"));
    assert_eq!(tool_out.details_json["redirect_count"], 1);

    // `:raw:2-4` selector returns raw lines 2..=4 without header wrapper.
    let ranged = fetch_tool
        .fetch_url(&format!("{base_url}/lines:raw:2-4"), None, None, None, None)
        .await
        .unwrap();
    assert!(ranged.details.raw);
    assert_eq!(ranged.text, "beta\ngamma\ndelta");
    assert_eq!(ranged.details.total_lines, 5);
    assert_eq!(ranged.details.returned_lines, 3);

    // `:-2` tail selector returns last 2 lines.
    let tail = fetch_tool
        .fetch_url(&format!("{base_url}/lines:raw:-2"), None, None, None, None)
        .await
        .unwrap();
    assert_eq!(tail.text, "delta\nepsilon");

    // Bounded body truncation cuts oversized response cleanly at max_response_bytes (512).
    let truncated = fetch_tool
        .fetch_url(&format!("{base_url}/huge"), Some(true), None, None, None)
        .await
        .unwrap();
    assert!(truncated.details.body_truncated);
    assert!(truncated.details.truncated);
    assert_eq!(truncated.details.bytes_read, 512);
    assert_eq!(truncated.text.len(), 512);

    server.abort();
}

#[tokio::test]
async fn fetch_tool_executes_site_url_transformers_offline_via_injectable_transport() {
    let resolver = StaticDnsResolver::new()
        .with_record(
            "raw.githubusercontent.com",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        )
        .with_record(
            "crates.io",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        )
        .with_record(
            "www.rfc-editor.org",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        )
        .with_record(
            "api.osv.dev",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        );

    let mut responses = HashMap::new();
    responses.insert(
        "https://raw.githubusercontent.com/org/repo/main/src/lib.rs".to_owned(),
        WebHttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: b"pub fn hello() -> &'static str { \"world\" }\n".to_vec(),
            truncated: false,
        },
    );
    responses.insert(
        "https://crates.io/api/v1/crates/tokio".to_owned(),
        WebHttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"crate":{"name":"tokio","max_stable_version":"1.45.0","description":"Async runtime","downloads":999999}}"#.to_vec(),
            truncated: false,
        },
    );
    responses.insert(
        "https://www.rfc-editor.org/rfc/rfc9110.txt".to_owned(),
        WebHttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: b"RFC 9110 HTTP Semantics".to_vec(),
            truncated: false,
        },
    );
    responses.insert(
        "https://api.osv.dev/v1/vulns/GHSA%2Dabcd%2D1234%2D5678".to_owned(),
        WebHttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"id":"GHSA-abcd-1234-5678","aliases":["CVE-2026-0001"],"summary":"Sample advisory","details":"Fix by upgrading."}"#.to_vec(),
            truncated: false,
        },
    );

    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::new(resolver));
    let client = SafeHttpClient::with_transport(guard, Arc::new(MapWebHttpClient { responses }));
    let tool = FetchTool::with_client(Arc::new(client), FetchConfig::default());

    let gh = tool
        .fetch_url(
            "https://github.com/org/repo/blob/main/src/lib.rs",
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(gh.details.site_handler.as_deref(), Some("github"));
    assert!(gh.text.contains("pub fn hello()"));

    let crate_doc = tool
        .fetch_url("https://crates.io/crates/tokio", None, None, None, None)
        .await
        .unwrap();
    assert_eq!(crate_doc.details.site_handler.as_deref(), Some("crates_io"));
    assert!(crate_doc.text.contains("# Crate `tokio` (1.45.0)"));
    assert!(crate_doc.text.contains("Async runtime"));

    let rfc = tool
        .fetch_url(
            "https://datatracker.ietf.org/doc/html/rfc9110",
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(rfc.details.site_handler.as_deref(), Some("ietf_rfc"));
    assert!(rfc.text.contains("RFC 9110 HTTP Semantics"));

    let osv = tool
        .fetch_url(
            "https://osv.dev/vulnerability/GHSA-abcd-1234-5678",
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(osv.details.site_handler.as_deref(), Some("osv"));
    assert!(osv.text.contains("# GHSA-abcd-1234-5678"));
    assert!(osv.text.contains("CVE-2026-0001"));
}

// ============================================================================
// Deliverable 2 Tests: All Search Adapters, ScopedHttpCredentialBroker, 429 Cooldown
// ============================================================================

#[tokio::test]
async fn search_chain_rotates_on_429_cooldown_and_recovers_after_clock_advances() {
    let brave_hits = Arc::new(AtomicUsize::new(0));
    let tavily_hits = Arc::new(AtomicUsize::new(0));
    let brave_hits_srv = Arc::clone(&brave_hits);
    let tavily_hits_srv = Arc::clone(&tavily_hits);

    let secret_brave = "sk-brave-super-secret-token-9999";
    let secret_tavily = "sk-tavily-super-secret-token-8888";

    let (base_url, server) = spawn_mock_http_server(Arc::new(move |_method, path, headers, _body| {
        if path.starts_with("/brave") {
            let count = brave_hits_srv.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                headers.get("x-subscription-token").map(String::as_str),
                Some(secret_brave),
                "ScopedHttpCredentialBroker must inject Brave token at transport boundary"
            );
            if count == 0 {
                // First hit returns 429 AND echoes back a secret to test scrubbing!
                return MockRouteReply {
                    status_line: "429 Too Many Requests",
                    headers: vec![
                        ("Retry-After".to_owned(), "120".to_owned()),
                        ("Content-Type".to_owned(), "text/plain".to_owned()),
                    ],
                    body: format!("Rate limited for key {secret_brave}").into_bytes(),
                };
            }
            return MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: br#"{"web":{"results":[{"title":"Brave Recovered","url":"https://docs.rs/oms","description":"Recovered after cooldown"}]}}"#.to_vec(),
            };
        }

        if path.starts_with("/tavily") {
            tavily_hits_srv.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {secret_tavily}").as_str()),
                "ScopedHttpCredentialBroker must inject Tavily Bearer token"
            );
            return MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: br#"{"answer":"Tavily fallback answer","results":[{"title":"Tavily Result","url":"https://rust-lang.org/learn","content":"Rust learning guide"},{"title":"Filtered Out","url":"https://blocked.example/noise","content":"Noise"}]}"#.to_vec(),
            };
        }

        MockRouteReply {
            status_line: "404 Not Found",
            headers: Vec::new(),
            body: Vec::new(),
        }
    }))
    .await;

    let epochs = LiveEpochFence::initial();
    let broker = Arc::new(ScopedHttpCredentialBroker::new(epochs).unwrap());
    let brave_handle = SecretHandleId::new("search-brave-key").unwrap();
    let tavily_handle = SecretHandleId::new("search-tavily-key").unwrap();

    broker
        .register_secret(
            BrokerSecretEntry::new(
                brave_handle.clone(),
                secret_brave,
                vec![base_url.clone()],
                vec!["/brave".to_owned()],
            )
            .unwrap()
            .with_max_redirect_policy(RedirectPolicy::DenyAll),
        )
        .unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                tavily_handle.clone(),
                secret_tavily,
                vec![base_url.clone()],
                vec!["/tavily".to_owned()],
            )
            .unwrap()
            .with_max_redirect_policy(RedirectPolicy::DenyAll),
        )
        .unwrap();

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let safe_http = Arc::new(SafeHttpClient::new(guard).unwrap());
    let transport = SearchTransport::with_scoped_broker(Arc::clone(&broker), safe_http);

    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let cooldowns = CooldownTracker::new(clock.clone(), 60_000);

    let brave = Arc::new(
        BraveSearchAdapter::new(brave_handle)
            .with_endpoint(&format!("{base_url}/brave"))
            .unwrap(),
    );
    let tavily = Arc::new(
        TavilySearchAdapter::new(tavily_handle)
            .with_endpoint(&format!("{base_url}/tavily"))
            .unwrap(),
    );

    let chain = Arc::new(
        SearchProviderChain::new(vec![brave, tavily], transport).with_cooldowns(cooldowns),
    );
    let tool = WebSearchTool::new(Arc::clone(&chain), WebSearchToolConfig::default());

    // Zero raw API keys in Debug representations (`R19`, `CS-54`).
    let debug_dump = format!("{tool:?}");
    assert!(!debug_dump.contains(secret_brave));
    assert!(!debug_dump.contains(secret_tavily));
    assert!(debug_dump.contains("search-brave-key"));

    // Call 1: Brave hits 429 (Retry-After: 120s), rotates to Tavily, scrubs secret from failure reason,
    // and enforces `exclude_domains` post-filter.
    let first = tool
        .execute(
            tool_invocation(
                "web_search",
                serde_json::json!({
                    "query": "rust async",
                    "recency": "week",
                    "exclude_domains": ["blocked.example"],
                    "max_results": 5
                }),
            ),
            mock_tool_context(),
        )
        .await
        .unwrap();
    assert!(!first.is_error);
    let first_text = match &first.content_blocks[0] {
        oms_contracts::ContentBlock::Text { text } => text,
        other => panic!("expected text, got {other:?}"),
    };
    assert!(first_text.contains("Tavily fallback answer"));
    assert!(first_text.contains("Tavily Result"));
    assert!(!first_text.contains("Filtered Out"));
    assert!(
        !first_text.contains(secret_brave),
        "secret leaked in fallback note!"
    );
    assert!(!first_text.contains(secret_tavily));
    assert_eq!(brave_hits.load(Ordering::SeqCst), 1);
    assert_eq!(tavily_hits.load(Ordering::SeqCst), 1);

    // Call 2 (30s later): Brave is STILL in its 120s cooldown, so Brave is skipped with 0 network hits!
    clock.advance_ms(30_000);
    let second = chain
        .execute(
            &SearchQuery::new("rust traits"),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(second.response.provider, SearchProviderId::Tavily);
    assert!(second.failures[0].skipped_cooldown);
    assert_eq!(brave_hits.load(Ordering::SeqCst), 1);
    assert_eq!(tavily_hits.load(Ordering::SeqCst), 2);

    // Call 3 (after advancing past 120s total): Brave cooldown expires and Brave answers directly!
    clock.advance_ms(100_000);
    let third = chain
        .execute(
            &SearchQuery::new("rust oms"),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(third.response.provider, SearchProviderId::Brave);
    assert_eq!(third.failures, Vec::new());
    assert_eq!(third.response.results[0].title, "Brave Recovered");
    assert_eq!(brave_hits.load(Ordering::SeqCst), 2);

    server.abort();
}

#[tokio::test]
async fn all_dedicated_and_llm_native_search_adapters_execute_cleanly_via_broker() {
    let (base_url, server) = spawn_mock_http_server(Arc::new(|_method, path, headers, _body| {
        let json_headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
        match path {
            route if route.starts_with("/exa") => {
                assert_eq!(headers.get("x-api-key").map(String::as_str), Some("exa-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"results":[{"title":"Exa Doc","url":"https://exa.example/1","summary":"Exa summary","highlights":["highlight"]}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/perplexity") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer pplx-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"choices":[{"message":{"content":"Perplexity answer"}}],"search_results":[{"title":"PPLX Src","url":"https://pplx.example/1","snippet":"sn"}],"citations":["https://pplx.example/1"],"related_questions":["Next?"]}"#.to_vec(),
                }
            }
            route if route.starts_with("/kagi") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer kagi-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"data":{"search":[{"title":"Kagi Src","url":"https://kagi.example/1","snippet":"clean"}],"direct_answer":[{"snippet":"Kagi direct"}]}}"#.to_vec(),
                }
            }
            route if route.starts_with("/firecrawl") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer fc-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"success":true,"data":{"web":[{"title":"Firecrawl Src","url":"https://fc.example/1","description":"fc desc"}]}}"#.to_vec(),
                }
            }
            route if route.starts_with("/parallel") => {
                assert_eq!(headers.get("x-api-key").map(String::as_str), Some("par-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"results":[{"title":"Parallel Src","url":"https://par.example/1","excerpts":["exc1"]}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/jina") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer jina-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"code":200,"data":[{"title":"Jina Src","url":"https://jina.example/1","description":"jina desc"}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/searxng/search") => MockRouteReply {
                status_line: "200 OK",
                headers: json_headers,
                body: br#"{"results":[{"title":"SearXNG Src","url":"https://searx.example/1","content":"searx snippet"}],"suggestions":["try this"]}"#.to_vec(),
            },
            route if route.starts_with("/ddg") => MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
                body: br#"<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fddg.example%2Fdoc">DDG <b>Result</b></a><a class="result__snippet">Clean DDG &amp; snippet</a></div><div class="result"><a class="result__a" href="https://duckduckgo.com/y.js?ad=1">Sponsored Ad</a></div>"#.to_vec(),
            },
            route if route.starts_with("/anthropic/messages") => {
                assert_eq!(headers.get("x-api-key").map(String::as_str), Some("anth-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"content":[{"type":"web_search_tool_result","content":[{"type":"web_search_result","title":"Claude Src","url":"https://anth.example/1"}]},{"type":"text","text":"Claude grounded answer","citations":[{"url":"https://anth.example/1","title":"Claude Src","cited_text":"cited"}]}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/openai/responses") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer oai-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"output":[{"type":"web_search_call","action":{"sources":[{"title":"OAI Src","url":"https://oai.example/1"}]}},{"type":"message","content":[{"type":"output_text","text":"OpenAI grounded answer","annotations":[{"type":"url_citation","url":"https://oai.example/1","title":"OAI Src"}]}]}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/gemini/models/") => {
                assert_eq!(headers.get("x-goog-api-key").map(String::as_str), Some("gem-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"candidates":[{"content":{"parts":[{"text":"Gemini grounded answer"}]},"groundingMetadata":{"groundingChunks":[{"web":{"uri":"https://gem.example/1","title":"Gem Src"}}]}}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/xai/responses") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer xai-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"output_text":"Grok grounded answer","output":[{"type":"web_search_call","action":{"sources":[{"title":"XAI Src","url":"https://xai.example/1"}]}}]}"#.to_vec(),
                }
            }
            route if route.starts_with("/openrouter/chat/completions") => {
                assert_eq!(headers.get("authorization").map(String::as_str), Some("Bearer or-tok"));
                MockRouteReply {
                    status_line: "200 OK",
                    headers: json_headers,
                    body: br#"{"choices":[{"message":{"content":"OpenRouter answer","annotations":[{"url_citation":{"url":"https://or.example/1","title":"OR Src","content":"snippet"}}]}}]}"#.to_vec(),
                }
            }
            other => panic!("unexpected mock path: {other}"),
        }
    }))
    .await;

    let broker = Arc::new(ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap());
    for (handle_name, secret_val, prefix) in [
        ("exa-h", "exa-tok", "/exa"),
        ("pplx-h", "pplx-tok", "/perplexity"),
        ("kagi-h", "kagi-tok", "/kagi"),
        ("fc-h", "fc-tok", "/firecrawl"),
        ("par-h", "par-tok", "/parallel"),
        ("jina-h", "jina-tok", "/jina"),
        ("anth-h", "anth-tok", "/anthropic"),
        ("oai-h", "oai-tok", "/openai"),
        ("gem-h", "gem-tok", "/gemini"),
        ("xai-h", "xai-tok", "/xai"),
        ("or-h", "or-tok", "/openrouter"),
    ] {
        broker
            .register_secret(
                BrokerSecretEntry::new(
                    SecretHandleId::new(handle_name).unwrap(),
                    secret_val,
                    vec![base_url.clone()],
                    vec![prefix.to_owned()],
                )
                .unwrap(),
            )
            .unwrap();
    }

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let safe_http = Arc::new(SafeHttpClient::new(guard).unwrap());
    let transport = SearchTransport::with_scoped_broker(broker, safe_http);

    let adapters: Vec<Arc<dyn SearchProviderAdapter>> = vec![
        Arc::new(
            ExaSearchAdapter::new(SecretHandleId::new("exa-h").unwrap())
                .with_mode(ExaSearchMode::Full)
                .with_endpoint(&format!("{base_url}/exa"))
                .unwrap(),
        ),
        Arc::new(
            PerplexitySearchAdapter::new(SecretHandleId::new("pplx-h").unwrap())
                .with_endpoint(&format!("{base_url}/perplexity"))
                .unwrap(),
        ),
        Arc::new(
            KagiSearchAdapter::new(SecretHandleId::new("kagi-h").unwrap())
                .with_endpoint(&format!("{base_url}/kagi"))
                .unwrap(),
        ),
        Arc::new(
            FirecrawlSearchAdapter::new(Some(SecretHandleId::new("fc-h").unwrap()))
                .with_endpoint(&format!("{base_url}/firecrawl"))
                .unwrap(),
        ),
        Arc::new(
            ParallelSearchAdapter::new(SecretHandleId::new("par-h").unwrap())
                .with_endpoint(&format!("{base_url}/parallel"))
                .unwrap(),
        ),
        Arc::new(
            JinaSearchAdapter::new(SecretHandleId::new("jina-h").unwrap())
                .with_base_url(&format!("{base_url}/jina"))
                .unwrap(),
        ),
        Arc::new(SearxngSearchAdapter::new(&format!("{base_url}/searxng"), None).unwrap()),
        Arc::new(
            DuckDuckGoSearchAdapter::new(DuckDuckGoFlavor::Html)
                .with_endpoint(&format!("{base_url}/ddg"))
                .unwrap(),
        ),
        Arc::new(LlmNativeSearchAdapter::new(
            LlmNativeSearchConfig::new(
                LlmNativeSearchKind::Anthropic,
                SecretHandleId::new("anth-h").unwrap(),
            )
            .with_base_url(&format!("{base_url}/anthropic"))
            .unwrap(),
        )),
        Arc::new(LlmNativeSearchAdapter::new(
            LlmNativeSearchConfig::new(
                LlmNativeSearchKind::OpenAi,
                SecretHandleId::new("oai-h").unwrap(),
            )
            .with_base_url(&format!("{base_url}/openai"))
            .unwrap(),
        )),
        Arc::new(LlmNativeSearchAdapter::new(
            LlmNativeSearchConfig::new(
                LlmNativeSearchKind::Gemini,
                SecretHandleId::new("gem-h").unwrap(),
            )
            .with_base_url(&format!("{base_url}/gemini"))
            .unwrap(),
        )),
        Arc::new(LlmNativeSearchAdapter::new(
            LlmNativeSearchConfig::new(
                LlmNativeSearchKind::Xai,
                SecretHandleId::new("xai-h").unwrap(),
            )
            .with_base_url(&format!("{base_url}/xai"))
            .unwrap(),
        )),
        Arc::new(LlmNativeSearchAdapter::new(
            LlmNativeSearchConfig::new(
                LlmNativeSearchKind::OpenRouter,
                SecretHandleId::new("or-h").unwrap(),
            )
            .with_base_url(&format!("{base_url}/openrouter"))
            .unwrap(),
        )),
    ];

    let chain = SearchProviderChain::new(adapters, transport);

    for provider_id in [
        SearchProviderId::Exa,
        SearchProviderId::Perplexity,
        SearchProviderId::Kagi,
        SearchProviderId::Firecrawl,
        SearchProviderId::Parallel,
        SearchProviderId::Jina,
        SearchProviderId::Searxng,
        SearchProviderId::DuckDuckGo,
        SearchProviderId::Anthropic,
        SearchProviderId::OpenAi,
        SearchProviderId::Gemini,
        SearchProviderId::Xai,
        SearchProviderId::OpenRouter,
    ] {
        let query = SearchQuery::new("rust web search")
            .with_recency(SearchRecency::Month)
            .with_provider(provider_id);
        let report = chain
            .execute(&query, SearchFencingEpochs::default())
            .await
            .unwrap_or_else(|err| panic!("adapter {provider_id} failed: {err}"));
        assert_eq!(report.response.provider, provider_id);
        assert!(
            !report.response.results.is_empty(),
            "adapter {provider_id} returned empty results"
        );
        if provider_id == SearchProviderId::DuckDuckGo {
            // Ad link (`y.js`) must be stripped and uddg URL unwrapped!
            assert_eq!(report.response.results.len(), 1);
            assert_eq!(report.response.results[0].url, "https://ddg.example/doc");
            assert_eq!(report.response.results[0].title, "DDG Result");
            assert_eq!(
                report.response.results[0].snippet.as_deref(),
                Some("Clean DDG & snippet")
            );
        }
    }

    // Verify `engines_only` blocks LLM-native pinned searches cleanly.
    let engines_only_chain = chain.with_engines_only(true);
    let blocked = engines_only_chain
        .execute(
            &SearchQuery::new("test").with_provider(SearchProviderId::Anthropic),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(blocked, WebToolError::InvalidArgument(_)));

    server.abort();
}

#[tokio::test]
async fn cross_origin_redirect_strips_sensitive_headers_and_enforces_redirect_policies() {
    let (target_url, target_srv) =
        spawn_mock_http_server(Arc::new(|_method, _path, headers, _body| {
            let auth_leaked =
                headers.contains_key("authorization") || headers.contains_key("cookie");
            let body = if auth_leaked {
                b"LEAKED_HEADER".to_vec()
            } else {
                b"CLEAN_CROSS_ORIGIN".to_vec()
            };
            MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                body,
            }
        }))
        .await;

    let target_clone = target_url.clone();
    let (source_url, source_srv) =
        spawn_mock_http_server(Arc::new(move |_method, _path, _headers, _body| {
            MockRouteReply {
                status_line: "302 Found",
                headers: vec![("Location".to_owned(), format!("{target_clone}/landing"))],
                body: Vec::new(),
            }
        }))
        .await;

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));

    // SameOriginOnly MUST refuse cross-port/cross-origin redirect.
    let same_origin_client = SafeHttpClient::new(guard.clone())
        .unwrap()
        .with_redirect_policy(FetchRedirectPolicy::SameOriginOnly { max_hops: 5 });
    let refused = same_origin_client
        .execute(
            oms_tool_web::HttpMethod::Get,
            url::Url::parse(&format!("{source_url}/go")).unwrap(),
            Vec::new(),
            Vec::new(),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(refused, WebToolError::RedirectRefused(_)));

    // FollowValidated follows the redirect and MUST strip Authorization + Cookie headers.
    let follow_client = SafeHttpClient::new(guard)
        .unwrap()
        .with_redirect_policy(FetchRedirectPolicy::FollowValidated { max_hops: 5 });
    let outcome = follow_client
        .execute(
            oms_tool_web::HttpMethod::Get,
            url::Url::parse(&format!("{source_url}/go")).unwrap(),
            vec![
                (
                    "authorization".to_owned(),
                    "Bearer top-secret-token".to_owned(),
                ),
                ("cookie".to_owned(), "sid=secret-cookie".to_owned()),
            ],
            Vec::new(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome.redirect_count, 1);
    assert_eq!(String::from_utf8_lossy(&outcome.body), "CLEAN_CROSS_ORIGIN");

    source_srv.abort();
    target_srv.abort();
}

#[tokio::test]
async fn duckduckgo_anomaly_challenge_triggers_cooldown_and_searxng_strips_external_bangs() {
    let (base_url, server) = spawn_mock_http_server(Arc::new(|_method, path, _headers, _body| {
        if path.starts_with("/ddg-anomaly") {
            return MockRouteReply {
                status_line: "202 Accepted",
                headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
                body: b"<html><body><div class=\"anomaly-modal\">Please verify</div></body></html>"
                    .to_vec(),
            };
        }
        if path.starts_with("/searxng/search") {
            assert!(
                !path.contains("!!g"),
                "SearXNG adapter must strip external bangs before dispatch: {path}"
            );
            return MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: br#"{"results":[{"title":"Bang Safe","url":"https://docs.rs/oms","content":"ok"}]}"#
                    .to_vec(),
            };
        }
        MockRouteReply {
            status_line: "404 Not Found",
            headers: Vec::new(),
            body: Vec::new(),
        }
    }))
    .await;

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let transport = SearchTransport::keyless_only(Arc::new(SafeHttpClient::new(guard).unwrap()));
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let cooldowns = CooldownTracker::new(clock, 60_000);

    let ddg = Arc::new(
        DuckDuckGoSearchAdapter::new(DuckDuckGoFlavor::Lite)
            .with_endpoint(&format!("{base_url}/ddg-anomaly"))
            .unwrap(),
    );
    let searx = Arc::new(SearxngSearchAdapter::new(&format!("{base_url}/searxng"), None).unwrap());
    let chain = SearchProviderChain::new(vec![ddg, searx], transport).with_cooldowns(cooldowns);

    let report = chain
        .execute(
            &SearchQuery::new("!!g rust documentation"),
            SearchFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(report.response.provider, SearchProviderId::Searxng);
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].status, Some(429));
    assert!(
        chain
            .cooldowns()
            .remaining_cooldown_ms(SearchProviderId::DuckDuckGo)
            .is_some()
    );

    server.abort();
}

#[tokio::test]
async fn search_broker_rejects_stale_fencing_epochs_and_redacts_secrets_in_request_debug() {
    let (base_url, server) =
        spawn_mock_http_server(Arc::new(|_method, _path, _headers, _body| MockRouteReply {
            status_line: "200 OK",
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: br#"{"results":[{"title":"OK","url":"https://example.com"}]}"#.to_vec(),
        }))
        .await;

    let fence = LiveEpochFence::initial();
    let broker = Arc::new(ScopedHttpCredentialBroker::new(fence.clone()).unwrap());
    let handle = SecretHandleId::new("tavily-fenced").unwrap();
    let raw_secret = "sk-fenced-secret-never-logged";
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                raw_secret,
                vec![base_url.clone()],
                vec!["/tavily".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();

    // Advance capability epoch to simulate revocation / narrowing!
    fence.bump_capability().unwrap();

    let guard = SsrfGuard::new(SsrfPolicy::strict().with_loopback_allowed_for_tests(true));
    let transport =
        SearchTransport::with_scoped_broker(broker, Arc::new(SafeHttpClient::new(guard).unwrap()));
    let tavily = Arc::new(
        TavilySearchAdapter::new(handle)
            .with_endpoint(&format!("{base_url}/tavily"))
            .unwrap(),
    );
    let chain = SearchProviderChain::new(vec![tavily], transport);

    // Calling with stale initial epochs MUST fail closed!
    let err = chain
        .execute(&SearchQuery::new("rust"), SearchFencingEpochs::default())
        .await
        .unwrap_err();
    let err_str = err.to_string();
    assert!(!err_str.contains(raw_secret));

    // Verify WebHttpRequest & WebHttpResponse Debug redacts sensitive headers.
    let req = WebHttpRequest {
        method: oms_tool_web::HttpMethod::Get,
        url: url::Url::parse("https://example.com/").unwrap(),
        headers: vec![
            ("authorization".to_owned(), format!("Bearer {raw_secret}")),
            ("accept".to_owned(), "application/json".to_owned()),
        ],
        body: Vec::new(),
        timeout: std::time::Duration::from_secs(5),
        max_response_bytes: 1024,
        pinned_addrs: Vec::new(),
    };
    let req_debug = format!("{req:?}");
    assert!(!req_debug.contains(raw_secret));
    assert!(req_debug.contains("<REDACTED>"));

    server.abort();
}

#[test]
fn wide_truncated_html_table_stops_immediately_without_padding_remaining_rows() {
    use oms_tool_web::{HtmlConversionMode, HtmlToMarkdownOptions, html_to_markdown};

    // Verify normal ragged tables still pad trailing columns cleanly.
    let ragged = "<html><body><main><table><tr><th>A</th><th>B</th><th>C</th></tr><tr><td>1</td></tr></table></main></body></html>";
    let converted_ragged = html_to_markdown(
        ragged,
        &HtmlToMarkdownOptions {
            base_url: None,
            mode: HtmlConversionMode::Full,
            max_output_bytes: 1024,
        },
    );
    assert!(!converted_ragged.truncated);
    assert!(converted_ragged.markdown.contains("| A | B | C |"));
    assert!(converted_ragged.markdown.contains("| --- | --- | --- |"));
    assert!(converted_ragged.markdown.contains("| 1 |  |  |"));

    // Pathological wide table (~130 KiB HTML, < MAX_DOM_NODES): 16,000 header columns +
    // 8,300 1-cell rows must stop as soon as `max_output_bytes` is reached instead of
    // padding and joining all 8,300 rows to 16,000 columns.
    let mut html = String::with_capacity(140 * 1024);
    html.push_str("<html><body><main><table><tr>");
    for _ in 0..16_000 {
        html.push_str("<th>c</th>");
    }
    html.push_str("</tr>");
    for _ in 0..8_300 {
        html.push_str("<tr><td>x</td></tr>");
    }
    html.push_str("</table></main></body></html>");

    let start = std::time::Instant::now();
    let converted = html_to_markdown(
        &html,
        &HtmlToMarkdownOptions {
            base_url: None,
            mode: HtmlConversionMode::Full,
            max_output_bytes: 2_048,
        },
    );
    assert!(converted.truncated);
    assert!(converted.markdown.len() <= 2_048);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "wide truncated table took too long: {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn keyless_search_transport_resolves_dns_once_and_pins_resolved_addr() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use async_trait::async_trait;
    use oms_tool_web::{
        DnsResolver, HttpMethod, SearchHttpRequest, WebHttpClient, WebHttpResponse, WebToolError,
    };

    #[derive(Debug)]
    struct CountingResolver {
        calls: Arc<AtomicUsize>,
        ip: IpAddr,
    }

    #[async_trait]
    impl DnsResolver for CountingResolver {
        async fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![SocketAddr::new(self.ip, port)])
        }
    }

    struct CapturingClient {
        pinned: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    }

    #[async_trait]
    impl WebHttpClient for CapturingClient {
        async fn send(&self, request: WebHttpRequest) -> Result<WebHttpResponse, WebToolError> {
            *self.pinned.lock().unwrap() = request.pinned_addrs;
            Ok(WebHttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body: b"{}".to_vec(),
                truncated: false,
            })
        }
    }

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let pinned_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver = Arc::new(CountingResolver {
        calls: Arc::clone(&dns_calls),
        ip: pinned_ip,
    });
    let captured_pinned = Arc::new(std::sync::Mutex::new(Vec::new()));
    let client = Arc::new(CapturingClient {
        pinned: Arc::clone(&captured_pinned),
    });

    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);
    let safe_http = Arc::new(SafeHttpClient::with_transport(guard, client));
    let transport = SearchTransport::keyless_only(safe_http);

    let reply = transport
        .send(SearchHttpRequest {
            method: HttpMethod::Get,
            url: url::Url::parse("https://search.example.com/query").unwrap(),
            headers: Vec::new(),
            body: Vec::new(),
            secret: None,
            timeout_ms: 5_000,
            epochs: SearchFencingEpochs::default(),
        })
        .await
        .expect("keyless search succeeds");

    assert_eq!(reply.status, 200);
    assert_eq!(
        dns_calls.load(Ordering::SeqCst),
        1,
        "keyless SearchTransport::send must perform DNS resolution exactly once"
    );
    assert_eq!(
        *captured_pinned.lock().unwrap(),
        vec![SocketAddr::new(pinned_ip, 443)]
    );
}

#[tokio::test]
async fn brokered_search_transport_passes_validated_pinned_addrs_and_fails_closed_without_pinning()
{
    use std::{collections::BTreeMap, net::SocketAddr, sync::Mutex};

    use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse};
    use oms_sdk::{HttpCredentialBroker, SdkError};
    use oms_tool_web::{DnsResolver, HttpMethod, SearchHttpRequest, SecretInjection};

    #[derive(Debug)]
    struct CountingMultiResolver {
        calls: Arc<AtomicUsize>,
        ips: Vec<IpAddr>,
    }

    #[async_trait]
    impl DnsResolver for CountingMultiResolver {
        async fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .ips
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect())
        }
    }

    struct RecordingPinnedBroker {
        unpinned_calls: AtomicUsize,
        pinned_calls: AtomicUsize,
        captured: Mutex<Option<(HttpBrokerRequest, Vec<SocketAddr>)>>,
    }

    #[async_trait]
    impl HttpCredentialBroker for RecordingPinnedBroker {
        async fn execute_http(
            &self,
            _req: HttpBrokerRequest,
        ) -> Result<HttpBrokerResponse, SdkError> {
            self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
            Err(SdkError::Internal(
                "brokered search must not invoke unpinned execute_http".to_owned(),
            ))
        }

        async fn execute_http_pinned(
            &self,
            req: HttpBrokerRequest,
            pinned_addrs: &[SocketAddr],
        ) -> Result<HttpBrokerResponse, SdkError> {
            self.pinned_calls.fetch_add(1, Ordering::SeqCst);
            let url = req.url.clone();
            *self.captured.lock().unwrap() = Some((req, pinned_addrs.to_vec()));
            Ok(HttpBrokerResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: br#"{"ok":true}"#.to_vec(),
                final_url: url,
                redirect_count: 0,
            })
        }
    }

    struct UnpinnedOnlyBroker {
        unpinned_calls: AtomicUsize,
    }

    #[async_trait]
    impl HttpCredentialBroker for UnpinnedOnlyBroker {
        async fn execute_http(
            &self,
            req: HttpBrokerRequest,
        ) -> Result<HttpBrokerResponse, SdkError> {
            self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
            Ok(HttpBrokerResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: Vec::new(),
                final_url: req.url,
                redirect_count: 0,
            })
        }
    }

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let expected_ips = vec![
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)),
    ];
    let expected_addrs = vec![
        SocketAddr::new(expected_ips[0], 443),
        SocketAddr::new(expected_ips[1], 443),
    ];
    let resolver = Arc::new(CountingMultiResolver {
        calls: Arc::clone(&dns_calls),
        ips: expected_ips,
    });
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);
    let safe_http = Arc::new(SafeHttpClient::new(guard).unwrap());

    let handle = SecretHandleId::new("search-pinned-handle").unwrap();
    let injection = SecretInjection::bearer(handle.clone());
    let target_url = url::Url::parse("https://api.search.example/v1/search").unwrap();

    // 1. A pinning-capable broker receives the exact SSRF-validated socket addresses.
    let recording_broker = Arc::new(RecordingPinnedBroker {
        unpinned_calls: AtomicUsize::new(0),
        pinned_calls: AtomicUsize::new(0),
        captured: Mutex::new(None),
    });
    let transport = SearchTransport::new(
        Some(Arc::clone(&recording_broker) as Arc<dyn HttpCredentialBroker>),
        Arc::clone(&safe_http),
    );
    let reply = transport
        .send(SearchHttpRequest {
            method: HttpMethod::Post,
            url: target_url.clone(),
            headers: vec![("accept".to_owned(), "application/json".to_owned())],
            body: br#"{"query":"oms"}"#.to_vec(),
            secret: Some(&injection),
            timeout_ms: 5_000,
            epochs: SearchFencingEpochs::default(),
        })
        .await
        .expect("pinning-capable broker succeeds");

    assert_eq!(reply.status, 200);
    assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
    assert_eq!(recording_broker.unpinned_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recording_broker.pinned_calls.load(Ordering::SeqCst), 1);
    let (captured_req, captured_addrs) = recording_broker
        .captured
        .lock()
        .unwrap()
        .take()
        .expect("captured broker request");
    assert_eq!(captured_addrs, expected_addrs);
    assert_eq!(captured_req.redirect_policy, RedirectPolicy::DenyAll);
    assert_eq!(captured_req.secret_handle, Some(handle));

    // 2. A broker that does not implement DNS pinning MUST fail closed without dialing unpinned.
    let unpinned_broker = Arc::new(UnpinnedOnlyBroker {
        unpinned_calls: AtomicUsize::new(0),
    });
    let unpinned_transport = SearchTransport::new(
        Some(Arc::clone(&unpinned_broker) as Arc<dyn HttpCredentialBroker>),
        safe_http,
    );
    let err = unpinned_transport
        .send(SearchHttpRequest {
            method: HttpMethod::Get,
            url: target_url,
            headers: Vec::new(),
            body: Vec::new(),
            secret: Some(&injection),
            timeout_ms: 5_000,
            epochs: SearchFencingEpochs::default(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, WebToolError::Sdk(SdkError::CapabilityDenied(_))),
        "expected CapabilityDenied when broker lacks DNS pinning, got {err:?}"
    );
    assert_eq!(unpinned_broker.unpinned_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn scoped_broker_pins_domain_search_to_validated_loopback_addr_without_os_dns() {
    use oms_tool_web::{HttpMethod, SearchHttpRequest, SecretInjection};

    let raw_secret = "sk-pinned-domain-secret-1234";
    let (loopback_url, server) =
        spawn_mock_http_server(Arc::new(move |_method, path, headers, _body| {
            assert_eq!(path, "/search");
            assert_eq!(
                headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {raw_secret}").as_str()),
                "ScopedHttpCredentialBroker must inject credential on pinned request"
            );
            let host_header = headers.get("host").map_or_default(String::as_str);
            assert!(
                host_header.starts_with("search-pinned.invalid:"),
                "Host header must preserve original domain, got {host_header:?}"
            );
            MockRouteReply {
                status_line: "200 OK",
                headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                body: br#"{"pinned":true}"#.to_vec(),
            }
        }))
        .await;

    let port = url::Url::parse(&loopback_url)
        .unwrap()
        .port()
        .expect("mock server port");
    let pinned_origin = format!("http://search-pinned.invalid:{port}");

    let broker = Arc::new(ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap());
    let handle = SecretHandleId::new("pinned-domain-search").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                raw_secret,
                vec![pinned_origin.clone()],
                vec!["/search".to_owned()],
            )
            .unwrap()
            .with_max_redirect_policy(RedirectPolicy::DenyAll),
        )
        .unwrap();

    // `.invalid` never exists in OS DNS (RFC 2606), so reaching the local TCP server proves
    // ScopedHttpCredentialBroker dialed the SSRF-validated pinned address directly.
    let resolver = StaticDnsResolver::new().with_record(
        "search-pinned.invalid",
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let guard = SsrfGuard::with_resolver(
        SsrfPolicy::strict().with_loopback_allowed_for_tests(true),
        Arc::new(resolver),
    );
    let safe_http = Arc::new(SafeHttpClient::new(guard).unwrap());
    let transport = SearchTransport::with_scoped_broker(broker, safe_http);
    let injection = SecretInjection::bearer(handle);

    let reply = transport
        .send(SearchHttpRequest {
            method: HttpMethod::Get,
            url: url::Url::parse(&format!("{pinned_origin}/search")).unwrap(),
            headers: Vec::new(),
            body: Vec::new(),
            secret: Some(&injection),
            timeout_ms: 5_000,
            epochs: SearchFencingEpochs::default(),
        })
        .await
        .expect("pinned domain search succeeds without OS DNS");

    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, br#"{"pinned":true}"#);

    server.abort();
}
