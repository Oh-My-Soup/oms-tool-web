# oms-tool-web

Opt-in SSRF-safe URL reader (`fetch`) and unified multi-provider `web_search` tools for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Tools

### `fetch` (`FetchTool`)
- **Strict URL & DNS SSRF Protection**: Allows only `http` / `https`, rejects embedded userinfo (`user:pass@host`), resolves DNS fail-closed while blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, unspecified, reserved ranges, and IPv4-mapped / tunnel IPv6 bypasses, pins validated socket addresses against DNS rebinding, and re-validates every HTTP redirect hop (default cap `<= 5`).
- **Pure-Rust HTML-to-Markdown Readability Converter**: Strips `<script>`, `<style>`, `<nav>`, `<noscript>`, decodes named/decimal/hex HTML entities, and preserves headings, links, fenced code blocks, lists, blockquotes, and GFM tables.
- **Bounded Session Cookie Jar**: Enforces `Domain`, `Path`, `Secure`, `HttpOnly`, `__Host-` and `__Secure-` name prefixes, public suffixes, deterministic expiry, and entry caps with redacted `Debug` output.
- **Selectors & Site Handlers**: Supports `:raw`, `:N-M`, `:N+K`, `:N-`, and `:-N` selectors plus structured normalizers for GitHub, GitLab, arXiv, crates.io, docs.rs, npm, PyPI, MDN, StackOverflow, Wikipedia, IETF RFC, NVD, and OSV.

### `web_search` (`WebSearchTool`)
- **Multi-Provider Fallback Chain**: Ordered `SearchProviderChain` with per-provider HTTP 429 cooldown rotation (`CooldownTracker`) and recency / domain / `max_results` filters.
- **Dedicated & LLM-Native Adapters**: Brave, Tavily, Exa, Perplexity, Kagi, Firecrawl, Parallel, Jina, SearXNG, DuckDuckGo HTML/Lite, plus Anthropic, OpenAI, Gemini, xAI, and OpenRouter grounded search configs.
- **Brokered Credential Isolation (`R19`)**: Zero raw API keys in tool or adapter structs; all API keys are referenced strictly via opaque `oms_contracts::SecretHandleId` handles injected at the transport boundary by `oms_sdk::HttpCredentialBroker` / `oms_security_runtime::ScopedHttpCredentialBroker`.

## Development

Requires Rust 1.100.1 with `oms-contracts`, `oms-engine`, and `oms-platform` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
