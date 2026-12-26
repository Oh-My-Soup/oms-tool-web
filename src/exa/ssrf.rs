//! Strict fail-closed `URL`, `IPv4`/`IPv6`, hostname, and `DNS`-rebinding `SSRF` guard for
//! `Exa` `MCP` and `Websets` egress (`R13`, `B5`, `CS-37`).
//!
//! Enforces:
//! - `https://` required by default; plaintext `http://` is permitted ONLY under an explicit
//!   test-only loopback opt-in and ONLY for direct loopback targets (`127.0.0.0/8`, `::1`, or
//!   exact `localhost`).
//! - Blocks embedded URL userinfo, `#fragment`s, secret query parameters (`exaApiKey`, `api_key`,
//!   etc.), port `0`, single-label hostnames, `*.internal`, `*.local`, `*.localdomain`, `*.arpa`,
//!   `metadata.*`, loopback, `RFC 1918` private ranges, `CGNAT` (`100.64.0.0/10`), link-local and
//!   cloud metadata (`169.254.0.0/16`, `fe80::/10`), `ULA` (`fc00::/7`), site-local (`fec0::/10`),
//!   multicast, unspecified, reserved/documentation ranges, and `IPv4`-mapped (`::ffff:0:0/96`),
//!   `SIIT` (`::ffff:0:0:0/96`), `IPv4`-compatible (`::/96`), `NAT64` (`64:ff9b::/96` and
//!   `64:ff9b:1::/48`), `6to4` (`2002::/16`), and `Teredo` (`2001:0000::/32`) `IPv6` bypasses.
//! - Even under the explicit test loopback opt-in, any non-loopback hostname resolving via `DNS`
//!   to loopback is unconditionally rejected to prevent `DNS`-rebinding into localhost.
//! - Verifies `addr.port() == port` on every resolved socket address and applies a strict bounded
//!   `DNS` timeout.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use url::{Host, Url};

use crate::{
    error::SsrfViolationKind,
    exa::error::{ExaError, is_sensitive_url_query_key},
    ssrf::{
        DEFAULT_DNS_TIMEOUT, DnsResolver, HARD_MAX_DNS_TIMEOUT, MAX_RESOLVED_ADDRS,
        TokioDnsResolver, ValidatedEndpoint,
    },
};

/// Strict `SSRF` validation policy for outbound `Exa` `MCP` and `Websets` endpoints.
///
/// [`ExaSsrfPolicy::strict`] (the default) enforces `HTTPS`-only and blocks all non-global
/// `IPv4`/`IPv6` ranges and internal hostnames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExaSsrfPolicy {
    allow_loopback_for_tests: bool,
    allow_http_on_loopback_for_tests: bool,
}

impl Default for ExaSsrfPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl ExaSsrfPolicy {
    /// Strict production policy: `HTTPS`-only, blocking all loopback, private, link-local,
    /// metadata, `CGNAT`, `ULA`, site-local, multicast, unspecified, reserved, and
    /// `IPv6`-embedded `IPv4` ranges.
    pub const fn strict() -> Self {
        Self {
            allow_loopback_for_tests: false,
            allow_http_on_loopback_for_tests: false,
        }
    }

    /// Explicit test-only opt-in allowing direct loopback targets (`127.0.0.0/8`, `::1`, or
    /// exact `localhost`) over `http://` or `https://`.
    ///
    /// Non-loopback hostnames resolving to loopback, plaintext `http://` to non-loopback hosts,
    /// and all private/metadata/`IPv6`-tunnel bypasses remain unconditionally blocked.
    pub const fn loopback_for_tests() -> Self {
        Self {
            allow_loopback_for_tests: true,
            allow_http_on_loopback_for_tests: true,
        }
    }

    /// Toggle test-only direct loopback access (`127.0.0.0/8`, `::1`, exact `localhost`).
    ///
    /// Disabling loopback also disables loopback-only `http://`.
    pub const fn with_loopback_allowed_for_tests(mut self, allowed: bool) -> Self {
        self.allow_loopback_for_tests = allowed;
        if !allowed {
            self.allow_http_on_loopback_for_tests = false;
        }
        self
    }

    /// Toggle plaintext `http://` strictly for direct loopback targets when loopback is enabled.
    pub const fn with_http_on_loopback_for_tests(mut self, allowed: bool) -> Self {
        self.allow_http_on_loopback_for_tests = allowed && self.allow_loopback_for_tests;
        self
    }

    /// Whether direct loopback targets are permitted for tests.
    pub const fn allows_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Whether plaintext `http://` is permitted strictly for direct loopback targets.
    pub const fn allows_http_on_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests && self.allow_http_on_loopback_for_tests
    }
}

/// Fail-closed `URL` and `DNS` `SSRF` guard producing pinned socket addresses for brokered
/// `Exa` requests.
#[derive(Debug, Clone)]
pub struct ExaSsrfGuard {
    policy: ExaSsrfPolicy,
    resolver: Arc<dyn DnsResolver>,
    dns_timeout: Duration,
}

impl Default for ExaSsrfGuard {
    fn default() -> Self {
        Self::new(ExaSsrfPolicy::strict())
    }
}

impl ExaSsrfGuard {
    /// Construct an [`ExaSsrfGuard`] backed by [`TokioDnsResolver`] and [`DEFAULT_DNS_TIMEOUT`].
    pub fn new(policy: ExaSsrfPolicy) -> Self {
        Self {
            policy,
            resolver: Arc::new(TokioDnsResolver::default()),
            dns_timeout: DEFAULT_DNS_TIMEOUT,
        }
    }

    /// Construct an [`ExaSsrfGuard`] backed by an explicit [`DnsResolver`].
    pub fn with_resolver(policy: ExaSsrfPolicy, resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            policy,
            resolver,
            dns_timeout: DEFAULT_DNS_TIMEOUT,
        }
    }

    /// Override the bounded `DNS` resolution timeout (clamped to `[1ms, HARD_MAX_DNS_TIMEOUT]`).
    pub fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            Duration::from_millis(1)
        } else {
            timeout.min(HARD_MAX_DNS_TIMEOUT)
        };
        self.dns_timeout = clamped;
        self
    }

    /// Borrow the active [`ExaSsrfPolicy`].
    pub const fn policy(&self) -> &ExaSsrfPolicy {
        &self.policy
    }

    /// Active bounded `DNS` resolution timeout.
    pub const fn dns_timeout(&self) -> Duration {
        self.dns_timeout
    }

    /// Parse and validate a raw `Exa` endpoint URL without performing `DNS` resolution.
    pub fn validate_url_syntax(&self, raw: &str) -> Result<Url, ExaError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ExaError::invalid_argument(
                "Exa endpoint URL must not be empty",
            ));
        }
        let parsed = Url::parse(trimmed).map_err(|err| {
            ExaError::invalid_argument(format!("invalid Exa endpoint URL: {err}"))
        })?;
        self.validate_parsed_url(&parsed)?;
        Ok(parsed)
    }

    /// Validate a parsed [`Url`] against scheme, userinfo, `#fragment`, secret query keys,
    /// authority, hostname, and IP rules.
    pub fn validate_parsed_url(&self, url: &Url) -> Result<(), ExaError> {
        let scheme = url.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(ExaError::ssrf(
                SsrfViolationKind::DisallowedScheme,
                format!("Exa endpoint URL scheme `{scheme}` is forbidden"),
            ));
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(ExaError::ssrf(
                SsrfViolationKind::EmbeddedUserinfo,
                "embedded URL userinfo (`user:pass@host`) is forbidden",
            ));
        }
        if url.fragment().is_some() {
            return Err(ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL fragment is forbidden on outbound Exa URLs",
            ));
        }
        for (key, _) in url.query_pairs() {
            if is_sensitive_url_query_key(&key) {
                return Err(ExaError::invalid_argument(
                    "secret query parameters are forbidden on Exa URLs; use opaque SecretHandleId via HttpCredentialBroker",
                ));
            }
        }

        let Some(host) = url.host() else {
            return Err(ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "Exa endpoint URL is missing a host",
            ));
        };
        let Some(port) = url.port_or_known_default() else {
            return Err(ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "Exa endpoint URL is missing a resolvable port",
            ));
        };
        if port == 0 {
            return Err(ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "Exa endpoint URL port 0 is forbidden",
            ));
        }

        let direct_loopback = is_direct_loopback_host(&host);
        if scheme == "http" && !(self.policy.allows_http_on_loopback_for_tests() && direct_loopback)
        {
            return Err(ExaError::ssrf(
                SsrfViolationKind::DisallowedScheme,
                "plaintext `http://` Exa endpoints require direct loopback with explicit test opt-in",
            ));
        }

        match host {
            Host::Ipv4(addr) => validate_exa_ip(IpAddr::V4(addr), &self.policy),
            Host::Ipv6(addr) => validate_exa_ip(IpAddr::V6(addr), &self.policy),
            Host::Domain(domain) => validate_exa_hostname(domain, &self.policy),
        }
    }

    /// Validate `url`, resolve `DNS` once under [`Self::dns_timeout`], and verify EVERY returned
    /// socket address and port fail-closed.
    ///
    /// Even when [`ExaSsrfPolicy::allows_loopback_for_tests`] is enabled, any non-loopback domain
    /// resolving to loopback (`127.0.0.0/8` or `::1`) is unconditionally rejected.
    pub async fn validate_and_resolve(&self, url: &Url) -> Result<ValidatedEndpoint, ExaError> {
        self.validate_parsed_url(url)?;

        let port = url.port_or_known_default().ok_or_else(|| {
            ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "Exa endpoint URL is missing a valid port",
            )
        })?;
        let Some(host) = url.host() else {
            return Err(ExaError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "Exa endpoint URL is missing a host",
            ));
        };

        match host {
            Host::Ipv4(addr) => {
                let ip_addr = IpAddr::V4(addr);
                validate_exa_ip(ip_addr, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip_addr, port)],
                })
            }
            Host::Ipv6(addr) => {
                let ip_addr = IpAddr::V6(addr);
                validate_exa_ip(ip_addr, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip_addr, port)],
                })
            }
            Host::Domain(domain) => {
                let resolved = self.resolve_and_validate_host(domain, port).await?;
                if url.scheme() == "http" {
                    for addr in &resolved {
                        if !addr.ip().is_loopback() {
                            return Err(ExaError::ssrf(
                                SsrfViolationKind::DisallowedScheme,
                                format!(
                                    "plaintext `http://` host `{domain}` resolved to non-loopback address `{}`",
                                    addr.ip()
                                ),
                            ));
                        }
                    }
                }
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: normalize_hostname(domain),
                    port,
                    pinned_addrs: resolved,
                })
            }
        }
    }

    /// Resolve a `DNS` hostname once under a strict timeout and verify EVERY returned socket
    /// address and port (`addr.port() == port`).
    ///
    /// Non-loopback domains always validate resolved IPs with `allow_loopback_for_tests = false`
    /// so `DNS` rebinding into loopback is rejected even under test loopback opt-in.
    pub async fn resolve_and_validate_host(
        &self,
        domain: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ExaError> {
        validate_exa_hostname(domain, &self.policy)?;
        let resolved = tokio::time::timeout(self.dns_timeout, self.resolver.resolve(domain, port))
            .await
            .map_err(|_| {
                ExaError::timed_out(format!(
                    "Exa DNS resolution timed out for `{domain}` after {}ms",
                    self.dns_timeout.as_millis()
                ))
            })?
            .map_err(|err| match err {
                crate::error::WebToolError::TimedOut(detail) => ExaError::timed_out(detail),
                crate::error::WebToolError::SsrfBlocked { kind, detail } => {
                    ExaError::ssrf(kind, detail)
                }
                other => ExaError::ssrf(SsrfViolationKind::DnsResolutionFailed, other.to_string()),
            })?;

        if resolved.is_empty() {
            return Err(ExaError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned zero addresses for `{domain}`"),
            ));
        }

        let normalized = normalize_hostname(domain);
        let resolved_ip_policy = if normalized == "localhost" {
            self.policy
        } else {
            self.policy.with_loopback_allowed_for_tests(false)
        };

        let bounded: Vec<SocketAddr> = resolved.into_iter().take(MAX_RESOLVED_ADDRS).collect();
        for addr in &bounded {
            if addr.port() != port {
                return Err(ExaError::ssrf(
                    SsrfViolationKind::InvalidAuthority,
                    format!(
                        "DNS resolver returned mismatched port {} for `{domain}` (expected {port})",
                        addr.port()
                    ),
                ));
            }
            validate_exa_ip(addr.ip(), &resolved_ip_policy)?;
            if normalized == "localhost" && !addr.ip().is_loopback() {
                return Err(ExaError::ssrf(
                    SsrfViolationKind::BlockedHostname,
                    format!(
                        "loopback hostname `{domain}` resolved to non-loopback address `{}`",
                        addr.ip()
                    ),
                ));
            }
        }
        Ok(bounded)
    }
}

fn is_direct_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => addr.is_loopback(),
        Host::Domain(domain) => normalize_hostname(domain) == "localhost",
    }
}

pub(super) fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validate a `DNS` hostname before resolution under [`ExaSsrfPolicy`].
pub fn validate_exa_hostname(domain: &str, policy: &ExaSsrfPolicy) -> Result<(), ExaError> {
    let normalized = normalize_hostname(domain);
    if normalized.is_empty() {
        return Err(ExaError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "hostname must not be empty",
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(ExaError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains forbidden characters"),
        ));
    }

    if let Ok(ip_addr) = normalized.parse::<IpAddr>() {
        return validate_exa_ip(ip_addr, policy);
    }

    if normalized == "localhost" || normalized.ends_with(".localhost") {
        if policy.allow_loopback_for_tests && normalized == "localhost" {
            return Ok(());
        }
        return Err(ExaError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("loopback hostname `{normalized}` is blocked"),
        ));
    }

    if !normalized.contains('.') {
        return Err(ExaError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("single-label internal hostname `{normalized}` is blocked"),
        ));
    }

    if normalized.starts_with('.') || normalized.contains("..") {
        return Err(ExaError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains an empty DNS label"),
        ));
    }

    if matches!(
        normalized.as_str(),
        "localhost.localdomain" | "instance-data.ec2.internal"
    ) || normalized.starts_with("metadata.")
        || normalized.strip_suffix(".internal").is_some()
        || normalized.strip_suffix(".local").is_some()
        || normalized.strip_suffix(".localdomain").is_some()
        || normalized.strip_suffix(".arpa").is_some()
    {
        return Err(ExaError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("internal or metadata hostname `{normalized}` is blocked"),
        ));
    }

    Ok(())
}

/// Validate an [`IpAddr`] under [`ExaSsrfPolicy`], blocking all non-global, private, loopback,
/// link-local/metadata, `CGNAT`, `ULA`, site-local, multicast, unspecified, reserved, and
/// `IPv6`-embedded `IPv4` bypass encodings (`::ffff:0:0/96`, `SIIT`, `NAT64`, `6to4`, `Teredo`).
pub fn validate_exa_ip(ip_addr: IpAddr, policy: &ExaSsrfPolicy) -> Result<(), ExaError> {
    match ip_addr {
        IpAddr::V4(v4_addr) => validate_ipv4(v4_addr, policy.allow_loopback_for_tests),
        IpAddr::V6(v6_addr) => validate_ipv6(v6_addr, policy.allow_loopback_for_tests),
    }
}

fn validate_ipv4(addr: Ipv4Addr, allow_loopback: bool) -> Result<(), ExaError> {
    let [oct0, oct1, oct2, _oct3] = addr.octets();

    if oct0 == 0 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            format!("unspecified IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(ExaError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            format!("loopback IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_private() {
        return Err(ExaError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("RFC 1918 private IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_link_local() {
        return Err(ExaError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local or metadata IPv4 address `{addr}` is blocked"),
        ));
    }
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::CgnatAddress,
            format!("CGNAT IPv4 address `{addr}` (100.64.0.0/10) is blocked"),
        ));
    }
    if addr.is_multicast() {
        return Err(ExaError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv4 address `{addr}` is blocked"),
        ));
    }

    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_6to4_relay = oct0 == 192 && oct1 == 88 && oct2 == 99;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_6to4_relay
        || is_benchmarking
        || is_future_reserved
    {
        return Err(ExaError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or non-global IPv4 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}

fn ipv4_from_two_segments(high: u16, low: u16) -> Ipv4Addr {
    let [byte0, byte1] = high.to_be_bytes();
    let [byte2, byte3] = low.to_be_bytes();
    Ipv4Addr::new(byte0, byte1, byte2, byte3)
}

fn validate_ipv6(addr: Ipv6Addr, allow_loopback: bool) -> Result<(), ExaError> {
    let [seg0, seg1, seg2, seg3, seg4, seg5, seg6, seg7] = addr.segments();

    if addr.is_unspecified() {
        return Err(ExaError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            "unspecified IPv6 address `::` is blocked",
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(ExaError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            "loopback IPv6 address `::1` is blocked",
        ));
    }

    // IPv4-mapped IPv6 (`::ffff:0:0/96`): always rejected.
    if let Some(mapped) = addr.to_ipv4_mapped() {
        let reason = match validate_ipv4(mapped, false) {
            Err(inner) => {
                format!("IPv4-mapped IPv6 `{addr}` wraps blocked IPv4 `{mapped}`: {inner}")
            }
            Ok(()) => {
                format!("IPv4-mapped IPv6 `{addr}` (`{mapped}`) is blocked by strict IPv6 policy")
            }
        };
        return Err(ExaError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            reason,
        ));
    }

    // SIIT IPv4-translated (`::ffff:0:0:0/96`) and deprecated IPv4-compatible (`::a.b.c.d`).
    if seg0 == 0
        && seg1 == 0
        && seg2 == 0
        && seg3 == 0
        && seg5 == 0
        && (seg4 == 0 || seg4 == 0xffff)
    {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(ExaError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("SIIT or IPv4-compatible IPv6 address `{addr}` (`{embedded}`) is blocked"),
        ));
    }

    // NAT64 well-known (`64:ff9b::/96`) and local-use (`64:ff9b:1::/48`).
    if seg0 == 0x0064 && seg1 == 0xff9b {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(ExaError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("NAT64 IPv6 address `{addr}` targeting `{embedded}` is blocked"),
        ));
    }

    // 6to4 (`2002::/16`): embeds IPv4 in segments 1..=2.
    if seg0 == 0x2002 {
        let embedded = ipv4_from_two_segments(seg1, seg2);
        if validate_ipv4(embedded, false).is_err() {
            return Err(ExaError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("6to4 IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
        return Err(ExaError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("deprecated 6to4 IPv6 address `{addr}` is blocked"),
        ));
    }

    // Teredo (`2001:0000::/32`): embeds server IPv4 in seg2..=seg3 and inverted client IPv4 in seg6..=seg7.
    if seg0 == 0x2001 && seg1 == 0x0000 {
        let client_ip = ipv4_from_two_segments(!seg6, !seg7);
        let server_ip = ipv4_from_two_segments(seg2, seg3);
        if validate_ipv4(client_ip, false).is_err() || validate_ipv4(server_ip, false).is_err() {
            return Err(ExaError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!(
                    "Teredo IPv6 address `{addr}` embeds blocked IPv4 (client `{client_ip}`, server `{server_ip}`)"
                ),
            ));
        }
        return Err(ExaError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("Teredo IPv6 address `{addr}` is blocked"),
        ));
    }

    if addr.is_multicast() {
        return Err(ExaError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv6 address `{addr}` is blocked"),
        ));
    }
    if (seg0 & 0xfe00) == 0xfc00 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("unique-local IPv6 address `{addr}` (fc00::/7) is blocked"),
        ));
    }
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local IPv6 address `{addr}` (fe80::/10) is blocked"),
        ));
    }
    if (seg0 & 0xffc0) == 0xfec0 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("site-local IPv6 address `{addr}` (fec0::/10) is blocked"),
        ));
    }

    // Permit ONLY global unicast `2000::/3` excluding IETF protocol and documentation ranges.
    if (seg0 & 0xe000) != 0x2000 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("non-global IPv6 address `{addr}` outside 2000::/3 is blocked"),
        ));
    }
    let is_ietf_protocol = seg0 == 0x2001 && (seg1 & 0xfe00) == 0x0000;
    let is_doc_rfc3849 = seg0 == 0x2001 && seg1 == 0x0db8;
    let is_doc_rfc9637 = seg0 == 0x3fff && (seg1 & 0xf000) == 0x0000;
    if is_ietf_protocol || is_doc_rfc3849 || is_doc_rfc9637 {
        return Err(ExaError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or documentation IPv6 address `{addr}` is blocked"),
        ));
    }

    Ok(())
}
