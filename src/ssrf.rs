//! Strict URL & DNS SSRF protection guard (`P0-17`, RFC-0002 fail-closed).
//!
//! Enforces:
//! - Scheme allow-list: ONLY `http` and `https`.
//! - Embedded URL userinfo (`user:pass@host`) unconditionally rejected.
//! - Hostname blocklist for internal / loopback / cloud metadata names.
//! - Complete IPv4 and IPv6 classification blocking loopback (`127.0.0.0/8`, `::1`),
//!   RFC 1918 private ranges, link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`),
//!   CGNAT (`100.64.0.0/10`), multicast, unspecified, reserved/documentation ranges, and
//!   IPv4-mapped/IPv4-compatible/NAT64/6to4/Teredo IPv6 bypass encodings.
//! - Pre-connect DNS resolution via an injectable [`DnsResolver`] trait validating **every**
//!   returned IP address fail-closed so dual-record DNS cannot smuggle a private IP.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use url::{Host, Url};

use crate::error::{SsrfViolationKind, WebToolError};

/// Hard upper bound on DNS addresses accepted per resolution (`CS-37`).
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS resolution timeout enforced by [`TokioDnsResolver`] (`CS-37`).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS resolution timeout (`CS-37`).
pub const HARD_MAX_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// SSRF validation policy.
///
/// By default ([`SsrfPolicy::default`]), loopback, private, link-local, metadata, CGNAT,
/// multicast, unspecified, reserved, and IPv4-mapped IPv6 bypasses are **all blocked**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfPolicy {
    allow_loopback_for_tests: bool,
    allow_insecure_http: bool,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self {
            allow_loopback_for_tests: false,
            allow_insecure_http: true,
        }
    }
}

impl SsrfPolicy {
    /// Strict production policy: blocks all loopback, private, link-local, metadata, CGNAT,
    /// multicast, unspecified, reserved, and IPv4-mapped IPv6 addresses.
    pub fn strict() -> Self {
        Self::default()
    }

    /// Require `https://` only, rejecting plaintext `http://` URLs.
    pub const fn with_https_only(mut self) -> Self {
        self.allow_insecure_http = false;
        self
    }

    /// **Test-only override**: allow direct loopback targets (`127.0.0.0/8`, `::1`, `localhost`)
    /// so offline tests can talk to a local mock server while still blocking RFC 1918,
    /// `169.254.0.0/16` metadata, CGNAT, multicast, unspecified, and IPv4-mapped IPv6 bypasses.
    ///
    /// **NEVER** enabled by default.
    pub const fn with_loopback_allowed_for_tests(mut self, allowed: bool) -> Self {
        self.allow_loopback_for_tests = allowed;
        self
    }

    /// Whether direct loopback addresses are permitted (always `false` by default).
    pub const fn loopback_allowed_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Whether plaintext `http://` URLs are permitted (defaults to `true`).
    pub const fn allows_insecure_http(&self) -> bool {
        self.allow_insecure_http
    }
}

/// Async DNS resolver abstraction so SSRF validation and HTTP pinning are 100% deterministic
/// offline in unit and integration tests.
#[async_trait]
pub trait DnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a bounded list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a strict timeout (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl TokioDnsResolver {
    /// Create a [`TokioDnsResolver`] with a custom lookup timeout (clamped to
    /// [`HARD_MAX_DNS_TIMEOUT`]).
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Configured DNS lookup timeout.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
        let iter = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| {
                WebToolError::TimedOut(format!(
                    "DNS resolution timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|error| {
                WebToolError::ssrf(
                    SsrfViolationKind::DnsResolutionFailed,
                    format!("DNS resolution failed for `{host}`: {error}"),
                )
            })?;
        let addrs: Vec<SocketAddr> = iter.take(MAX_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned no addresses for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS resolver for offline tests and static overrides.
#[derive(Debug, Default, Clone)]
pub struct StaticDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    /// Create an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a hostname (normalized lowercase without trailing dot) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        let key = normalize_hostname(host.as_ref());
        self.records.insert(key, addrs);
        self
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, WebToolError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS resolver has no record for `{host}`"),
            ));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        if addrs.is_empty() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("static DNS record for `{host}` is empty"),
            ));
        }
        Ok(addrs)
    }
}

/// A URL whose scheme, authority, hostname, and resolved IP addresses all passed [`SsrfGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    /// Original validated URL.
    pub url: Url,
    /// Normalized host string (without IPv6 brackets).
    pub host: String,
    /// Effective TCP port.
    pub port: u16,
    /// Non-empty bounded list of validated socket addresses pinned for transport connection.
    pub pinned_addrs: Vec<SocketAddr>,
}

/// SSRF validation guard enforcing strict URL, hostname, IP, and DNS rules fail-closed.
#[derive(Debug, Clone)]
pub struct SsrfGuard {
    policy: SsrfPolicy,
    resolver: Arc<dyn DnsResolver>,
}

impl Default for SsrfGuard {
    fn default() -> Self {
        Self::new(SsrfPolicy::default())
    }
}

impl SsrfGuard {
    /// Create an [`SsrfGuard`] with the production [`TokioDnsResolver`].
    pub fn new(policy: SsrfPolicy) -> Self {
        Self {
            policy,
            resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Create an [`SsrfGuard`] with an explicit [`DnsResolver`].
    pub fn with_resolver(policy: SsrfPolicy, resolver: Arc<dyn DnsResolver>) -> Self {
        Self { policy, resolver }
    }

    /// Borrow the active [`SsrfPolicy`].
    pub const fn policy(&self) -> &SsrfPolicy {
        &self.policy
    }

    /// Parse and validate a raw URL string without performing DNS resolution.
    pub fn validate_url_syntax(&self, raw: &str) -> Result<Url, WebToolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(WebToolError::InvalidArgument(
                "URL must not be empty".to_owned(),
            ));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|error| WebToolError::InvalidArgument(format!("invalid URL: {error}")))?;
        self.validate_parsed_url(&parsed)?;
        Ok(parsed)
    }

    /// Validate an already-parsed [`Url`] without performing DNS resolution.
    pub fn validate_parsed_url(&self, url: &Url) -> Result<(), WebToolError> {
        match url.scheme() {
            "https" => {}
            "http" if self.policy.allow_insecure_http => {}
            "http" => {
                return Err(WebToolError::ssrf(
                    SsrfViolationKind::DisallowedScheme,
                    "plaintext `http://` URLs are disabled by SSRF policy",
                ));
            }
            other => {
                return Err(WebToolError::ssrf(
                    SsrfViolationKind::DisallowedScheme,
                    format!("URL scheme `{other}` is forbidden; only http and https are allowed"),
                ));
            }
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::EmbeddedUserinfo,
                "embedded URL userinfo (`user:pass@host`) is forbidden",
            ));
        }

        let Some(host) = url.host() else {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a host",
            ));
        };

        let Some(port) = url.port_or_known_default() else {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a valid port",
            ));
        };
        if port == 0 {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL port 0 is forbidden",
            ));
        }

        match host {
            Host::Ipv4(addr) => validate_ip(IpAddr::V4(addr), &self.policy),
            Host::Ipv6(addr) => validate_ip(IpAddr::V6(addr), &self.policy),
            Host::Domain(domain) => validate_hostname(domain, &self.policy),
        }
    }

    /// Validate a URL, resolve DNS if needed, and verify every returned IP address fail-closed.
    pub async fn validate_and_resolve(&self, url: &Url) -> Result<ValidatedEndpoint, WebToolError> {
        self.validate_parsed_url(url)?;

        let port = url.port_or_known_default().ok_or_else(|| {
            WebToolError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a valid port",
            )
        })?;

        let Some(host) = url.host() else {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::InvalidAuthority,
                "URL is missing a host",
            ));
        };

        match host {
            Host::Ipv4(addr) => {
                let ip = IpAddr::V4(addr);
                validate_ip(ip, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip, port)],
                })
            }
            Host::Ipv6(addr) => {
                let ip = IpAddr::V6(addr);
                validate_ip(ip, &self.policy)?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: addr.to_string(),
                    port,
                    pinned_addrs: vec![SocketAddr::new(ip, port)],
                })
            }
            Host::Domain(domain) => {
                let resolved = self.resolve_and_validate_host(domain, port).await?;
                Ok(ValidatedEndpoint {
                    url: url.clone(),
                    host: normalize_hostname(domain),
                    port,
                    pinned_addrs: resolved,
                })
            }
        }
    }

    /// Resolve a domain name and validate **every** returned IP against [`SsrfPolicy`].
    pub async fn resolve_and_validate_host(
        &self,
        domain: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, WebToolError> {
        validate_hostname(domain, &self.policy)?;
        let addrs = self.resolver.resolve(domain, port).await?;
        if addrs.is_empty() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned zero addresses for `{domain}`"),
            ));
        }

        let bounded: Vec<SocketAddr> = addrs.into_iter().take(MAX_RESOLVED_ADDRS).collect();
        for addr in &bounded {
            validate_ip(addr.ip(), &self.policy)?;
        }
        Ok(bounded)
    }

    /// Validate a redirect hop from `from_url` to `next_url`, enforcing no HTTPS-to-HTTP
    /// downgrade and full SSRF/DNS revalidation on the destination.
    pub async fn validate_redirect_hop(
        &self,
        from_url: &Url,
        next_url: &Url,
    ) -> Result<ValidatedEndpoint, WebToolError> {
        if from_url.scheme() == "https" && next_url.scheme() == "http" {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::SchemeDowngrade,
                "refusing HTTPS to HTTP redirect downgrade",
            ));
        }
        self.validate_and_resolve(next_url).await
    }
}

fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validate a DNS hostname before resolution.
pub fn validate_hostname(domain: &str, policy: &SsrfPolicy) -> Result<(), WebToolError> {
    let normalized = normalize_hostname(domain);
    if normalized.is_empty() {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            "hostname must not be empty",
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains forbidden characters"),
        ));
    }

    // If a domain happens to parse directly as an IP address, validate it as an IP.
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return validate_ip(ip, policy);
    }

    if normalized == "localhost" || normalized.ends_with(".localhost") {
        if policy.allow_loopback_for_tests && normalized == "localhost" {
            return Ok(());
        }
        return Err(WebToolError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("loopback hostname `{normalized}` is blocked"),
        ));
    }

    if matches!(
        normalized.as_str(),
        "localhost.localdomain"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || normalized.strip_suffix(".internal").is_some()
        || normalized.strip_suffix(".local").is_some()
        || normalized.strip_suffix(".localhost.localdomain").is_some()
    {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::BlockedHostname,
            format!("internal or metadata hostname `{normalized}` is blocked"),
        ));
    }

    Ok(())
}

/// Validate an [`IpAddr`] against [`SsrfPolicy`], blocking all non-global, private, loopback,
/// link-local/metadata, CGNAT, multicast, unspecified, reserved, and IPv4-mapped IPv6 bypass IPs.
pub fn validate_ip(ip: IpAddr, policy: &SsrfPolicy) -> Result<(), WebToolError> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4, policy.allow_loopback_for_tests),
        IpAddr::V6(v6) => validate_ipv6(v6, policy.allow_loopback_for_tests),
    }
}

fn validate_ipv4(addr: Ipv4Addr, allow_loopback: bool) -> Result<(), WebToolError> {
    let [oct0, oct1, oct2, _oct3] = addr.octets();

    // 0.0.0.0/8 ("this network" / unspecified)
    if oct0 == 0 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            format!("unspecified IPv4 address `{addr}` is blocked"),
        ));
    }

    // 127.0.0.0/8 (loopback)
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(WebToolError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            format!("loopback IPv4 address `{addr}` is blocked"),
        ));
    }

    // RFC 1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if addr.is_private() {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("RFC 1918 private IPv4 address `{addr}` is blocked"),
        ));
    }

    // Link-local & cloud metadata: 169.254.0.0/16 (includes 169.254.169.254)
    if addr.is_link_local() {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local / metadata IPv4 address `{addr}` is blocked"),
        ));
    }

    // RFC 6598 CGNAT: 100.64.0.0/10 (includes Alibaba metadata 100.100.100.200)
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::CgnatAddress,
            format!("CGNAT IPv4 address `{addr}` (100.64.0.0/10) is blocked"),
        ));
    }

    // Multicast: 224.0.0.0/4
    if addr.is_multicast() {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv4 address `{addr}` is blocked"),
        ));
    }

    // Broadcast, Class E reserved (240.0.0.0/4), IETF protocol (192.0.0.0/24),
    // documentation TEST-NET-1/2/3, benchmarking (198.18.0.0/15).
    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_benchmarking
        || is_future_reserved
    {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved or non-global IPv4 address `{addr}` is blocked"),
        ));
    }

    Ok(())
}

fn validate_ipv6(addr: Ipv6Addr, allow_loopback: bool) -> Result<(), WebToolError> {
    let segs = addr.segments();

    // Unspecified `::`
    if addr.is_unspecified() {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::UnspecifiedAddress,
            "unspecified IPv6 address `::` is blocked",
        ));
    }

    // Loopback `::1`
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(WebToolError::ssrf(
            SsrfViolationKind::LoopbackAddress,
            "loopback IPv6 address `::1` is blocked",
        ));
    }

    // IPv4-mapped IPv6 (`::ffff:0:0/96`): NEVER allow loopback bypass through IPv4-mapped IPv6.
    if let Some(mapped) = addr.to_ipv4_mapped() {
        if let Err(inner) = validate_ipv4(mapped, false) {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("IPv4-mapped IPv6 address `{addr}` wraps blocked IPv4 `{mapped}`: {inner}"),
            ));
        }
    }

    // RFC 2765 / RFC 6052 IPv4-translated IPv6 (`::ffff:0:0:0/96`): non-global translation bypass.
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return Err(WebToolError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("IPv4-translated IPv6 address `{addr}` (embedded `{embedded}`) is blocked"),
        ));
    }

    // Deprecated IPv4-compatible IPv6 (`::a.b.c.d` where first 96 bits are 0, excluding `::`/`::1`).
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return Err(WebToolError::ssrf(
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
            format!("IPv4-compatible IPv6 address `{addr}` (embedded `{embedded}`) is blocked"),
        ));
    }

    // NAT64 well-known prefix `64:ff9b::/96` and local-use `64:ff9b:1::/48`
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if segs[2] == 1 || validate_ipv4(embedded, false).is_err() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("NAT64 IPv6 address `{addr}` targeting `{embedded}` is blocked"),
            ));
        }
    }

    // 6to4 (`2002::/16`): embeds IPv4 in segments[1..3]
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        if validate_ipv4(embedded, false).is_err() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("6to4 IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
    }

    // Teredo (`2001:0000::/32`): embeds obfuscated (bitwise-inverted) IPv4 in segments[6..8]
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let inv6 = !segs[6];
        let inv7 = !segs[7];
        let embedded = Ipv4Addr::new(
            (inv6 >> 8) as u8,
            (inv6 & 0xff) as u8,
            (inv7 >> 8) as u8,
            (inv7 & 0xff) as u8,
        );
        if validate_ipv4(embedded, false).is_err() {
            return Err(WebToolError::ssrf(
                SsrfViolationKind::Ipv4MappedIpv6Bypass,
                format!("Teredo IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
    }

    // Multicast: `ff00::/8`
    if addr.is_multicast() {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::MulticastAddress,
            format!("multicast IPv6 address `{addr}` is blocked"),
        ));
    }

    // Unique local (ULA): `fc00::/7` (includes AWS IPv6 metadata `fd00:ec2::254`)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("unique-local IPv6 address `{addr}` (fc00::/7) is blocked"),
        ));
    }

    // Link-local unicast: `fe80::/10`
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::LinkLocalOrMetadata,
            format!("link-local IPv6 address `{addr}` (fe80::/10) is blocked"),
        ));
    }

    // Deprecated site-local: `fec0::/10`
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::PrivateAddress,
            format!("site-local IPv6 address `{addr}` (fec0::/10) is blocked"),
        ));
    }

    // Fail closed on all prefixes outside the IANA global unicast range `2000::/3`
    // (blocks `1::1`, `100::/64` discard-only, `5f00::/16` SRv6, `fe00::/9`, `::ffff:<v4>`, etc.).
    if (segs[0] & 0xe000) != 0x2000 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("non-global IPv6 address `{addr}` outside 2000::/3 is blocked"),
        ));
    }

    // Non-global IETF special-purpose prefixes inside `2000::/3`:
    // - `2001:0000::/23` IETF Protocol Assignments (Teredo, `2001:2::/48` benchmarking,
    //   `2001:10::/28` ORCHID, `2001:20::/28` ORCHIDv2, `2001:30::/28` DRIP, etc.)
    // - `2001:0db8::/32` Documentation (RFC 3849)
    // - `3fff::/20` Documentation (RFC 9637)
    let is_ietf_protocol = segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0x0000;
    let is_doc_rfc3849 = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_doc_rfc9637 = segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000;
    if is_ietf_protocol || is_doc_rfc3849 || is_doc_rfc9637 {
        return Err(WebToolError::ssrf(
            SsrfViolationKind::ReservedAddress,
            format!("reserved IPv6 address `{addr}` is blocked"),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[tokio::test]
    async fn ssrf_blocks_loopback_private_metadata_cgnat_multicast_unspecified() {
        let guard = SsrfGuard::default();
        let blocked_urls = [
            ("http://127.0.0.1/", SsrfViolationKind::LoopbackAddress),
            (
                "http://127.255.255.254/",
                SsrfViolationKind::LoopbackAddress,
            ),
            ("http://2130706433/", SsrfViolationKind::LoopbackAddress),
            ("http://0x7f000001/", SsrfViolationKind::LoopbackAddress),
            ("http://0177.0.0.1/", SsrfViolationKind::LoopbackAddress),
            ("http://[::1]/", SsrfViolationKind::LoopbackAddress),
            ("http://localhost/", SsrfViolationKind::BlockedHostname),
            ("http://sub.localhost/", SsrfViolationKind::BlockedHostname),
            (
                "http://localhost.localdomain/",
                SsrfViolationKind::BlockedHostname,
            ),
            (
                "http://sub.localhost.localdomain/",
                SsrfViolationKind::BlockedHostname,
            ),
            ("http://10.0.0.1/", SsrfViolationKind::PrivateAddress),
            ("http://172.16.0.1/", SsrfViolationKind::PrivateAddress),
            ("http://172.31.255.255/", SsrfViolationKind::PrivateAddress),
            ("http://192.168.1.1/", SsrfViolationKind::PrivateAddress),
            ("http://[fc00::1]/", SsrfViolationKind::PrivateAddress),
            ("http://[fd00:ec2::254]/", SsrfViolationKind::PrivateAddress),
            (
                "http://169.254.169.254/latest/meta-data/",
                SsrfViolationKind::LinkLocalOrMetadata,
            ),
            ("http://[fe80::1]/", SsrfViolationKind::LinkLocalOrMetadata),
            (
                "http://metadata.google.internal/computeMetadata/v1/",
                SsrfViolationKind::BlockedHostname,
            ),
            ("http://100.64.0.1/", SsrfViolationKind::CgnatAddress),
            ("http://100.100.100.200/", SsrfViolationKind::CgnatAddress),
            ("http://100.127.255.254/", SsrfViolationKind::CgnatAddress),
            ("http://224.0.0.1/", SsrfViolationKind::MulticastAddress),
            ("http://[ff02::1]/", SsrfViolationKind::MulticastAddress),
            ("http://0.0.0.0/", SsrfViolationKind::UnspecifiedAddress),
            ("http://[::]/", SsrfViolationKind::UnspecifiedAddress),
            ("file:///etc/passwd", SsrfViolationKind::DisallowedScheme),
            (
                "ftp://example.com/file",
                SsrfViolationKind::DisallowedScheme,
            ),
            (
                "gopher://127.0.0.1:6379/_INFO",
                SsrfViolationKind::DisallowedScheme,
            ),
            (
                "https://user:pass@example.com/",
                SsrfViolationKind::EmbeddedUserinfo,
            ),
            (
                "https://user@example.com/",
                SsrfViolationKind::EmbeddedUserinfo,
            ),
        ];

        for (raw, expected_kind) in blocked_urls {
            let err = guard
                .validate_url_syntax(raw)
                .expect_err(&format!("expected SSRF block for {raw}"));
            match err {
                WebToolError::SsrfBlocked { kind, .. } => {
                    assert_eq!(kind, expected_kind, "wrong violation kind for {raw}");
                }
                other => panic!("expected SsrfBlocked for {raw}, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn ssrf_blocks_ipv4_mapped_and_tunnel_ipv6_bypasses() {
        let guard = SsrfGuard::default();
        let loopback_override =
            SsrfGuard::new(SsrfPolicy::default().with_loopback_allowed_for_tests(true));

        let bypass_urls = [
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:a9fe:a9fe]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:192.168.1.1]/",
            "http://[::ffff:100.64.0.1]/",
            "http://[::127.0.0.1]/",
            "http://[::ffff:0:127.0.0.1]/",
            "http://[::ffff:0:169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[2002:7f00:0001::1]/",
            "http://[2002:a9fe:a9fe::1]/",
        ];

        for raw in bypass_urls {
            let err = guard
                .validate_url_syntax(raw)
                .expect_err(&format!("expected IPv6 bypass block for {raw}"));
            assert!(
                matches!(
                    err,
                    WebToolError::SsrfBlocked {
                        kind: SsrfViolationKind::Ipv4MappedIpv6Bypass,
                        ..
                    }
                ),
                "unexpected error for {raw}: {err:?}"
            );
            // Even with loopback test override enabled, IPv4-mapped bypasses remain blocked.
            assert!(
                loopback_override.validate_url_syntax(raw).is_err(),
                "IPv4-mapped bypass {raw} must never bypass even under loopback override"
            );
        }

        // Non-global and IETF-reserved IPv6 prefixes outside or inside 2000::/3 MUST be blocked.
        for reserved_raw in [
            "http://[1::1]/",
            "http://[100::1]/",
            "http://[2001:10::1]/",
            "http://[2001:20::1]/",
            "http://[2001:db8::1]/",
            "http://[3fff::1]/",
            "http://[5f00::1]/",
            "http://[fe00::1]/",
        ] {
            let err = guard
                .validate_url_syntax(reserved_raw)
                .expect_err(&format!("expected reserved IPv6 block for {reserved_raw}"));
            assert!(
                matches!(
                    err,
                    WebToolError::SsrfBlocked {
                        kind: SsrfViolationKind::ReservedAddress,
                        ..
                    }
                ),
                "unexpected error for {reserved_raw}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn ssrf_dns_resolution_rejects_dual_record_smuggling_and_allows_public_ips() {
        let resolver = StaticDnsResolver::new()
            .with_record(
                "public.example",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            )
            .with_record(
                "dual-smuggle.example",
                vec![
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                ],
            )
            .with_record(
                "ipv6-public.example",
                vec![IpAddr::V6(Ipv6Addr::new(
                    0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
                ))],
            );

        let guard = SsrfGuard::with_resolver(SsrfPolicy::default(), Arc::new(resolver));

        let public = Url::parse("https://public.example/docs").unwrap();
        let validated = guard.validate_and_resolve(&public).await.unwrap();
        assert_eq!(
            validated.pinned_addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );

        let ipv6_public = Url::parse("https://ipv6-public.example/").unwrap();
        assert!(guard.validate_and_resolve(&ipv6_public).await.is_ok());

        let smuggled = Url::parse("https://dual-smuggle.example/").unwrap();
        let err = guard.validate_and_resolve(&smuggled).await.unwrap_err();
        assert!(matches!(
            err,
            WebToolError::SsrfBlocked {
                kind: SsrfViolationKind::LinkLocalOrMetadata,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn ssrf_redirect_hop_blocks_https_downgrade_and_metadata_redirect() {
        let guard = SsrfGuard::new(SsrfPolicy::default().with_loopback_allowed_for_tests(true));
        let https_url = Url::parse("https://127.0.0.1:8443/start").unwrap();
        let plaintext_url = Url::parse("http://127.0.0.1:8080/next").unwrap();
        let meta_url = Url::parse("https://169.254.169.254/latest/meta-data/").unwrap();

        let downgrade = guard
            .validate_redirect_hop(&https_url, &plaintext_url)
            .await
            .unwrap_err();
        assert!(matches!(
            downgrade,
            WebToolError::SsrfBlocked {
                kind: SsrfViolationKind::SchemeDowngrade,
                ..
            }
        ));

        let metadata = guard
            .validate_redirect_hop(&https_url, &meta_url)
            .await
            .unwrap_err();
        assert!(matches!(
            metadata,
            WebToolError::SsrfBlocked {
                kind: SsrfViolationKind::LinkLocalOrMetadata,
                ..
            }
        ));
    }
}
