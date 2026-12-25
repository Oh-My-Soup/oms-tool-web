//! Bounded per-session HTTP cookie jar (`P0-17`, `CS-37`, `CS-54`).
//!
//! Enforces RFC 6265 domain matching, host-only scoping, path prefix matching, `Secure`
//! scheme enforcement, `HttpOnly` isolation, deterministic expiry via [`oms_sdk::Clock`],
//! hard entry bounds, and redacted `Debug` output so session cookies never leak into logs.

use std::{
    collections::BTreeMap,
    fmt,
    net::IpAddr,
    sync::{Arc, PoisonError, RwLock},
};

use oms_sdk::{Clock, SystemClock};
use url::Url;

/// Maximum total cookies retained in one session jar (`CS-37`).
pub const MAX_COOKIES_TOTAL: usize = 512;

/// Maximum cookies retained per domain (`CS-37`).
pub const MAX_COOKIES_PER_DOMAIN: usize = 50;

/// Maximum byte length of a single `Set-Cookie` header value accepted (`CS-37`).
pub const MAX_COOKIE_HEADER_BYTES: usize = 4096;

/// Longest `Cookie` header sent with one request (`CS-37`). Common servers refuse a header line of
/// more than 8 KiB, and one site must not be able to push another one over that limit.
const MAX_REQUEST_COOKIE_BYTES: usize = 8_000;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CookieKey {
    host_only: bool,
    domain: String,
    path: String,
    name: String,
}

#[derive(Clone)]
struct StoredCookie {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    http_only: bool,
    /// Expiry timestamp in Unix milliseconds, or `None` for session-scoped cookies.
    expires_at_ms: Option<u64>,
    inserted_seq: u64,
}

impl fmt::Debug for StoredCookie {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredCookie")
            .field("name", &self.name)
            .field("value", &"<REDACTED>")
            .field("domain", &self.domain)
            .field("host_only", &self.host_only)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Public metadata snapshot of a stored cookie without exposing its secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieMetadata {
    pub name: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub expires_at_ms: Option<u64>,
}

/// Bounded in-memory per-session HTTP cookie jar.
#[derive(Clone)]
pub struct SessionCookieJar {
    clock: Arc<dyn Clock>,
    max_total: usize,
    max_per_domain: usize,
    inner: Arc<RwLock<JarState>>,
}

struct JarState {
    entries: BTreeMap<CookieKey, StoredCookie>,
    next_seq: u64,
}

impl Default for SessionCookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SessionCookieJar {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.inner.read().map_or(0, |guard| guard.entries.len());
        formatter
            .debug_struct("SessionCookieJar")
            .field("cookie_count", &count)
            .field("max_total", &self.max_total)
            .field("max_per_domain", &self.max_per_domain)
            .finish_non_exhaustive()
    }
}

impl SessionCookieJar {
    /// Create a bounded session cookie jar using the system wall clock.
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Create a bounded session cookie jar with an injectable [`Clock`] (deterministic tests).
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            max_total: MAX_COOKIES_TOTAL,
            max_per_domain: MAX_COOKIES_PER_DOMAIN,
            inner: Arc::new(RwLock::new(JarState {
                entries: BTreeMap::new(),
                next_seq: 0,
            })),
        }
    }

    /// Override capacity bounds (clamped to hard upper caps).
    pub fn with_limits(mut self, max_total: usize, max_per_domain: usize) -> Self {
        self.max_total = max_total.clamp(1, MAX_COOKIES_TOTAL);
        self.max_per_domain = max_per_domain.clamp(1, MAX_COOKIES_PER_DOMAIN);
        self
    }

    /// Current number of stored cookies (excluding expired entries).
    pub fn len(&self) -> usize {
        let now_ms = self.clock.now_unix_ms();
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        evict_expired(&mut guard.entries, now_ms);
        guard.entries.len()
    }

    /// Whether the cookie jar currently holds zero live cookies.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Store one or more `Set-Cookie` header values received from `response_url`.
    pub fn store_from_headers<'a, I>(&self, response_url: &Url, set_cookie_headers: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        let Some(req_host) = response_url.host_str().map(str::to_ascii_lowercase) else {
            return;
        };
        let is_https = response_url.scheme() == "https";
        let now_ms = self.clock.now_unix_ms();

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        evict_expired(&mut guard.entries, now_ms);

        for raw_header in set_cookie_headers {
            if raw_header.len() > MAX_COOKIE_HEADER_BYTES {
                continue;
            }
            let Some(parsed) = parse_set_cookie(raw_header, &req_host, response_url.path(), now_ms)
            else {
                continue;
            };
            // RFC 6265 §5.3: reject `Secure` cookies arriving over non-HTTPS origins.
            if parsed.secure && !is_https {
                continue;
            }

            let key = CookieKey {
                host_only: parsed.host_only,
                domain: parsed.domain.clone(),
                path: parsed.path.clone(),
                name: parsed.name.clone(),
            };

            if parsed.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                guard.entries.remove(&key);
                continue;
            }

            // Preserve existing HttpOnly flag? No: HTTP Set-Cookie replaces same key cleanly.
            guard.next_seq = guard.next_seq.saturating_add(1);
            let seq = guard.next_seq;
            let cookie_domain = parsed.domain.clone();
            guard.entries.insert(
                key,
                StoredCookie {
                    inserted_seq: seq,
                    ..parsed
                },
            );

            enforce_domain_bound(&mut guard.entries, &cookie_domain, self.max_per_domain);
            enforce_total_bound(&mut guard.entries, self.max_total);
        }
    }

    /// Build the HTTP `Cookie` request header value for `request_url`, respecting `Domain`,
    /// `Path`, `Secure`, and expiry. Includes `HttpOnly` cookies (for HTTP transport only).
    pub fn cookie_header_for(&self, request_url: &Url) -> Option<String> {
        self.build_cookie_header(request_url, true)
    }

    /// Build the non-`HttpOnly` cookie string visible to script-like callers for `request_url`.
    /// `HttpOnly` cookies are strictly excluded.
    pub fn non_http_only_cookie_header_for(&self, request_url: &Url) -> Option<String> {
        self.build_cookie_header(request_url, false)
    }

    /// Inspect cookie metadata matching `request_url` without exposing cookie values.
    pub fn metadata_for(&self, request_url: &Url) -> Vec<CookieMetadata> {
        let Some(host) = request_url.host_str().map(str::to_ascii_lowercase) else {
            return Vec::new();
        };
        let is_https = request_url.scheme() == "https";
        let now_ms = self.clock.now_unix_ms();

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        evict_expired(&mut guard.entries, now_ms);

        guard
            .entries
            .values()
            .filter(|cookie| matches_request(cookie, &host, request_url.path(), is_https, true))
            .map(|cookie| CookieMetadata {
                name: cookie.name.clone(),
                domain: cookie.domain.clone(),
                host_only: cookie.host_only,
                path: cookie.path.clone(),
                secure: cookie.secure,
                http_only: cookie.http_only,
                expires_at_ms: cookie.expires_at_ms,
            })
            .collect()
    }

    fn build_cookie_header(&self, request_url: &Url, include_http_only: bool) -> Option<String> {
        let host = request_url.host_str()?.to_ascii_lowercase();
        let is_https = request_url.scheme() == "https";
        let now_ms = self.clock.now_unix_ms();

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        evict_expired(&mut guard.entries, now_ms);

        let mut matching: Vec<&StoredCookie> = guard
            .entries
            .values()
            .filter(|cookie| {
                matches_request(
                    cookie,
                    &host,
                    request_url.path(),
                    is_https,
                    include_http_only,
                )
            })
            .collect();

        if matching.is_empty() {
            return None;
        }

        // When the cookies do not all fit, those of this host come first. A sibling host can set
        // cookies for the parent domain, and must not push out the session of this host.
        matching.sort_by_key(|cookie| (!cookie.host_only, cookie.inserted_seq));
        let mut header_len = 0;
        matching.retain(|cookie| {
            let pair_len = cookie.name.len() + "=; ".len() + cookie.value.len();
            let fits = header_len + pair_len <= MAX_REQUEST_COOKIE_BYTES;
            if fits {
                header_len += pair_len;
            }
            fits
        });

        // RFC 6265 §5.4: longer paths first, then earlier creation order.
        matching.sort_by(|left, right| {
            right
                .path
                .len()
                .cmp(&left.path.len())
                .then_with(|| left.inserted_seq.cmp(&right.inserted_seq))
        });

        let mut header = String::with_capacity(header_len);
        for cookie in matching {
            if !header.is_empty() {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(&cookie.value);
        }
        Some(header)
    }
}

fn matches_request(
    cookie: &StoredCookie,
    host: &str,
    req_path: &str,
    is_https: bool,
    include_http_only: bool,
) -> bool {
    if cookie.secure && !is_https {
        return false;
    }
    if cookie.http_only && !include_http_only {
        return false;
    }
    let host_matches = if cookie.host_only {
        host == cookie.domain
    } else {
        domain_matches(host, &cookie.domain)
    };
    host_matches && path_matches(req_path, &cookie.path)
}

fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if let Some(rest) = request_path.strip_prefix(cookie_path) {
        return cookie_path.ends_with('/') || rest.starts_with('/');
    }
    false
}

fn default_cookie_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_owned();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => request_path.get(..idx).unwrap_or("/").to_owned(),
    }
}

fn parse_set_cookie(
    raw: &str,
    req_host: &str,
    req_path: &str,
    now_ms: u64,
) -> Option<StoredCookie> {
    let mut parts = raw.split(';');
    let name_value = parts.next()?.trim();
    let (raw_name, raw_value) = name_value.split_once('=')?;
    let name = raw_name.trim();
    let value = raw_value.trim();

    // A value outside ASCII cannot be sent back: the HTTP client refuses the whole request, so one
    // such cookie would block every later request to its domain.
    if name.is_empty()
        || name
            .bytes()
            .any(|byte| byte <= 0x20 || byte >= 0x7f || matches!(byte, b';' | b',' | b'='))
        || value.bytes().any(|byte| !(0x20..0x7f).contains(&byte))
    {
        return None;
    }

    let mut domain_attr: Option<String> = None;
    let mut path_attr: Option<String> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut max_age_secs: Option<i64> = None;
    let mut expires_ms: Option<u64> = None;

    for raw_attr in parts {
        let attr = raw_attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match attr.split_once('=') {
            Some((key, val)) => (key.trim().to_ascii_lowercase(), Some(val.trim())),
            None => (attr.to_ascii_lowercase(), None),
        };
        match attr_name.as_str() {
            "domain" => {
                if let Some(val) = attr_val {
                    let cleaned = val.strip_prefix('.').unwrap_or(val).to_ascii_lowercase();
                    if !cleaned.is_empty() {
                        domain_attr = Some(cleaned);
                    }
                }
            }
            "path" => {
                if let Some(val) = attr_val {
                    if val.starts_with('/') {
                        path_attr = Some(val.to_owned());
                    }
                }
            }
            "secure" => secure = true,
            "httponly" => http_only = true,
            "max-age" => {
                if let Some(val) = attr_val {
                    if let Ok(secs) = val.parse::<i64>() {
                        max_age_secs = Some(secs);
                    }
                }
            }
            "expires" => {
                if let Some(val) = attr_val {
                    expires_ms = parse_http_date_unix_ms(val);
                }
            }
            _ => {}
        }
    }

    let (domain, host_only) = resolve_cookie_domain(domain_attr, req_host)?;
    let has_path_attr = path_attr.is_some();
    let path = path_attr.unwrap_or_else(|| default_cookie_path(req_path));

    // Per RFC 6265 §5.3, `Max-Age` takes precedence over `Expires`.
    let expires_at_ms = match max_age_secs {
        Some(secs) if secs <= 0 => Some(0),
        Some(secs) => {
            let delta_ms = u64::try_from(secs).unwrap_or(0).saturating_mul(1_000);
            Some(now_ms.saturating_add(delta_ms))
        }
        None => expires_ms,
    };

    let cookie = StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain,
        host_only,
        path,
        secure,
        http_only,
        expires_at_ms,
        inserted_seq: 0,
    };
    keeps_prefix_promise(&cookie, has_path_attr).then_some(cookie)
}

/// Return the domain of a cookie and whether only that exact host gets it back, or `None` when
/// `req_host` may not set a cookie for `domain_attr`.
fn resolve_cookie_domain(domain_attr: Option<String>, req_host: &str) -> Option<(String, bool)> {
    let Some(domain) = domain_attr else {
        return Some((req_host.to_owned(), true));
    };

    // Unrelated sites share the public suffix of a host, such as `com`, `co.uk` or
    // `s3.amazonaws.com`, and also every parent of it, such as `amazonaws.com`. Only a host that is
    // a public suffix itself may name one, and then the cookie stays on that host.
    // The list has no trailing dots, but `com.` names the same suffix.
    let suffix_len = psl::suffix_str(req_host.trim_end_matches('.')).map_or(0, str::len);
    if domain.trim_end_matches('.').len() <= suffix_len {
        return (domain == req_host).then_some((domain, true));
    }

    domain_matches(req_host, &domain).then_some((domain, false))
}

/// Whether `cookie` was set the way its name claims (RFC 6265bis, section 5.7). Servers trust the
/// prefixes `__Secure-` and `__Host-` to rule out cookies from plain HTTP and from sibling hosts.
fn keeps_prefix_promise(cookie: &StoredCookie, has_path_attr: bool) -> bool {
    let has_prefix = |prefix: &str| {
        cookie
            .name
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };

    if has_prefix("__Host-") {
        return cookie.secure && cookie.host_only && has_path_attr && cookie.path == "/";
    }
    cookie.secure || !has_prefix("__Secure-")
}

fn evict_expired(entries: &mut BTreeMap<CookieKey, StoredCookie>, now_ms: u64) {
    entries.retain(|_, cookie| cookie.expires_at_ms.is_none_or(|exp| exp > now_ms));
}

fn enforce_domain_bound(
    entries: &mut BTreeMap<CookieKey, StoredCookie>,
    domain: &str,
    max_per_domain: usize,
) {
    while entries
        .values()
        .filter(|cookie| cookie.domain == domain)
        .count()
        > max_per_domain
    {
        let oldest_key = entries
            .iter()
            .filter(|(_, cookie)| cookie.domain == domain)
            .min_by_key(|(_, cookie)| cookie.inserted_seq)
            .map(|(key, _)| key.clone());
        match oldest_key {
            Some(key) => {
                entries.remove(&key);
            }
            None => break,
        }
    }
}

fn enforce_total_bound(entries: &mut BTreeMap<CookieKey, StoredCookie>, max_total: usize) {
    while entries.len() > max_total {
        let oldest_key = entries
            .iter()
            .min_by_key(|(_, cookie)| cookie.inserted_seq)
            .map(|(key, _)| key.clone());
        match oldest_key {
            Some(key) => {
                entries.remove(&key);
            }
            None => break,
        }
    }
}

/// Minimal pure-Rust IMF-fixdate / RFC 1123 and RFC 850 HTTP date parser
/// (e.g. `Wed, 21 Oct 2015 07:28:00 GMT` and `Thu, 01-Jan-1970 00:00:00 GMT`).
fn parse_http_date_unix_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let after_comma = trimmed
        .split_once(',')
        .map_or(trimmed, |(_, rest)| rest.trim());
    let mut tokens = after_comma.split_whitespace();
    let first_token = tokens.next()?;

    // Support both `DD-Mon-YYYY HH:MM:SS GMT` (RFC 850, 3 tokens after comma) and
    // `DD Mon YYYY HH:MM:SS GMT` (IMF-fixdate / RFC 1123, 4 tokens after comma).
    let (day, month, year, time_str) = if first_token.contains('-') {
        let mut parts = first_token.split('-');
        let parsed_day = parts.next()?.parse::<u32>().ok()?;
        let parsed_month = parse_month(parts.next()?)?;
        let parsed_year_raw = parts.next()?.parse::<u32>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let parsed_year = if parsed_year_raw < 100 {
            // RFC 6265 §5.1.1: 70..=99 => 1970..=1999, 0..=69 => 2000..=2069.
            if parsed_year_raw >= 70 {
                parsed_year_raw.saturating_add(1900)
            } else {
                parsed_year_raw.saturating_add(2000)
            }
        } else {
            parsed_year_raw
        };
        let time_token = tokens.next()?;
        (parsed_day, parsed_month, parsed_year, time_token)
    } else {
        let month_token = tokens.next()?;
        let year_token = tokens.next()?;
        let time_token = tokens.next()?;
        (
            first_token.parse::<u32>().ok()?,
            parse_month(month_token)?,
            year_token.parse::<u32>().ok()?,
            time_token,
        )
    };

    let mut hms = time_str.split(':');
    let hour = hms.next()?.parse::<u32>().ok()?;
    let minute = hms.next()?.parse::<u32>().ok()?;
    let second = hms.next()?.parse::<u32>().ok()?;
    if hms.next().is_some() {
        return None;
    }

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let days_since_epoch = days_from_civil(i64::from(year), i64::from(month), i64::from(day))?;
    let total_secs = days_since_epoch
        .checked_mul(86_400)?
        .checked_add(i64::from(hour).checked_mul(3_600)?)?
        .checked_add(i64::from(minute).checked_mul(60)?)?
        .checked_add(i64::from(second.min(59)))?;
    let secs_u64 = u64::try_from(total_secs).ok()?;
    secs_u64.checked_mul(1_000)
}

fn parse_month(token: &str) -> Option<u32> {
    let prefix = token.get(..3)?.to_ascii_lowercase();
    match prefix.as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let adj_year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.rem_euclid(400);
    let shifted_month = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let doy = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .div_euclid(5)
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe.div_euclid(4))?
        .checked_sub(yoe.div_euclid(100))?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use oms_sdk::FixedClock;

    use super::*;

    #[test]
    fn cookie_jar_enforces_domain_secure_httponly_expiry_and_bounds() {
        let clock = Arc::new(FixedClock::new(1_700_000_000_000));
        let jar = SessionCookieJar::with_clock(clock.clone()).with_limits(4, 3);

        let https_app = Url::parse("https://app.example.com/v1/items").unwrap();
        let plaintext_app = Url::parse("http://app.example.com/v1/items").unwrap();
        let other_host = Url::parse("https://other.example.com/v1/items").unwrap();
        let evil_host = Url::parse("https://evil.org/").unwrap();

        jar.store_from_headers(
            &https_app,
            [
                "sid=secret-session-val; Path=/v1; Secure; HttpOnly",
                "prefs=dark; Domain=example.com; Path=/; Max-Age=60",
                "tossed=bad; Domain=evil.org; Path=/",
                "tld=bad; Domain=com; Path=/",
            ],
        );

        // `sid` is host-only + Secure + HttpOnly; `prefs` matches subdomains; tossed/tld rejected.
        assert_eq!(
            jar.cookie_header_for(&https_app).as_deref(),
            Some("sid=secret-session-val; prefs=dark")
        );
        // Over plain HTTP, Secure `sid` MUST NOT be sent.
        assert_eq!(
            jar.cookie_header_for(&plaintext_app).as_deref(),
            Some("prefs=dark")
        );
        // Subdomain receives domain cookie `prefs`, NOT host-only `sid`.
        assert_eq!(
            jar.cookie_header_for(&other_host).as_deref(),
            Some("prefs=dark")
        );
        assert_eq!(jar.cookie_header_for(&evil_host), None);

        // Script-facing view MUST exclude HttpOnly `sid`.
        assert_eq!(
            jar.non_http_only_cookie_header_for(&https_app).as_deref(),
            Some("prefs=dark")
        );

        // Debug output MUST redact cookie values.
        let debug_text = format!("{jar:?}");
        assert!(!debug_text.contains("secret-session-val"));

        // Setting a Secure cookie over HTTP must be ignored.
        jar.store_from_headers(&plaintext_app, ["downgraded=val; Secure"]);
        assert_eq!(
            jar.cookie_header_for(&https_app).as_deref(),
            Some("sid=secret-session-val; prefs=dark")
        );

        // Advancing clock past Max-Age=60 expires `prefs`.
        clock.advance_ms(61_000);
        assert_eq!(
            jar.cookie_header_for(&https_app).as_deref(),
            Some("sid=secret-session-val")
        );

        // Bounds cap evicts oldest cookies cleanly.
        jar.store_from_headers(&https_app, ["c1=1", "c2=2", "c3=3", "c4=4"]);
        assert!(jar.len() <= 4);
    }

    #[test]
    fn domain_scoped_cookies_enforce_per_domain_limit_and_rfc850_expires_deletes() {
        let clock = Arc::new(FixedClock::new(1_700_000_000_000));
        let jar = SessionCookieJar::with_clock(clock).with_limits(20, 2);

        let sub_url = Url::parse("https://app.example.com/dashboard").unwrap();
        let peer_url = Url::parse("https://other.example.com/dashboard").unwrap();

        // Store 5 domain-scoped cookies targeting parent `example.com` from `app.example.com`.
        jar.store_from_headers(
            &sub_url,
            [
                "d1=v1; Domain=example.com; Path=/",
                "d2=v2; Domain=example.com; Path=/",
                "d3=v3; Domain=example.com; Path=/",
                "d4=v4; Domain=example.com; Path=/",
                "d5=v5; Domain=example.com; Path=/",
            ],
        );

        // `max_per_domain = 2` MUST apply to `parsed.domain` (`example.com`), keeping only d4 & d5.
        assert_eq!(jar.len(), 2);
        assert_eq!(
            jar.cookie_header_for(&peer_url).as_deref(),
            Some("d4=v4; d5=v5")
        );

        // RFC 850 hyphenated epoch Expires MUST delete existing cookie, never keep it as session.
        jar.store_from_headers(
            &sub_url,
            [
                "d4=deleted; Domain=example.com; Path=/; Expires=Thu, 01-Jan-1970 00:00:00 GMT",
                "d5=deleted; Domain=example.com; Path=/; Expires=Thu, 01-Jan-70 00:00:00 GMT",
                "never_live=x; Path=/; Expires=Thu, 01-Jan-1970 00:00:00 GMT",
            ],
        );
        assert!(jar.is_empty());
        assert_eq!(jar.cookie_header_for(&sub_url), None);

        // Future RFC 850 date parses to a concrete expiry timestamp.
        jar.store_from_headers(
            &sub_url,
            ["future=ok; Path=/; Expires=Wed, 21-Oct-2037 07:28:00 GMT"],
        );
        let meta = jar.metadata_for(&sub_url);
        assert_eq!(meta.len(), 1);
        assert!(meta[0].expires_at_ms.is_some());
    }

    #[test]
    fn cookie_values_that_cannot_be_sent_back_are_not_stored() {
        let jar = SessionCookieJar::new();
        let url = Url::parse("https://example.com/").unwrap();

        jar.store_from_headers(&url, ["good=1", "utf8=caf\u{e9}", "lossy=\u{fffd}"]);

        let header = jar.cookie_header_for(&url).unwrap();
        assert!(reqwest::header::HeaderValue::from_str(&header).is_ok());
        assert_eq!(header, "good=1");
    }

    #[test]
    fn prefixed_cookies_need_the_attributes_that_their_name_promises() {
        let jar = SessionCookieJar::new();
        let https = Url::parse("https://app.example.com/").unwrap();
        let http = Url::parse("http://app.example.com/").unwrap();

        jar.store_from_headers(&http, ["__Secure-a=http; Path=/", "__Host-a=http; Path=/"]);
        jar.store_from_headers(
            &https,
            [
                "__secure-b=no-secure; Path=/",
                "__Host-c=domain; Secure; Path=/; Domain=example.com",
                "__Host-d=no-path; Secure",
                "__host-e=no-secure; Path=/",
            ],
        );
        assert_eq!(jar.cookie_header_for(&https), None);

        jar.store_from_headers(
            &https,
            [
                "__Secure-ok=1; Secure; Path=/; Domain=example.com",
                "__Host-ok=2; Secure; Path=/",
            ],
        );
        assert_eq!(
            jar.cookie_header_for(&https).as_deref(),
            Some("__Secure-ok=1; __Host-ok=2")
        );
    }

    #[test]
    fn cookies_for_a_public_suffix_do_not_reach_other_sites() {
        for (attacker, victim, suffix) in [
            ("attacker.com", "victim.com", "com"),
            ("attacker.com.", "victim.com.", "com."),
            ("attacker.co.uk", "victim.co.uk", "co.uk"),
            ("attacker.co.uk.", "victim.co.uk.", "co.uk."),
            ("attacker.github.io", "victim.github.io", "github.io"),
            // The parents of these suffixes are not on the list themselves.
            (
                "attacker.s3.amazonaws.com",
                "victim.s3.amazonaws.com",
                "amazonaws.com",
            ),
            (
                "attacker.us-east-1.compute.amazonaws.com",
                "victim.us-east-1.compute.amazonaws.com",
                "compute.amazonaws.com",
            ),
        ] {
            let jar = SessionCookieJar::new();
            let attacker_url = Url::parse(&format!("https://{attacker}/")).unwrap();
            let victim_url = Url::parse(&format!("https://{victim}/")).unwrap();

            let cookie = format!("sid=injected; Path=/; Domain={suffix}");
            jar.store_from_headers(&attacker_url, [cookie.as_str()]);

            assert_eq!(jar.cookie_header_for(&victim_url), None, "{suffix}");
        }

        // A host that is a public suffix itself may name itself, but does not reach its subdomains.
        let jar = SessionCookieJar::new();
        let suffix_url = Url::parse("https://github.io/").unwrap();
        let site_url = Url::parse("https://victim.github.io/").unwrap();
        jar.store_from_headers(&suffix_url, ["own=1; Domain=github.io"]);
        assert_eq!(jar.cookie_header_for(&suffix_url).as_deref(), Some("own=1"));
        assert_eq!(jar.cookie_header_for(&site_url), None);
    }

    #[test]
    fn cookie_header_leaves_out_cookies_that_would_make_it_too_long() {
        let jar = SessionCookieJar::new();
        let url = Url::parse("https://app.example.com/").unwrap();
        let filler = "x".repeat(3_900);
        let large: Vec<String> = (0..5)
            .map(|index| format!("large{index}={filler}; Domain=example.com"))
            .collect();

        jar.store_from_headers(&url, large.iter().map(String::as_str));
        jar.store_from_headers(&url, ["session=1"]);

        let header = jar.cookie_header_for(&url).unwrap();
        assert!(header.len() <= MAX_REQUEST_COOKIE_BYTES);
        assert!(header.ends_with("; session=1"));
    }

    #[test]
    fn sibling_cookies_do_not_push_out_the_session_of_a_host() {
        let jar = SessionCookieJar::new();
        let sibling = Url::parse("https://sibling.example.com/").unwrap();
        let victim = Url::parse("https://victim.example.com/").unwrap();
        let filler = "x".repeat(3_900);
        for name in ["a", "b"] {
            let cookie = format!("{name}={filler}; Path=/; Domain=example.com");
            jar.store_from_headers(&sibling, [cookie.as_str()]);
        }

        let session = format!("session={}", "s".repeat(500));
        jar.store_from_headers(&victim, [session.as_str()]);

        assert!(jar.cookie_header_for(&victim).unwrap().contains(&session));
    }

    #[test]
    fn domain_attribute_loses_only_one_leading_dot() {
        let jar = SessionCookieJar::new();
        let url = Url::parse("https://app.example.com/").unwrap();

        jar.store_from_headers(
            &url,
            ["one=1; Domain=.example.com", "two=2; Domain=..example.com"],
        );

        assert_eq!(jar.cookie_header_for(&url).as_deref(), Some("one=1"));
    }
}
