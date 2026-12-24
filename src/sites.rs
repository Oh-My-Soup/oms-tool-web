//! Structured high-value URL normalizers and API/raw handlers (`P0-17`).
//!
//! Normalizes high-signal developer, research, and security URLs into clean raw or structured
//! API endpoints and renders their payloads into concise, LLM-friendly Markdown:
//! - `GitHub` (raw blob, repo, issue, pull request)
//! - `GitLab` (raw blob, issue, merge request)
//! - `arXiv` (abstract/PDF -> Atom metadata API)
//! - `crates.io` (crate metadata API)
//! - `docs.rs` (canonical crate docs URL)
//! - `npm` (registry package API, including scoped `@scope/pkg`)
//! - `PyPI` (project JSON API)
//! - `MDN` (canonical documentation URL)
//! - `StackOverflow` (`StackExchange` question API)
//! - `Wikipedia` (REST v1 summary API, including mobile `*.m.wikipedia.org`)
//! - `IETF` RFC (`rfc-editor.org` plain text RFC)
//! - `NVD` (CVE 2.0 JSON API)
//! - `OSV` (OSV v1 vulnerability JSON API)

mod render;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use url::Url;

use self::render::{
    append_fmt, render_arxiv_atom, render_crates_io_json, render_github_json, render_gitlab_json,
    render_npm_json, render_nvd_json, render_osv_json, render_pypi_json, render_stackoverflow_json,
    render_wikipedia_json,
};
use crate::html::{HtmlConversionMode, HtmlToMarkdownOptions, html_to_markdown};

/// Recognized high-value documentation, forge, registry, or advisory site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SiteKind {
    GitHub,
    GitLab,
    Arxiv,
    CratesIo,
    DocsRs,
    Npm,
    PyPi,
    Mdn,
    StackOverflow,
    Wikipedia,
    IetfRfc,
    Nvd,
    Osv,
}

impl SiteKind {
    /// Stable lowercase identifier for details metadata.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Arxiv => "arxiv",
            Self::CratesIo => "crates_io",
            Self::DocsRs => "docs_rs",
            Self::Npm => "npm",
            Self::PyPi => "pypi",
            Self::Mdn => "mdn",
            Self::StackOverflow => "stackoverflow",
            Self::Wikipedia => "wikipedia",
            Self::IetfRfc => "ietf_rfc",
            Self::Nvd => "nvd",
            Self::Osv => "osv",
        }
    }
}

/// How the response fetched from [`SitePlan::fetch_url`] should be rendered into Markdown/text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteRenderer {
    /// Return plain text verbatim (e.g. raw source code or RFC `.txt`).
    PlainText,
    /// Render HTML through readability conversion tuned for documentation pages.
    HtmlReadability,
    /// Parse `GitHub` JSON API (repo, issue, or PR) into structured Markdown.
    GitHubApiJson,
    /// Parse `GitLab` JSON API (issue or merge request) into structured Markdown.
    GitLabApiJson,
    /// Parse `arXiv` Atom XML API into structured Markdown.
    ArxivAtomXml,
    /// Parse `crates.io` JSON API into structured Markdown.
    CratesIoJson,
    /// Parse `npm` registry JSON API into structured Markdown.
    NpmJson,
    /// Parse `PyPI` JSON API into structured Markdown.
    PyPiJson,
    /// Parse `StackExchange` JSON API into structured Markdown.
    StackOverflowJson,
    /// Parse `Wikipedia` REST v1 summary JSON into structured Markdown.
    WikipediaSummaryJson,
    /// Parse `NVD` 2.0 CVE JSON API into structured Markdown.
    NvdCveJson,
    /// Parse `OSV` v1 vulnerability JSON API into structured Markdown.
    OsvVulnJson,
}

/// Normalized fetch plan produced by [`normalize_site_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SitePlan {
    pub site: SiteKind,
    pub canonical_url: Url,
    pub fetch_url: Url,
    pub accept_header: &'static str,
    pub renderer: SiteRenderer,
    pub note: String,
}

/// Inspect `url` and return a normalized high-value [`SitePlan`] if it matches a supported site.
pub fn normalize_site_url(url: &Url) -> Option<SitePlan> {
    let host = url.host_str()?.to_ascii_lowercase();
    let segments = path_segments(url);

    if host == "github.com" || host == "www.github.com" {
        return normalize_github(url, &segments);
    }
    if host == "gitlab.com" || host == "www.gitlab.com" {
        return normalize_gitlab(url, &segments);
    }
    if host == "arxiv.org" || host == "www.arxiv.org" {
        return normalize_arxiv(url, &segments);
    }
    if host == "crates.io" || host == "www.crates.io" {
        return normalize_crates_io(url, &segments);
    }
    if host == "docs.rs" {
        return normalize_docs_rs(url, &segments);
    }
    if host == "npmjs.com" || host == "www.npmjs.com" {
        return normalize_npm(url, &segments);
    }
    if host == "pypi.org" || host == "www.pypi.org" {
        return normalize_pypi(url, &segments);
    }
    if host == "developer.mozilla.org" {
        return normalize_mdn(url, &segments);
    }
    if host == "stackoverflow.com" || host == "www.stackoverflow.com" {
        return normalize_stackoverflow(url, &segments);
    }
    if host.ends_with(".wikipedia.org") {
        return normalize_wikipedia(url, &host, &segments);
    }
    if matches!(
        host.as_str(),
        "datatracker.ietf.org" | "rfc-editor.org" | "www.rfc-editor.org" | "tools.ietf.org"
    ) {
        return normalize_ietf_rfc(url, &segments);
    }
    if host == "nvd.nist.gov" {
        return normalize_nvd(url, &segments);
    }
    if host == "osv.dev" || host == "www.osv.dev" {
        return normalize_osv(url, &segments);
    }

    None
}

/// Render a fetched site response body according to [`SitePlan::renderer`].
///
/// Returns `None` when the payload does not match the expected structured format so the caller
/// can fall back cleanly to generic HTML/JSON/text rendering.
pub fn render_site_response(plan: &SitePlan, body: &str, base_url: &Url) -> Option<String> {
    match plan.renderer {
        SiteRenderer::PlainText => Some(body.to_owned()),
        SiteRenderer::HtmlReadability => {
            let converted = html_to_markdown(
                body,
                &HtmlToMarkdownOptions {
                    base_url: Some(base_url.clone()),
                    mode: HtmlConversionMode::Readability,
                    ..HtmlToMarkdownOptions::default()
                },
            );
            let mut out = String::new();
            if let Some(title) = converted.title {
                append_fmt(&mut out, format_args!("# {title}\n\n"));
            }
            out.push_str(&converted.markdown);
            Some(out)
        }
        SiteRenderer::GitHubApiJson => render_github_json(body),
        SiteRenderer::GitLabApiJson => render_gitlab_json(body),
        SiteRenderer::ArxivAtomXml => render_arxiv_atom(body),
        SiteRenderer::CratesIoJson => render_crates_io_json(body),
        SiteRenderer::NpmJson => render_npm_json(body),
        SiteRenderer::PyPiJson => render_pypi_json(body),
        SiteRenderer::StackOverflowJson => render_stackoverflow_json(body, base_url),
        SiteRenderer::WikipediaSummaryJson => render_wikipedia_json(body),
        SiteRenderer::NvdCveJson => render_nvd_json(body),
        SiteRenderer::OsvVulnJson => render_osv_json(body),
    }
}

fn path_segments(url: &Url) -> Vec<&str> {
    url.path_segments()
        .map_or_default(|segs| segs.filter(|seg| !seg.is_empty()).collect())
}

fn normalize_github(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let owner = *segments.first()?;
    let repo = *segments.get(1)?;
    if matches!(
        owner,
        "features" | "explore" | "topics" | "marketplace" | "settings" | "orgs" | "search"
    ) {
        return None;
    }

    // `github.com/{owner}/{repo}/blob/{ref}/{path...}` -> `raw.githubusercontent.com/{owner}/{repo}/{ref}/{path...}`
    if segments.get(2) == Some(&"blob") && segments.len() >= 5 {
        let rest = segments.get(3..)?.join("/");
        let fetch_url = Url::parse(&format!(
            "https://raw.githubusercontent.com/{owner}/{repo}/{rest}"
        ))
        .ok()?;
        return Some(SitePlan {
            site: SiteKind::GitHub,
            canonical_url: url.clone(),
            fetch_url,
            accept_header: "text/plain",
            renderer: SiteRenderer::PlainText,
            note: "Normalized GitHub blob URL to raw.githubusercontent.com".to_owned(),
        });
    }

    // `github.com/{owner}/{repo}/issues/{number}`
    if segments.get(2) == Some(&"issues") {
        if let Some(num) = segments.get(3).filter(|val| is_ascii_digits(val)) {
            let fetch_url = Url::parse(&format!(
                "https://api.github.com/repos/{owner}/{repo}/issues/{num}"
            ))
            .ok()?;
            return Some(SitePlan {
                site: SiteKind::GitHub,
                canonical_url: url.clone(),
                fetch_url,
                accept_header: "application/vnd.github+json",
                renderer: SiteRenderer::GitHubApiJson,
                note: "Normalized GitHub issue URL to GitHub REST API".to_owned(),
            });
        }
    }

    // `github.com/{owner}/{repo}/pull/{number}`
    if segments.get(2) == Some(&"pull") {
        if let Some(num) = segments.get(3).filter(|val| is_ascii_digits(val)) {
            let fetch_url = Url::parse(&format!(
                "https://api.github.com/repos/{owner}/{repo}/pulls/{num}"
            ))
            .ok()?;
            return Some(SitePlan {
                site: SiteKind::GitHub,
                canonical_url: url.clone(),
                fetch_url,
                accept_header: "application/vnd.github+json",
                renderer: SiteRenderer::GitHubApiJson,
                note: "Normalized GitHub pull request URL to GitHub REST API".to_owned(),
            });
        }
    }

    // `github.com/{owner}/{repo}` (repo root)
    if segments.len() == 2 {
        let fetch_url = Url::parse(&format!("https://api.github.com/repos/{owner}/{repo}")).ok()?;
        return Some(SitePlan {
            site: SiteKind::GitHub,
            canonical_url: url.clone(),
            fetch_url,
            accept_header: "application/vnd.github+json",
            renderer: SiteRenderer::GitHubApiJson,
            note: "Normalized GitHub repository URL to GitHub REST API".to_owned(),
        });
    }

    None
}

fn normalize_gitlab(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let dash_idx = segments.iter().position(|seg| *seg == "-")?;
    if dash_idx < 2 {
        return None;
    }
    let namespace = segments.get(..dash_idx)?.join("/");
    let kind = *segments.get(dash_idx.saturating_add(1))?;

    if kind == "blob" && segments.len() >= dash_idx.saturating_add(4) {
        let rest = segments.get(dash_idx.saturating_add(2)..)?.join("/");
        let fetch_url = Url::parse(&format!("https://gitlab.com/{namespace}/-/raw/{rest}")).ok()?;
        return Some(SitePlan {
            site: SiteKind::GitLab,
            canonical_url: url.clone(),
            fetch_url,
            accept_header: "text/plain",
            renderer: SiteRenderer::PlainText,
            note: "Normalized GitLab blob URL to raw file URL".to_owned(),
        });
    }

    let encoded_ns = utf8_percent_encode(&namespace, NON_ALPHANUMERIC).to_string();
    if kind == "issues" {
        if let Some(iid) = segments
            .get(dash_idx.saturating_add(2))
            .filter(|val| is_ascii_digits(val))
        {
            let fetch_url = Url::parse(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_ns}/issues/{iid}"
            ))
            .ok()?;
            return Some(SitePlan {
                site: SiteKind::GitLab,
                canonical_url: url.clone(),
                fetch_url,
                accept_header: "application/json",
                renderer: SiteRenderer::GitLabApiJson,
                note: "Normalized GitLab issue URL to GitLab REST API".to_owned(),
            });
        }
    }

    if kind == "merge_requests" {
        if let Some(iid) = segments
            .get(dash_idx.saturating_add(2))
            .filter(|val| is_ascii_digits(val))
        {
            let fetch_url = Url::parse(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_ns}/merge_requests/{iid}"
            ))
            .ok()?;
            return Some(SitePlan {
                site: SiteKind::GitLab,
                canonical_url: url.clone(),
                fetch_url,
                accept_header: "application/json",
                renderer: SiteRenderer::GitLabApiJson,
                note: "Normalized GitLab merge request URL to GitLab REST API".to_owned(),
            });
        }
    }

    None
}

fn normalize_arxiv(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let section = *segments.first()?;
    if !matches!(section, "abs" | "pdf" | "html") {
        return None;
    }
    let raw_id = segments.get(1..)?.join("/");
    let arxiv_id = raw_id.strip_suffix(".pdf").unwrap_or(&raw_id);
    if arxiv_id.is_empty() {
        return None;
    }
    let encoded = utf8_percent_encode(arxiv_id, NON_ALPHANUMERIC).to_string();
    let fetch_url = Url::parse(&format!(
        "https://export.arxiv.org/api/query?id_list={encoded}"
    ))
    .ok()?;
    Some(SitePlan {
        site: SiteKind::Arxiv,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/atom+xml",
        renderer: SiteRenderer::ArxivAtomXml,
        note: format!("Normalized arXiv {section} URL to export.arxiv.org Atom API"),
    })
}

fn normalize_crates_io(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    if segments.first() != Some(&"crates") {
        return None;
    }
    let name = *segments.get(1)?;
    let fetch_url = match segments.get(2) {
        Some(version) => {
            Url::parse(&format!("https://crates.io/api/v1/crates/{name}/{version}")).ok()?
        }
        None => Url::parse(&format!("https://crates.io/api/v1/crates/{name}")).ok()?,
    };
    Some(SitePlan {
        site: SiteKind::CratesIo,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::CratesIoJson,
        note: "Normalized crates.io URL to crates.io JSON API".to_owned(),
    })
}

fn normalize_docs_rs(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let first = *segments.first()?;
    if first == "crate" {
        let name = *segments.get(1)?;
        let version = segments.get(2).copied().unwrap_or("latest");
        let lib_name = name.replace('-', "_");
        let fetch_url =
            Url::parse(&format!("https://docs.rs/{name}/{version}/{lib_name}/")).ok()?;
        return Some(SitePlan {
            site: SiteKind::DocsRs,
            canonical_url: url.clone(),
            fetch_url,
            accept_header: "text/html",
            renderer: SiteRenderer::HtmlReadability,
            note: "Normalized docs.rs crate overview URL to rustdoc entry page".to_owned(),
        });
    }

    if segments.len() == 1 {
        let lib_name = first.replace('-', "_");
        let fetch_url = Url::parse(&format!("https://docs.rs/{first}/latest/{lib_name}/")).ok()?;
        return Some(SitePlan {
            site: SiteKind::DocsRs,
            canonical_url: url.clone(),
            fetch_url,
            accept_header: "text/html",
            renderer: SiteRenderer::HtmlReadability,
            note: "Normalized docs.rs crate root URL to latest rustdoc page".to_owned(),
        });
    }

    let mut clean = url.clone();
    clean.set_fragment(None);
    Some(SitePlan {
        site: SiteKind::DocsRs,
        canonical_url: url.clone(),
        fetch_url: clean,
        accept_header: "text/html",
        renderer: SiteRenderer::HtmlReadability,
        note: "Using docs.rs rustdoc readability extraction".to_owned(),
    })
}

fn normalize_npm(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    if segments.first() != Some(&"package") {
        return None;
    }
    let second = *segments.get(1)?;
    let (pkg_name, version_idx) = if second.starts_with('@') {
        let pkg = *segments.get(2)?;
        (format!("{second}/{pkg}"), 3usize)
    } else {
        (second.to_owned(), 2usize)
    };

    let version = if segments.get(version_idx) == Some(&"v") {
        segments.get(version_idx.saturating_add(1)).copied()
    } else {
        None
    };

    let encoded_pkg = if pkg_name.starts_with('@') {
        pkg_name.replace('/', "%2F")
    } else {
        pkg_name
    };
    let fetch_url = match version {
        Some(ver) => Url::parse(&format!("https://registry.npmjs.org/{encoded_pkg}/{ver}")).ok()?,
        None => Url::parse(&format!("https://registry.npmjs.org/{encoded_pkg}")).ok()?,
    };
    Some(SitePlan {
        site: SiteKind::Npm,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::NpmJson,
        note: "Normalized npm package URL to registry.npmjs.org API".to_owned(),
    })
}

fn normalize_pypi(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    if segments.first() != Some(&"project") {
        return None;
    }
    let name = *segments.get(1)?;
    let fetch_url = match segments.get(2) {
        Some(version) => {
            Url::parse(&format!("https://pypi.org/pypi/{name}/{version}/json")).ok()?
        }
        None => Url::parse(&format!("https://pypi.org/pypi/{name}/json")).ok()?,
    };
    Some(SitePlan {
        site: SiteKind::PyPi,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::PyPiJson,
        note: "Normalized PyPI project URL to PyPI JSON API".to_owned(),
    })
}

fn normalize_mdn(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let has_docs = segments.get(1) == Some(&"docs") || segments.first() == Some(&"docs");
    if !has_docs {
        return None;
    }
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    Some(SitePlan {
        site: SiteKind::Mdn,
        canonical_url: url.clone(),
        fetch_url: clean,
        accept_header: "text/html",
        renderer: SiteRenderer::HtmlReadability,
        note: "Normalized MDN documentation URL with readability extraction".to_owned(),
    })
}

fn normalize_stackoverflow(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let first = *segments.first()?;
    if first != "questions" && first != "q" {
        return None;
    }
    let question_id = segments.get(1).filter(|val| is_ascii_digits(val))?;
    let fetch_url = Url::parse(&format!(
        "https://api.stackexchange.com/2.3/questions/{question_id}?order=desc&sort=votes&site=stackoverflow&filter=withbody"
    ))
    .ok()?;
    Some(SitePlan {
        site: SiteKind::StackOverflow,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::StackOverflowJson,
        note: "Normalized StackOverflow question URL to StackExchange API".to_owned(),
    })
}

fn normalize_wikipedia(url: &Url, host: &str, segments: &[&str]) -> Option<SitePlan> {
    if segments.first() != Some(&"wiki") {
        return None;
    }
    let title = segments.get(1..)?.join("/");
    if title.is_empty() {
        return None;
    }
    // Normalize mobile `en.m.wikipedia.org` -> `en.wikipedia.org`.
    let desktop_host = host.replace(".m.wikipedia.org", ".wikipedia.org");
    let fetch_url = Url::parse(&format!(
        "https://{desktop_host}/api/rest_v1/page/summary/{title}"
    ))
    .ok()?;
    Some(SitePlan {
        site: SiteKind::Wikipedia,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::WikipediaSummaryJson,
        note: "Normalized Wikipedia URL to REST v1 page summary API".to_owned(),
    })
}

fn normalize_ietf_rfc(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    let last = (*segments.last()?).to_ascii_lowercase();
    let stripped = last
        .strip_suffix(".html")
        .or_else(|| last.strip_suffix(".htm"))
        .or_else(|| last.strip_suffix(".txt"))
        .or_else(|| last.strip_suffix(".pdf"))
        .unwrap_or(&last);
    let rfc_digits = stripped.strip_prefix("rfc")?;
    if !is_ascii_digits(rfc_digits) {
        return None;
    }
    let fetch_url = Url::parse(&format!(
        "https://www.rfc-editor.org/rfc/rfc{rfc_digits}.txt"
    ))
    .ok()?;
    Some(SitePlan {
        site: SiteKind::IetfRfc,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "text/plain",
        renderer: SiteRenderer::PlainText,
        note: format!("Normalized IETF RFC {rfc_digits} URL to canonical plain-text RFC"),
    })
}

fn normalize_nvd(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    if segments.len() != 3
        || segments.first() != Some(&"vuln")
        || segments.get(1) != Some(&"detail")
    {
        return None;
    }
    let cve_id = (*segments.get(2)?).to_ascii_uppercase();
    if !is_valid_cve_id(&cve_id) {
        return None;
    }
    let mut fetch_url = Url::parse("https://services.nvd.nist.gov/rest/json/cves/2.0").ok()?;
    fetch_url.query_pairs_mut().append_pair("cveId", &cve_id);
    Some(SitePlan {
        site: SiteKind::Nvd,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::NvdCveJson,
        note: format!("Normalized NVD vulnerability page to NVD 2.0 JSON API ({cve_id})"),
    })
}

fn is_valid_cve_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && is_ascii_digits(year)
        && (4..=12).contains(&seq.len())
        && is_ascii_digits(seq)
}

fn normalize_osv(url: &Url, segments: &[&str]) -> Option<SitePlan> {
    if segments.first() != Some(&"vulnerability") {
        return None;
    }
    let vuln_id = *segments.get(1)?;
    if vuln_id.is_empty() {
        return None;
    }
    let encoded = utf8_percent_encode(vuln_id, NON_ALPHANUMERIC).to_string();
    let fetch_url = Url::parse(&format!("https://api.osv.dev/v1/vulns/{encoded}")).ok()?;
    Some(SitePlan {
        site: SiteKind::Osv,
        canonical_url: url.clone(),
        fetch_url,
        accept_header: "application/json",
        renderer: SiteRenderer::OsvVulnJson,
        note: format!("Normalized OSV vulnerability page to OSV v1 JSON API ({vuln_id})"),
    })
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_all_high_value_site_urls() {
        let cases = [
            (
                "https://github.com/rust-lang/rust/blob/master/README.md",
                SiteKind::GitHub,
                "https://raw.githubusercontent.com/rust-lang/rust/master/README.md",
            ),
            (
                "https://github.com/rust-lang/rust/issues/42",
                SiteKind::GitHub,
                "https://api.github.com/repos/rust-lang/rust/issues/42",
            ),
            (
                "https://github.com/rust-lang/rust/pull/100",
                SiteKind::GitHub,
                "https://api.github.com/repos/rust-lang/rust/pulls/100",
            ),
            (
                "https://gitlab.com/group/project/-/blob/main/src/lib.rs",
                SiteKind::GitLab,
                "https://gitlab.com/group/project/-/raw/main/src/lib.rs",
            ),
            (
                "https://arxiv.org/pdf/2401.12345.pdf",
                SiteKind::Arxiv,
                "https://export.arxiv.org/api/query?id_list=2401%2E12345",
            ),
            (
                "https://crates.io/crates/serde",
                SiteKind::CratesIo,
                "https://crates.io/api/v1/crates/serde",
            ),
            (
                "https://docs.rs/serde-json",
                SiteKind::DocsRs,
                "https://docs.rs/serde-json/latest/serde_json/",
            ),
            (
                "https://www.npmjs.com/package/@types/node",
                SiteKind::Npm,
                "https://registry.npmjs.org/@types%2Fnode",
            ),
            (
                "https://pypi.org/project/requests/2.32.0/",
                SiteKind::PyPi,
                "https://pypi.org/pypi/requests/2.32.0/json",
            ),
            (
                "https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API#examples",
                SiteKind::Mdn,
                "https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API",
            ),
            (
                "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
                SiteKind::StackOverflow,
                "https://api.stackexchange.com/2.3/questions/11227809?order=desc&sort=votes&site=stackoverflow&filter=withbody",
            ),
            (
                "https://en.m.wikipedia.org/wiki/Rust_(programming_language)",
                SiteKind::Wikipedia,
                "https://en.wikipedia.org/api/rest_v1/page/summary/Rust_(programming_language)",
            ),
            (
                "https://datatracker.ietf.org/doc/html/rfc9110",
                SiteKind::IetfRfc,
                "https://www.rfc-editor.org/rfc/rfc9110.txt",
            ),
            (
                "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
                SiteKind::Nvd,
                "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094",
            ),
            (
                "https://osv.dev/vulnerability/GHSA-1234-5678-90ab",
                SiteKind::Osv,
                "https://api.osv.dev/v1/vulns/GHSA%2D1234%2D5678%2D90ab",
            ),
        ];

        for (raw, expected_site, expected_fetch) in cases {
            let parsed = Url::parse(raw).unwrap();
            let plan = normalize_site_url(&parsed)
                .unwrap_or_else(|| panic!("expected site normalization for {raw}"));
            assert_eq!(plan.site, expected_site, "wrong site for {raw}");
            assert_eq!(
                plan.fetch_url.as_str(),
                expected_fetch,
                "wrong normalized fetch URL for {raw}"
            );
        }
    }

    #[test]
    fn renders_structured_site_payloads_to_markdown() {
        let base = Url::parse("https://example.com/").unwrap();

        let arxiv_plan =
            normalize_site_url(&Url::parse("https://arxiv.org/abs/2401.1").unwrap()).unwrap();
        let atom = "<feed><entry><title>Attention Is Still Useful</title><author><name>Alice</name></author><published>2024-01-01</published><summary>Short abstract.</summary></entry></feed>";
        let md = render_site_response(&arxiv_plan, atom, &base).unwrap();
        assert!(md.contains("# Attention Is Still Useful"));
        assert!(md.contains("Alice"));
        assert!(md.contains("Short abstract."));

        let nvd_plan = normalize_site_url(
            &Url::parse("https://nvd.nist.gov/vuln/detail/CVE-2024-3094").unwrap(),
        )
        .unwrap();
        let nvd_json = r#"{"vulnerabilities":[{"cve":{"id":"CVE-2024-3094","vulnStatus":"Analyzed","published":"2024-03-29","descriptions":[{"lang":"en","value":"Backdoor in xz."}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":10.0,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]}}}]}"#;
        let nvd_md = render_site_response(&nvd_plan, nvd_json, &base).unwrap();
        assert!(nvd_md.contains("# CVE-2024-3094"));
        assert!(nvd_md.contains("10.0 (CRITICAL)"));
        assert!(nvd_md.contains("Backdoor in xz."));
    }

    #[test]
    fn normalize_nvd_rejects_malformed_cve_ids_and_query_injection() {
        for malicious in [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094&resultsPerPage=2000",
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094%26keywordSearch=test",
            "https://nvd.nist.gov/vuln/detail/CVE-2024-123",
            "https://nvd.nist.gov/vuln/detail/CVE-abcd-1234",
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094/extra",
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094-extra",
        ] {
            let parsed = Url::parse(malicious).unwrap();
            assert!(
                normalize_site_url(&parsed).is_none(),
                "NVD normalizer must reject malformed/injected CVE URL `{malicious}`"
            );
        }

        let long_cve = Url::parse("https://nvd.nist.gov/vuln/detail/cve-2026-1234567").unwrap();
        let plan = normalize_site_url(&long_cve).unwrap();
        assert_eq!(
            plan.fetch_url.as_str(),
            "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-1234567"
        );
    }
}
