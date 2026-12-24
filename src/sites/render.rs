//! Structured JSON and Atom XML to Markdown renderers for high-value site handlers.

use std::fmt;

use serde_json::Value;
use url::Url;

use crate::html::{
    HtmlConversionMode, HtmlToMarkdownOptions, decode_html_entities, html_to_markdown,
};

pub(super) fn append_fmt(out: &mut String, args: fmt::Arguments<'_>) {
    if fmt::write(out, args).is_err() {}
}

pub(super) fn render_github_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let obj = value.as_object()?;
    let mut out = String::new();

    if let Some(title) = obj.get("title").and_then(Value::as_str) {
        let number = obj.get("number").and_then(Value::as_u64);
        let state = obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let author = obj
            .get("user")
            .and_then(|user| user.get("login"))
            .and_then(Value::as_str);
        match number {
            Some(num) => append_fmt(&mut out, format_args!("# #{num}: {title}\n")),
            None => append_fmt(&mut out, format_args!("# {title}\n")),
        }
        append_fmt(&mut out, format_args!("\n- **State:** {state}"));
        if let Some(login) = author {
            append_fmt(&mut out, format_args!("\n- **Author:** @{login}"));
        }
        if let Some(labels) = obj.get("labels").and_then(Value::as_array) {
            let names: Vec<&str> = labels
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str))
                .collect();
            if !names.is_empty() {
                append_fmt(
                    &mut out,
                    format_args!("\n- **Labels:** {}", names.join(", ")),
                );
            }
        }
        if let Some(body_md) = obj.get("body").and_then(Value::as_str) {
            let trimmed = body_md.trim();
            if !trimmed.is_empty() {
                append_fmt(&mut out, format_args!("\n\n{trimmed}"));
            }
        }
        return Some(out);
    }

    if let Some(full_name) = obj.get("full_name").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("# {full_name}\n"));
        if let Some(desc) = obj.get("description").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("\n{desc}\n"));
        }
        if let Some(stars) = obj.get("stargazers_count").and_then(Value::as_u64) {
            append_fmt(&mut out, format_args!("\n- **Stars:** {stars}"));
        }
        if let Some(forks) = obj.get("forks_count").and_then(Value::as_u64) {
            append_fmt(&mut out, format_args!("\n- **Forks:** {forks}"));
        }
        if let Some(lang) = obj.get("language").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("\n- **Language:** {lang}"));
        }
        if let Some(branch) = obj.get("default_branch").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("\n- **Default branch:** `{branch}`"));
        }
        if let Some(license) = obj
            .get("license")
            .and_then(|lic| lic.get("spdx_id"))
            .and_then(Value::as_str)
        {
            append_fmt(&mut out, format_args!("\n- **License:** {license}"));
        }
        return Some(out);
    }

    None
}

pub(super) fn render_gitlab_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let obj = value.as_object()?;
    let title = obj.get("title").and_then(Value::as_str)?;
    let iid = obj.get("iid").and_then(Value::as_u64);
    let state = obj
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let mut out = String::new();
    match iid {
        Some(num) => append_fmt(&mut out, format_args!("# !{num}: {title}\n")),
        None => append_fmt(&mut out, format_args!("# {title}\n")),
    }
    append_fmt(&mut out, format_args!("\n- **State:** {state}\n"));
    if let Some(author) = obj
        .get("author")
        .and_then(|author| author.get("username"))
        .and_then(Value::as_str)
    {
        append_fmt(&mut out, format_args!("- **Author:** @{author}\n"));
    }
    if let Some(desc) = obj.get("description").and_then(Value::as_str) {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            append_fmt(&mut out, format_args!("\n{trimmed}"));
        }
    }
    Some(out)
}

pub(super) fn render_arxiv_atom(xml: &str) -> Option<String> {
    let entry = extract_xml_tag(xml, "entry")?;
    let title = normalize_xml_text(&extract_xml_tag(&entry, "title")?);
    let summary = extract_xml_tag(&entry, "summary").map(|text| normalize_xml_text(&text));
    let published = extract_xml_tag(&entry, "published").map(|text| text.trim().to_owned());
    let authors = extract_all_xml_tags(&entry, "name")
        .into_iter()
        .map(|name| normalize_xml_text(&name))
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();

    let mut out = format!("# {title}\n");
    if !authors.is_empty() {
        append_fmt(
            &mut out,
            format_args!("\n- **Authors:** {}\n", authors.join(", ")),
        );
    }
    if let Some(pub_date) = published {
        append_fmt(&mut out, format_args!("- **Published:** {pub_date}\n"));
    }
    if let Some(abstract_text) = summary {
        append_fmt(&mut out, format_args!("\n## Abstract\n\n{abstract_text}"));
    }
    Some(out)
}

pub(super) fn render_crates_io_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let crate_obj = value.get("crate").and_then(Value::as_object);
    let version_obj = value.get("version").and_then(Value::as_object);

    let mut out = String::new();
    if let Some(krate) = crate_obj {
        let name = krate.get("name").and_then(Value::as_str)?;
        let version = krate
            .get("max_stable_version")
            .or_else(|| krate.get("max_version"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        append_fmt(&mut out, format_args!("# Crate `{name}` ({version})\n"));
        if let Some(desc) = krate.get("description").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("\n{}\n", desc.trim()));
        }
        if let Some(downloads) = krate.get("downloads").and_then(Value::as_u64) {
            append_fmt(&mut out, format_args!("\n- **Downloads:** {downloads}\n"));
        }
        if let Some(repo) = krate.get("repository").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("- **Repository:** {repo}\n"));
        }
        if let Some(docs) = krate.get("documentation").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("- **Documentation:** {docs}\n"));
        }
        return Some(out);
    }

    if let Some(ver) = version_obj {
        let name = ver.get("crate").and_then(Value::as_str)?;
        let num = ver.get("num").and_then(Value::as_str).unwrap_or("unknown");
        append_fmt(&mut out, format_args!("# Crate `{name}` {num}\n"));
        if let Some(license) = ver.get("license").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("\n- **License:** {license}\n"));
        }
        if let Some(msrv) = ver.get("rust_version").and_then(Value::as_str) {
            append_fmt(&mut out, format_args!("- **MSRV:** {msrv}\n"));
        }
        return Some(out);
    }

    None
}

pub(super) fn render_npm_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let obj = value.as_object()?;
    let name = obj.get("name").and_then(Value::as_str)?;
    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("dist-tags")
                .and_then(|tags| tags.get("latest"))
                .and_then(Value::as_str)
        })
        .unwrap_or("unknown");

    let mut out = format!("# npm `{name}` ({version})\n");
    if let Some(desc) = obj.get("description").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("\n{}\n", desc.trim()));
    }
    if let Some(license) = obj.get("license").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("\n- **License:** {license}\n"));
    }
    if let Some(homepage) = obj.get("homepage").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("- **Homepage:** {homepage}\n"));
    }
    if let Some(readme) = obj.get("readme").and_then(Value::as_str) {
        let trimmed = readme.trim();
        if !trimmed.is_empty() {
            append_fmt(&mut out, format_args!("\n## README\n\n{trimmed}"));
        }
    }
    Some(out)
}

pub(super) fn render_pypi_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let info = value.get("info").and_then(Value::as_object)?;
    let name = info.get("name").and_then(Value::as_str)?;
    let version = info
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    let mut out = format!("# PyPI `{name}` ({version})\n");
    if let Some(summary) = info.get("summary").and_then(Value::as_str) {
        let trimmed = summary.trim();
        if !trimmed.is_empty() {
            append_fmt(&mut out, format_args!("\n{trimmed}\n"));
        }
    }
    if let Some(requires_py) = info.get("requires_python").and_then(Value::as_str) {
        append_fmt(
            &mut out,
            format_args!("\n- **Requires Python:** `{requires_py}`\n"),
        );
    }
    if let Some(license) = info.get("license").and_then(Value::as_str) {
        let trimmed = license.trim();
        if !trimmed.is_empty() {
            append_fmt(&mut out, format_args!("- **License:** {trimmed}\n"));
        }
    }
    if let Some(desc) = info.get("description").and_then(Value::as_str) {
        let trimmed = desc.trim();
        if !trimmed.is_empty() {
            append_fmt(&mut out, format_args!("\n## Description\n\n{trimmed}"));
        }
    }
    Some(out)
}

pub(super) fn render_stackoverflow_json(body: &str, base_url: &Url) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let item = value
        .get("items")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(Value::as_object)?;
    let title = decode_html_entities(item.get("title").and_then(Value::as_str)?);
    let score = item.get("score").and_then(Value::as_i64).unwrap_or(0);
    let tags: Vec<&str> = item
        .get("tags")
        .and_then(Value::as_array)
        .map_or_default(|arr| arr.iter().filter_map(Value::as_str).collect());

    let mut out = format!("# {title}\n\n- **Score:** {score}\n");
    if !tags.is_empty() {
        append_fmt(&mut out, format_args!("- **Tags:** {}\n", tags.join(", ")));
    }
    if let Some(body_html) = item.get("body").and_then(Value::as_str) {
        let converted = html_to_markdown(
            body_html,
            &HtmlToMarkdownOptions {
                base_url: Some(base_url.clone()),
                mode: HtmlConversionMode::Full,
                ..HtmlToMarkdownOptions::default()
            },
        );
        append_fmt(&mut out, format_args!("\n{}", converted.markdown));
    }
    Some(out)
}

pub(super) fn render_wikipedia_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let obj = value.as_object()?;
    let title = obj.get("title").and_then(Value::as_str)?;
    let mut out = format!("# {title}\n");
    if let Some(desc) = obj.get("description").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("\n*{desc}*\n"));
    }
    if let Some(extract) = obj.get("extract").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("\n{extract}"));
    }
    Some(out)
}

pub(super) fn render_nvd_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let cve = value
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|entry| entry.get("cve"))
        .and_then(Value::as_object)?;
    let cve_id = cve.get("id").and_then(Value::as_str)?;

    let mut out = format!("# {cve_id}\n");
    if let Some(status) = cve.get("vulnStatus").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("\n- **Status:** {status}\n"));
    }
    if let Some(published) = cve.get("published").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("- **Published:** {published}\n"));
    }
    if let Some(cvss) = extract_nvd_cvss(cve) {
        append_fmt(&mut out, format_args!("- **CVSS:** {cvss}\n"));
    }
    if let Some(descs) = cve.get("descriptions").and_then(Value::as_array) {
        let english = descs
            .iter()
            .find(|desc| desc.get("lang").and_then(Value::as_str) == Some("en"))
            .or_else(|| descs.first())
            .and_then(|desc| desc.get("value").and_then(Value::as_str));
        if let Some(text) = english {
            append_fmt(&mut out, format_args!("\n## Description\n\n{text}"));
        }
    }
    Some(out)
}

fn extract_nvd_cvss(cve: &serde_json::Map<String, Value>) -> Option<String> {
    let metrics = cve.get("metrics")?.as_object()?;
    for key in [
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV40",
        "cvssMetricV2",
    ] {
        if let Some(first) = metrics
            .get(key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            let data = first.get("cvssData")?;
            let score = data.get("baseScore").and_then(Value::as_f64)?;
            let severity = data
                .get("baseSeverity")
                .or_else(|| first.get("baseSeverity"))
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            let vector = data
                .get("vectorString")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Some(format!("{score:.1} ({severity}) `{vector}`"));
        }
    }
    None
}

pub(super) fn render_osv_json(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let obj = value.as_object()?;
    let vuln_id = obj.get("id").and_then(Value::as_str)?;
    let mut out = format!("# {vuln_id}\n");

    if let Some(aliases) = obj.get("aliases").and_then(Value::as_array) {
        let list: Vec<&str> = aliases.iter().filter_map(Value::as_str).collect();
        if !list.is_empty() {
            append_fmt(
                &mut out,
                format_args!("\n- **Aliases:** {}\n", list.join(", ")),
            );
        }
    }
    if let Some(summary) = obj.get("summary").and_then(Value::as_str) {
        append_fmt(&mut out, format_args!("\n{summary}\n"));
    }
    if let Some(details) = obj.get("details").and_then(Value::as_str) {
        let trimmed = details.trim();
        if !trimmed.is_empty() {
            append_fmt(&mut out, format_args!("\n## Details\n\n{trimmed}"));
        }
    }
    Some(out)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start_idx = xml.find(&open)?;
    let after_open = xml.get(start_idx.saturating_add(open.len())..)?;
    let gt_rel = after_open.find('>')?;
    let content_start = after_open.get(gt_rel.saturating_add(1)..)?;
    let close_idx = content_start.find(&close)?;
    content_start.get(..close_idx).map(str::to_owned)
}

fn extract_all_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start_idx) = rest.find(&open) {
        let after_open = rest
            .get(start_idx.saturating_add(open.len())..)
            .unwrap_or_default();
        let Some(end_idx) = after_open.find(&close) else {
            break;
        };
        if let Some(val) = after_open.get(..end_idx) {
            out.push(val.to_owned());
        }
        rest = after_open
            .get(end_idx.saturating_add(close.len())..)
            .unwrap_or_default();
    }
    out
}

fn normalize_xml_text(raw: &str) -> String {
    let decoded = decode_html_entities(raw);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}
