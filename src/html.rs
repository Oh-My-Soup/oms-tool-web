//! Pure-Rust HTML-to-Markdown readability converter (`P0-17`, zero `unsafe`).
//!
//! Features:
//! - Strips `<script>`, `<style>`, `<nav>`, `<noscript>`, `<template>`, `<iframe>`, `<svg>`,
//!   `<form>`, and (in readability mode) page chrome (`<header>`, `<footer>`, `<aside>`).
//! - Decodes HTML named, decimal, and hexadecimal entities cleanly.
//! - Preserves headings (`h1`..`h6`), paragraphs, inline emphasis/strong/code/strike,
//!   links (resolved relative to base URL with `javascript:`/`data:`/`vbscript:` stripped),
//!   images, fenced code blocks (preserving exact whitespace and language hint),
//!   ordered/unordered nested lists, blockquotes, horizontal rules, definition lists, and
//!   GitHub-Flavored Markdown pipe tables.
//! - Strictly bounded DOM depth, node count, and output bytes (`CS-37`).

mod dom;
mod entities;

use url::Url;

use self::dom::{Element, MAX_DOM_DEPTH, Node, parse_html};
pub use self::entities::decode_html_entities;

/// Default maximum Markdown output bytes generated from HTML (`CS-37`).
pub const DEFAULT_MAX_MARKDOWN_BYTES: usize = 512 * 1024;

/// Content extraction strategy for [`html_to_markdown`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HtmlConversionMode {
    /// Prefer `<main>` / `<article>` content when substantive, stripping navigation and chrome.
    #[default]
    Readability,
    /// Render the whole `<body>` while still stripping `<script>`, `<style>`, `<nav>`, `<noscript>`.
    Full,
}

/// Configuration options for [`html_to_markdown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlToMarkdownOptions {
    /// Optional page URL used to resolve relative links and image sources.
    pub base_url: Option<Url>,
    /// Readability extraction vs. full-body conversion.
    pub mode: HtmlConversionMode,
    /// Hard output size cap in bytes (`CS-37`).
    pub max_output_bytes: usize,
}

impl Default for HtmlToMarkdownOptions {
    fn default() -> Self {
        Self {
            base_url: None,
            mode: HtmlConversionMode::Readability,
            max_output_bytes: DEFAULT_MAX_MARKDOWN_BYTES,
        }
    }
}

/// Converted HTML document with extracted `<title>` and clean Markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedHtml {
    /// Extracted `<title>` text, if present and non-empty.
    pub title: Option<String>,
    /// Converted Markdown text.
    pub markdown: String,
    /// `true` when output hit `max_output_bytes`.
    pub truncated: bool,
}

/// Convert raw HTML into clean, readable Markdown.
pub fn html_to_markdown(html: &str, options: &HtmlToMarkdownOptions) -> ConvertedHtml {
    let nodes = parse_html(html);
    let title = extract_title(&nodes);

    let root_nodes = select_content_root(&nodes, options.mode);

    let mut ctx = RenderContext {
        base_url: options.base_url.as_ref(),
        mode: options.mode,
        max_bytes: options.max_output_bytes.max(1),
        output: String::new(),
        truncated: false,
        in_pre: false,
        list_stack: Vec::new(),
        blockquote_depth: 0,
    };

    ctx.render_nodes(root_nodes, 0);

    let normalized = normalize_markdown(&ctx.output);
    ConvertedHtml {
        title,
        markdown: normalized,
        truncated: ctx.truncated,
    }
}

/// Heuristic check for whether a body looks like HTML even when Content-Type is ambiguous.
pub fn looks_like_html(text: &str) -> bool {
    let sample = text.trim_start();
    let lower_prefix = sample
        .get(..sample.len().min(512))
        .unwrap_or(sample)
        .to_ascii_lowercase();
    lower_prefix.starts_with("<!doctype html")
        || lower_prefix.starts_with("<html")
        || lower_prefix.starts_with("<head")
        || lower_prefix.starts_with("<body")
        || lower_prefix.starts_with("<main")
        || lower_prefix.starts_with("<article")
        || (lower_prefix.contains("<html") && lower_prefix.contains("<body"))
}

fn extract_title(nodes: &[Node]) -> Option<String> {
    find_element(nodes, "title", 0).and_then(|elem| {
        let text = collapse_inline_whitespace(&collect_plain_text(&elem.children, 0));
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn select_content_root(nodes: &[Node], mode: HtmlConversionMode) -> &[Node] {
    if mode == HtmlConversionMode::Readability {
        // Prefer rustdoc `#main-content` / `<main>` / `<article>` when substantive.
        if let Some(main_elem) = find_element_by_id(nodes, "main-content", 0)
            .or_else(|| find_element(nodes, "main", 0))
            .or_else(|| find_element(nodes, "article", 0))
        {
            let plain = collect_plain_text(&main_elem.children, 0);
            if plain.trim().len() >= 20 {
                return &main_elem.children;
            }
        }
    }

    if let Some(body) = find_element(nodes, "body", 0) {
        return &body.children;
    }

    nodes
}

fn find_element<'a>(nodes: &'a [Node], tag: &str, depth: usize) -> Option<&'a Element> {
    if depth >= MAX_DOM_DEPTH {
        return None;
    }
    for node in nodes {
        if let Node::Element(elem) = node {
            if elem.tag == tag {
                return Some(elem);
            }
            if let Some(found) = find_element(&elem.children, tag, depth.saturating_add(1)) {
                return Some(found);
            }
        }
    }
    None
}

fn find_element_by_id<'a>(nodes: &'a [Node], target_id: &str, depth: usize) -> Option<&'a Element> {
    if depth >= MAX_DOM_DEPTH {
        return None;
    }
    for node in nodes {
        if let Node::Element(elem) = node {
            if elem
                .attr("id")
                .is_some_and(|val| val.eq_ignore_ascii_case(target_id))
            {
                return Some(elem);
            }
            if let Some(found) =
                find_element_by_id(&elem.children, target_id, depth.saturating_add(1))
            {
                return Some(found);
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
enum ListKind {
    Unordered,
    Ordered(usize),
}

struct RenderContext<'a> {
    base_url: Option<&'a Url>,
    mode: HtmlConversionMode,
    max_bytes: usize,
    output: String,
    truncated: bool,
    in_pre: bool,
    list_stack: Vec<ListKind>,
    blockquote_depth: usize,
}

impl RenderContext<'_> {
    fn push_str(&mut self, text: &str) {
        if self.truncated || text.is_empty() {
            return;
        }
        let remaining = self.max_bytes.saturating_sub(self.output.len());
        if text.len() <= remaining {
            self.output.push_str(text);
        } else {
            let mut cut = remaining;
            while cut > 0 && !text.is_char_boundary(cut) {
                cut = cut.saturating_sub(1);
            }
            if let Some(head) = text.get(..cut) {
                self.output.push_str(head);
            }
            self.truncated = true;
        }
    }

    fn ensure_blank_line(&mut self) {
        if self.output.is_empty() {
            return;
        }
        if self.output.ends_with("\n\n") {
            return;
        }
        if self.output.ends_with('\n') {
            self.push_str("\n");
        } else {
            self.push_str("\n\n");
        }
    }

    fn ensure_newline(&mut self) {
        if !self.output.is_empty() && !self.output.ends_with('\n') {
            self.push_str("\n");
        }
    }

    fn render_nodes<'node>(&mut self, nodes: impl IntoIterator<Item = &'node Node>, depth: usize) {
        if depth > MAX_DOM_DEPTH || self.truncated {
            return;
        }
        for node in nodes {
            if self.truncated {
                break;
            }
            match node {
                Node::Text(text) => self.render_text(text),
                Node::Element(elem) => self.render_element(elem, depth.saturating_add(1)),
            }
        }
    }

    fn render_text(&mut self, text: &str) {
        if self.in_pre {
            self.push_str(text);
            return;
        }
        let collapsed = collapse_inline_whitespace(text);
        if collapsed.is_empty() {
            return;
        }
        // Avoid leading space right after a newline or another space.
        let trimmed = if self.output.is_empty()
            || self.output.ends_with('\n')
            || self.output.ends_with(' ')
        {
            collapsed.trim_start()
        } else {
            collapsed.as_str()
        };
        if !trimmed.is_empty() {
            self.push_str(trimmed);
        }
    }

    fn render_element(&mut self, elem: &Element, depth: usize) {
        let tag = elem.tag.as_str();

        // Always strip non-content / hidden / navigation elements.
        if is_always_stripped(tag)
            || elem.attr("hidden").is_some()
            || elem
                .attr("aria-hidden")
                .is_some_and(|val| val.eq_ignore_ascii_case("true"))
        {
            return;
        }

        // In readability mode, also strip page chrome containers when not inside main/article.
        if self.mode == HtmlConversionMode::Readability && is_readability_chrome(tag) {
            return;
        }

        match tag {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                let level = heading_level(tag);
                let inner = self.render_inline_string(&elem.children, depth);
                let text = inner.trim();
                if !text.is_empty() {
                    self.ensure_blank_line();
                    self.push_str(&"#".repeat(level));
                    self.push_str(" ");
                    self.push_str(text);
                    self.ensure_blank_line();
                }
            }
            "p" => {
                let inner = self.render_inline_string(&elem.children, depth);
                let text = inner.trim();
                if !text.is_empty() {
                    self.ensure_blank_line();
                    self.push_str(text);
                    self.ensure_blank_line();
                }
            }
            "br" => {
                self.push_str("\n");
            }
            "hr" => {
                self.ensure_blank_line();
                self.push_str("---");
                self.ensure_blank_line();
            }
            "pre" => {
                self.render_pre(elem, depth);
            }
            "code" => {
                if self.in_pre {
                    self.render_nodes(&elem.children, depth);
                } else {
                    let raw = collect_plain_text(&elem.children, depth);
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        let fence = inline_code_fence(trimmed);
                        self.push_str(&fence);
                        if trimmed.starts_with('`') || trimmed.ends_with('`') {
                            self.push_str(" ");
                            self.push_str(trimmed);
                            self.push_str(" ");
                        } else {
                            self.push_str(trimmed);
                        }
                        self.push_str(&fence);
                    }
                }
            }
            "strong" | "b" => {
                self.render_inline_wrapper(&elem.children, "**", depth);
            }
            "em" | "i" => {
                self.render_inline_wrapper(&elem.children, "*", depth);
            }
            "del" | "s" | "strike" => {
                self.render_inline_wrapper(&elem.children, "~~", depth);
            }
            "a" => {
                self.render_link(elem, depth);
            }
            "img" => {
                self.render_image(elem);
            }
            "blockquote" => {
                self.render_blockquote(elem, depth);
            }
            "ul" => {
                self.ensure_blank_line();
                self.list_stack.push(ListKind::Unordered);
                self.render_nodes(&elem.children, depth);
                self.list_stack.pop();
                self.ensure_blank_line();
            }
            "ol" => {
                self.ensure_blank_line();
                let start = elem
                    .attr("start")
                    .and_then(|val| val.trim().parse::<usize>().ok())
                    .filter(|&num| num >= 1)
                    .unwrap_or(1);
                self.list_stack.push(ListKind::Ordered(start));
                self.render_nodes(&elem.children, depth);
                self.list_stack.pop();
                self.ensure_blank_line();
            }
            "li" => {
                self.render_list_item(elem, depth);
            }
            "table" => {
                self.render_table(elem, depth);
            }
            "dl" => {
                self.ensure_blank_line();
                self.render_nodes(&elem.children, depth);
                self.ensure_blank_line();
            }
            "dt" => {
                let inner = self.render_inline_string(&elem.children, depth);
                let text = inner.trim();
                if !text.is_empty() {
                    self.ensure_newline();
                    self.push_str("**");
                    self.push_str(text);
                    self.push_str("**\n");
                }
            }
            "dd" => {
                let inner = self.render_inline_string(&elem.children, depth);
                let text = inner.trim();
                if !text.is_empty() {
                    self.ensure_newline();
                    self.push_str(": ");
                    self.push_str(text);
                    self.push_str("\n");
                }
            }
            "div" | "section" | "article" | "main" | "figure" | "figcaption" | "details"
            | "summary" => {
                self.ensure_newline();
                self.render_nodes(&elem.children, depth);
                self.ensure_newline();
            }
            _ => {
                self.render_nodes(&elem.children, depth);
            }
        }
    }

    fn render_inline_wrapper(&mut self, children: &[Node], marker: &str, depth: usize) {
        let inner = self.render_inline_string(children, depth);
        let text = inner.trim();
        if !text.is_empty() {
            self.push_str(marker);
            self.push_str(text);
            self.push_str(marker);
        }
    }

    fn render_inline_string<'node>(
        &self,
        children: impl IntoIterator<Item = &'node Node>,
        depth: usize,
    ) -> String {
        let mut sub = RenderContext {
            base_url: self.base_url,
            mode: self.mode,
            max_bytes: self.max_bytes.saturating_sub(self.output.len()).max(1),
            output: String::new(),
            truncated: false,
            in_pre: self.in_pre,
            list_stack: Vec::new(),
            blockquote_depth: 0,
        };
        sub.render_nodes(children, depth);
        sub.output
    }

    fn render_link(&mut self, elem: &Element, depth: usize) {
        let label = self.render_inline_string(&elem.children, depth);
        let label_trimmed = label.trim();
        let resolved_href = elem
            .attr("href")
            .and_then(|href| resolve_safe_href(href, self.base_url));

        match (label_trimmed.is_empty(), resolved_href) {
            (false, Some(href)) => {
                if label_trimmed == href {
                    self.push_str(&href);
                } else {
                    self.push_str("[");
                    self.push_str(label_trimmed);
                    self.push_str("](");
                    self.push_str(&href);
                    self.push_str(")");
                }
            }
            (false, None) => {
                self.push_str(label_trimmed);
            }
            (true, Some(href)) => {
                self.push_str(&href);
            }
            (true, None) => {}
        }
    }

    fn render_image(&mut self, elem: &Element) {
        let alt = elem.attr("alt").map_or_default(str::trim);
        if alt.is_empty() {
            return;
        }
        let resolved_src = elem
            .attr("src")
            .and_then(|src| resolve_safe_href(src, self.base_url));
        if let Some(src) = resolved_src {
            self.push_str("![");
            self.push_str(alt);
            self.push_str("](");
            self.push_str(&src);
            self.push_str(")");
        }
    }

    fn render_pre(&mut self, elem: &Element, depth: usize) {
        let lang = detect_code_language(elem);
        let raw_code = collect_plain_text(&elem.children, depth);
        let code = raw_code.trim_matches('\n');
        if code.trim().is_empty() {
            return;
        }
        let fence = fenced_code_delimiter(code);
        self.ensure_blank_line();
        self.push_str(&fence);
        if let Some(language) = lang {
            self.push_str(&language);
        }
        self.push_str("\n");
        self.push_str(code);
        self.push_str("\n");
        self.push_str(&fence);
        self.ensure_blank_line();
    }

    fn render_blockquote(&mut self, elem: &Element, depth: usize) {
        let mut sub = RenderContext {
            base_url: self.base_url,
            mode: self.mode,
            max_bytes: self.max_bytes.saturating_sub(self.output.len()).max(1),
            output: String::new(),
            truncated: false,
            in_pre: false,
            list_stack: Vec::new(),
            blockquote_depth: self.blockquote_depth.saturating_add(1),
        };
        sub.render_nodes(&elem.children, depth);
        let body = normalize_markdown(&sub.output);
        if body.is_empty() {
            return;
        }
        self.ensure_blank_line();
        for line in body.lines() {
            if line.trim().is_empty() {
                self.push_str(">\n");
            } else {
                self.push_str("> ");
                self.push_str(line);
                self.push_str("\n");
            }
        }
        self.ensure_blank_line();
    }

    fn render_list_item(&mut self, elem: &Element, depth: usize) {
        let indent_level = self.list_stack.len().saturating_sub(1);
        let indent = "  ".repeat(indent_level);
        let bullet = match self.list_stack.last_mut() {
            Some(ListKind::Ordered(counter)) => {
                let num = *counter;
                *counter = counter.saturating_add(1);
                format!("{num}. ")
            }
            _ => "- ".to_owned(),
        };

        // Separate nested lists so they render cleanly underneath this item.
        let mut inline_nodes: Vec<&Node> = Vec::new();
        let mut nested_lists: Vec<&Element> = Vec::new();
        for child in &elem.children {
            match child {
                Node::Element(child_elem) if matches!(child_elem.tag.as_str(), "ul" | "ol") => {
                    nested_lists.push(child_elem);
                }
                other => inline_nodes.push(other),
            }
        }

        let item_text = self.render_inline_string(inline_nodes, depth);
        let collapsed = item_text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ");

        if !collapsed.is_empty() {
            self.ensure_newline();
            self.push_str(&indent);
            self.push_str(&bullet);
            self.push_str(&collapsed);
            self.push_str("\n");
        }

        for nested in nested_lists {
            self.render_element(nested, depth.saturating_add(1));
        }
    }

    fn render_table(&mut self, table: &Element, depth: usize) {
        if self.truncated {
            return;
        }
        let mut rows: Vec<(bool, Vec<String>)> = Vec::new();
        collect_table_rows(&table.children, self, &mut rows, false, depth);

        if rows.is_empty() {
            return;
        }

        let col_count = rows.iter().map(|(_, cells)| cells.len()).max().unwrap_or(0);
        if col_count == 0 {
            return;
        }

        self.ensure_blank_line();

        let mut iter = rows.into_iter();
        if let Some((first_is_header, first_cells)) = iter.next() {
            // If the first row wasn't explicitly a header row, we still promoted it as GFM header.
            let _ = first_is_header;
            self.push_table_row(&first_cells, col_count);
            if self.truncated {
                return;
            }
            self.push_table_separator(col_count);
            if self.truncated {
                return;
            }
        }

        for (_, row_cells) in iter {
            if self.truncated {
                break;
            }
            self.push_table_row(&row_cells, col_count);
        }
        self.ensure_blank_line();
    }

    fn push_table_row(&mut self, cells: &[String], col_count: usize) {
        self.push_str("| ");
        for col in 0..col_count {
            if self.truncated {
                return;
            }
            if col > 0 {
                self.push_str(" | ");
            }
            if let Some(cell) = cells.get(col) {
                self.push_str(cell);
            }
        }
        self.push_str(" |\n");
    }

    fn push_table_separator(&mut self, col_count: usize) {
        self.push_str("| ");
        for col in 0..col_count {
            if self.truncated {
                return;
            }
            if col > 0 {
                self.push_str(" | ");
            }
            self.push_str("---");
        }
        self.push_str(" |\n");
    }
}

fn collect_table_rows(
    nodes: &[Node],
    ctx: &RenderContext<'_>,
    rows: &mut Vec<(bool, Vec<String>)>,
    in_thead: bool,
    depth: usize,
) {
    if depth >= MAX_DOM_DEPTH {
        return;
    }
    for node in nodes {
        let Node::Element(elem) = node else {
            continue;
        };
        match elem.tag.as_str() {
            "thead" => {
                collect_table_rows(&elem.children, ctx, rows, true, depth.saturating_add(1));
            }
            "tbody" | "tfoot" => {
                collect_table_rows(&elem.children, ctx, rows, false, depth.saturating_add(1));
            }
            "tr" => {
                let mut cells = Vec::new();
                let mut all_th = true;
                for cell_node in &elem.children {
                    if let Node::Element(cell_elem) = cell_node {
                        if matches!(cell_elem.tag.as_str(), "th" | "td") {
                            if cell_elem.tag != "th" {
                                all_th = false;
                            }
                            let rendered = ctx
                                .render_inline_string(&cell_elem.children, depth.saturating_add(1));
                            let clean = collapse_inline_whitespace(&rendered)
                                .trim()
                                .replace('|', "\\|");
                            cells.push(clean);
                        }
                    }
                }
                if !cells.is_empty() {
                    rows.push((in_thead || all_th, cells));
                }
            }
            _ => {}
        }
    }
}

fn collect_plain_text(nodes: &[Node], depth: usize) -> String {
    if depth >= MAX_DOM_DEPTH {
        return String::new();
    }
    let mut out = String::new();
    for node in nodes {
        match node {
            Node::Text(text) => out.push_str(text),
            Node::Element(elem) => {
                if is_always_stripped(&elem.tag) {
                    continue;
                }
                if elem.tag == "br" {
                    out.push('\n');
                } else {
                    out.push_str(&collect_plain_text(&elem.children, depth.saturating_add(1)));
                }
            }
        }
    }
    out
}

fn detect_code_language(pre: &Element) -> Option<String> {
    if let Some(lang) = extract_lang_from_class(pre.attr("class")) {
        return Some(lang);
    }
    for child in &pre.children {
        if let Node::Element(elem) = child {
            if elem.tag == "code" {
                if let Some(lang) = extract_lang_from_class(elem.attr("class")) {
                    return Some(lang);
                }
            }
        }
    }
    None
}

fn extract_lang_from_class(class_attr: Option<&str>) -> Option<String> {
    let classes = class_attr?;
    for token in classes.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        let candidate = lower
            .strip_prefix("language-")
            .or_else(|| lower.strip_prefix("lang-"));
        if let Some(lang) = candidate {
            let cleaned: String = lang
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '+' | '#'))
                .take(32)
                .collect();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn inline_code_fence(text: &str) -> String {
    let max_run = max_backtick_run(text);
    "`".repeat(max_run.saturating_add(1))
}

fn fenced_code_delimiter(text: &str) -> String {
    let max_run = max_backtick_run(text);
    "`".repeat(max_run.saturating_add(1).max(3))
}

fn max_backtick_run(text: &str) -> usize {
    let mut best = 0usize;
    let mut current = 0usize;
    for byte in text.bytes() {
        if byte == b'`' {
            current = current.saturating_add(1);
            best = best.max(current);
        } else {
            current = 0;
        }
    }
    best
}

fn resolve_safe_href(raw_href: &str, base_url: Option<&Url>) -> Option<String> {
    let trimmed = raw_href.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
    {
        return None;
    }
    if let Some(base) = base_url {
        if let Ok(resolved) = base.join(trimmed) {
            if matches!(resolved.scheme(), "http" | "https") {
                return Some(resolved.to_string());
            }
            return None;
        }
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn heading_level(tag: &str) -> usize {
    match tag {
        "h1" => 1,
        "h2" => 2,
        "h3" => 3,
        "h4" => 4,
        "h5" => 5,
        _ => 6,
    }
}

fn is_always_stripped(tag: &str) -> bool {
    matches!(
        tag,
        "script"
            | "style"
            | "nav"
            | "noscript"
            | "template"
            | "iframe"
            | "svg"
            | "head"
            | "button"
            | "form"
            | "input"
            | "select"
            | "textarea"
    )
}

fn is_readability_chrome(tag: &str) -> bool {
    matches!(tag, "header" | "footer" | "aside")
}

fn collapse_inline_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn normalize_markdown(raw: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut blank_run = 0usize;
    let mut in_fence = false;

    let normalized_newlines = raw.replace("\r\n", "\n");
    for line in normalized_newlines.split('\n') {
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with("```") {
            in_fence = !in_fence;
        }
        if in_fence {
            blank_run = 0;
            lines.push(line.trim_end_matches('\r'));
            continue;
        }
        let cleaned = line.trim_end();
        if cleaned.is_empty() {
            blank_run = blank_run.saturating_add(1);
            if blank_run <= 1 && !lines.is_empty() {
                lines.push("");
            }
        } else {
            blank_run = 0;
            lines.push(cleaned);
        }
    }

    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_to_markdown_strips_script_style_nav_noscript_and_preserves_structure() {
        let html = r#"<!DOCTYPE html>
<html>
<head>
  <title>Rust &amp; OMS &mdash; Docs</title>
  <style>body { color: red; }</style>
  <script>alert("xss <tag>");</script>
</head>
<body>
  <nav><a href="/home">Home</a> <a href="/about">About</a></nav>
  <noscript>Enable JavaScript please</noscript>
  <main>
    <h1>Welcome to <code>oms-tool-web</code></h1>
    <p>Visit <a href="/docs/guide">the guide</a> &amp; ignore <a href="javascript:alert(1)">bad</a>.</p>
    <pre><code class="language-rust">fn main() {
    println!("hi &lt;world&gt;");
}</code></pre>
    <table>
      <thead><tr><th>Name</th><th>Value</th></tr></thead>
      <tbody><tr><td>Alpha</td><td>1 | 2</td></tr><tr><td>Beta</td><td>&#x2713;</td></tr></tbody>
    </table>
    <ul>
      <li>First <strong>bold</strong> item</li>
      <li>Second <em>italic</em> item</li>
    </ul>
  </main>
  <footer>Copyright 2026</footer>
</body>
</html>"#;

        let base = Url::parse("https://example.com/start").unwrap();
        let converted = html_to_markdown(
            html,
            &HtmlToMarkdownOptions {
                base_url: Some(base),
                mode: HtmlConversionMode::Readability,
                max_output_bytes: DEFAULT_MAX_MARKDOWN_BYTES,
            },
        );

        assert_eq!(converted.title.as_deref(), Some("Rust & OMS \u{2014} Docs"));
        assert!(!converted.markdown.contains("alert("));
        assert!(!converted.markdown.contains("color: red"));
        assert!(!converted.markdown.contains("Enable JavaScript"));
        assert!(!converted.markdown.contains("Home"));
        assert!(!converted.markdown.contains("Copyright 2026"));
        assert!(!converted.markdown.contains("javascript:"));

        assert!(converted.markdown.contains("# Welcome to `oms-tool-web`"));
        assert!(
            converted
                .markdown
                .contains("[the guide](https://example.com/docs/guide)")
        );
        assert!(
            converted
                .markdown
                .contains("```rust\nfn main() {\n    println!(\"hi <world>\");\n}\n```")
        );
        assert!(converted.markdown.contains("| Name | Value |"));
        assert!(converted.markdown.contains("| --- | --- |"));
        assert!(converted.markdown.contains("| Alpha | 1 \\| 2 |"));
        assert!(converted.markdown.contains("| Beta | \u{2713} |"));
        assert!(converted.markdown.contains("- First **bold** item"));
        assert!(converted.markdown.contains("- Second *italic* item"));
    }

    #[test]
    fn entity_decoder_handles_named_decimal_hex_and_invalid_gracefully() {
        assert_eq!(
            decode_html_entities(
                "a &amp; b &lt; c &gt; &quot;d&quot; &#39;e&#39; &#x41; &unknown;"
            ),
            "a & b < c > \"d\" 'e' A &unknown;"
        );
        assert_eq!(decode_html_entities("&#0; &#xD800;"), "&#0; &#xD800;");
    }

    #[test]
    fn deeply_nested_html_remains_bounded_without_stack_overflow() {
        let open = "<div>".repeat(500);
        let close = "</div>".repeat(500);
        let html = format!("{open}<p>Deep text</p>{close}");
        let converted = html_to_markdown(&html, &HtmlToMarkdownOptions::default());
        assert!(converted.markdown.contains("Deep text"));
    }
}
