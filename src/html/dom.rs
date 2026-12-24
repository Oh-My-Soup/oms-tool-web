//! Bounded pure-Rust HTML tokenizer and mini-DOM builder (`CS-37`, zero `unsafe`).

use super::entities::decode_html_entities;

/// Hard maximum DOM nesting depth preventing stack overflow on malicious HTML (`CS-37`).
pub(super) const MAX_DOM_DEPTH: usize = 96;

/// Hard maximum DOM nodes constructed per document (`CS-37`).
pub(super) const MAX_DOM_NODES: usize = 32_768;

/// Hard maximum attributes stored per element (`CS-37`).
const MAX_ATTRS_PER_TAG: usize = 32;

/// Hard maximum byte span scanned while parsing a single opening tag (`CS-37`).
const MAX_OPENING_TAG_BYTES: usize = 16 * 1024;

/// Hard maximum cumulative bytes scanned across failed opening-tag parses per document (`CS-37`).
const MAX_FAILED_TAG_SCAN_BYTES: usize = 64 * 1024;

/// Hard maximum tokenizer iterations per document (`CS-37`).
const MAX_PARSE_STEPS: usize = MAX_DOM_NODES * 4;

/// Mini-DOM node produced by [`parse_html`].
#[derive(Debug, Clone)]
pub(super) enum Node {
    Element(Element),
    Text(String),
}

/// HTML element node with lowercased tag name, decoded attributes, and children.
#[derive(Debug, Clone)]
pub(super) struct Element {
    pub(super) tag: String,
    pub(super) attrs: Vec<(String, String)>,
    pub(super) children: Vec<Node>,
}

impl Element {
    pub(super) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Parse HTML text into a bounded mini-DOM forest.
pub(super) fn parse_html(input: &str) -> Vec<Node> {
    let mut root_children: Vec<Node> = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut node_count: usize = 0;

    let bytes = input.as_bytes();
    let mut pos: usize = 0;
    let mut steps: usize = 0;
    let mut failed_tag_scan_budget: usize = MAX_FAILED_TAG_SCAN_BYTES;

    while pos < bytes.len() && node_count < MAX_DOM_NODES && steps < MAX_PARSE_STEPS {
        steps = steps.saturating_add(1);
        let rest = input.get(pos..).unwrap_or_default();
        let Some(lt_rel) = rest.find('<') else {
            push_text(&mut stack, &mut root_children, rest, &mut node_count);
            break;
        };

        if lt_rel > 0 {
            if let Some(text_chunk) = rest.get(..lt_rel) {
                push_text(&mut stack, &mut root_children, text_chunk, &mut node_count);
            }
            pos = pos.saturating_add(lt_rel);
        }

        let tag_rest = input.get(pos..).unwrap_or_default();

        // HTML comment `<!-- ... -->`
        if let Some(after_comment_start) = tag_rest.strip_prefix("<!--") {
            let advance = after_comment_start
                .find("-->")
                .map_or(tag_rest.len(), |end| {
                    4usize.saturating_add(end).saturating_add(3)
                });
            pos = pos.saturating_add(advance);
            continue;
        }

        // CDATA `<![CDATA[ ... ]]>`
        if let Some(after_cdata) = tag_rest.strip_prefix("<![CDATA[") {
            if let Some(end_idx) = after_cdata.find("]]>") {
                if let Some(content) = after_cdata.get(..end_idx) {
                    push_text_raw(&mut stack, &mut root_children, content, &mut node_count);
                }
                pos = pos
                    .saturating_add(9)
                    .saturating_add(end_idx)
                    .saturating_add(3);
            } else {
                pos = bytes.len();
            }
            continue;
        }

        // DOCTYPE or processing instruction `<!...>` / `<?...>`
        if tag_rest.starts_with("<!") || tag_rest.starts_with("<?") {
            let advance = tag_rest
                .find('>')
                .map_or(tag_rest.len(), |end| end.saturating_add(1));
            pos = pos.saturating_add(advance);
            continue;
        }

        // Closing tag `</tag>`
        if let Some(after_slash) = tag_rest.strip_prefix("</") {
            let Some(gt_idx) = after_slash.find('>') else {
                break;
            };
            let closing_name = after_slash
                .get(..gt_idx)
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            close_matching_tag(&mut stack, &mut root_children, &closing_name);
            pos = pos
                .saturating_add(2)
                .saturating_add(gt_idx)
                .saturating_add(1);
            continue;
        }

        // Opening tag `<tag attr="val" ...>`
        let Some(ParsedOpeningTag {
            tag_name,
            attrs,
            self_closing,
            consumed,
        }) = parse_opening_tag(tag_rest, &mut failed_tag_scan_budget)
        else {
            // Bare `<` that is not a valid tag: treat as literal text.
            push_text_raw(&mut stack, &mut root_children, "<", &mut node_count);
            pos = pos.saturating_add(1);
            continue;
        };
        pos = pos.saturating_add(consumed);

        // Raw-text elements (`<script>`, `<style>`, `<noscript>`, `<template>`) are skipped
        // cleanly until their closing tag so JS/CSS never leaks into Markdown or confuses parsing.
        if is_raw_ignored_tag(&tag_name) {
            node_count = node_count.saturating_add(1);
            if !self_closing {
                pos = skip_until_closing_tag(input, pos, &tag_name);
            }
            continue;
        }

        if is_auto_close_sibling(&tag_name) {
            auto_close_prior_sibling(&mut stack, &mut root_children, &tag_name);
        }

        let element = Element {
            tag: tag_name.clone(),
            attrs,
            children: Vec::new(),
        };
        node_count = node_count.saturating_add(1);

        if self_closing || is_void_tag(&tag_name) {
            attach_node(&mut stack, &mut root_children, Node::Element(element));
        } else if stack.len() < MAX_DOM_DEPTH.saturating_sub(1) {
            stack.push(element);
        }
        // Beyond MAX_DOM_DEPTH, extra wrapper tags are flattened so inner text stays readable
        // without unbounded recursion.
    }

    // Unwind any unclosed elements back to the root forest.
    while let Some(element) = stack.pop() {
        attach_node(&mut stack, &mut root_children, Node::Element(element));
    }

    root_children
}

fn push_text(stack: &mut [Element], root: &mut Vec<Node>, raw: &str, node_count: &mut usize) {
    if raw.is_empty() || *node_count >= MAX_DOM_NODES {
        return;
    }
    let decoded = decode_html_entities(raw);
    push_text_raw(stack, root, &decoded, node_count);
}

fn push_text_raw(stack: &mut [Element], root: &mut Vec<Node>, text: &str, node_count: &mut usize) {
    if text.is_empty() || *node_count >= MAX_DOM_NODES {
        return;
    }
    let target = stack.last_mut().map_or(root, |parent| &mut parent.children);
    if let Some(Node::Text(existing)) = target.last_mut() {
        existing.push_str(text);
    } else {
        target.push(Node::Text(text.to_owned()));
        *node_count = node_count.saturating_add(1);
    }
}

fn attach_node(stack: &mut [Element], root: &mut Vec<Node>, node: Node) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    } else {
        root.push(node);
    }
}

fn close_matching_tag(stack: &mut Vec<Element>, root: &mut Vec<Node>, closing_name: &str) {
    if closing_name.is_empty() {
        return;
    }
    let Some(match_idx) = stack.iter().rposition(|elem| elem.tag == closing_name) else {
        return;
    };
    while stack.len() > match_idx {
        if let Some(elem) = stack.pop() {
            attach_node(stack, root, Node::Element(elem));
        }
    }
}

fn auto_close_prior_sibling(stack: &mut Vec<Element>, root: &mut Vec<Node>, new_tag: &str) {
    let should_close = stack.last().is_some_and(|top| match new_tag {
        "p" => top.tag == "p",
        "li" => top.tag == "li",
        "dt" | "dd" => matches!(top.tag.as_str(), "dt" | "dd"),
        "tr" => matches!(top.tag.as_str(), "tr" | "td" | "th"),
        "td" | "th" => matches!(top.tag.as_str(), "td" | "th"),
        _ => false,
    });
    if should_close {
        if let Some(elem) = stack.pop() {
            attach_node(stack, root, Node::Element(elem));
        }
    }
}

struct ParsedOpeningTag {
    tag_name: String,
    attrs: Vec<(String, String)>,
    self_closing: bool,
    consumed: usize,
}

fn parse_opening_tag(tag_rest: &str, failed_scan_budget: &mut usize) -> Option<ParsedOpeningTag> {
    if *failed_scan_budget == 0 {
        return None;
    }
    let after_lt = tag_rest.strip_prefix('<')?;
    let first_byte = after_lt.as_bytes().first().copied()?;
    if !first_byte.is_ascii_alphabetic() {
        return None;
    }

    let bytes = tag_rest.as_bytes();
    let scan_limit = bytes.len().min(MAX_OPENING_TAG_BYTES);
    let mut idx = 1usize;
    while idx < scan_limit {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':') {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    let tag_name = tag_rest.get(1..idx)?.to_ascii_lowercase();

    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut self_closing = false;

    while idx < scan_limit {
        let Some(&byte) = bytes.get(idx) else {
            break;
        };
        if byte.is_ascii_whitespace() {
            idx = idx.saturating_add(1);
            continue;
        }
        if byte == b'<' {
            *failed_scan_budget = failed_scan_budget.saturating_sub(idx);
            return None;
        }
        if byte == b'>' {
            return Some(ParsedOpeningTag {
                tag_name,
                attrs,
                self_closing,
                consumed: idx.saturating_add(1),
            });
        }
        if byte == b'/' {
            if bytes.get(idx.saturating_add(1)) == Some(&b'>') {
                self_closing = true;
                return Some(ParsedOpeningTag {
                    tag_name,
                    attrs,
                    self_closing,
                    consumed: idx.saturating_add(2),
                });
            }
            idx = idx.saturating_add(1);
            continue;
        }

        // Parse attribute name
        let name_start = idx;
        while idx < scan_limit {
            let Some(&attr_byte) = bytes.get(idx) else {
                break;
            };
            if attr_byte.is_ascii_whitespace() || matches!(attr_byte, b'=' | b'>' | b'/' | b'<') {
                break;
            }
            idx = idx.saturating_add(1);
        }
        let attr_name = tag_rest
            .get(name_start..idx)
            .unwrap_or_default()
            .to_ascii_lowercase();

        while idx < scan_limit && bytes.get(idx).is_some_and(u8::is_ascii_whitespace) {
            idx = idx.saturating_add(1);
        }

        let attr_value = if idx < scan_limit && bytes.get(idx) == Some(&b'=') {
            idx = idx.saturating_add(1);
            while idx < scan_limit && bytes.get(idx).is_some_and(u8::is_ascii_whitespace) {
                idx = idx.saturating_add(1);
            }
            if let Some(&quote) = (idx < scan_limit)
                .then(|| bytes.get(idx))
                .flatten()
                .filter(|&&quote_byte| quote_byte == b'"' || quote_byte == b'\'')
            {
                idx = idx.saturating_add(1);
                let val_start = idx;
                while idx < scan_limit {
                    let Some(&val_byte) = bytes.get(idx) else {
                        break;
                    };
                    if val_byte == quote {
                        break;
                    }
                    idx = idx.saturating_add(1);
                }
                let raw_val = tag_rest.get(val_start..idx).unwrap_or_default();
                if idx < scan_limit && bytes.get(idx) == Some(&quote) {
                    idx = idx.saturating_add(1);
                }
                decode_html_entities(raw_val)
            } else {
                let val_start = idx;
                while idx < scan_limit {
                    let Some(&val_byte) = bytes.get(idx) else {
                        break;
                    };
                    if val_byte.is_ascii_whitespace() || matches!(val_byte, b'>' | b'<') {
                        break;
                    }
                    idx = idx.saturating_add(1);
                }
                let raw_val = tag_rest.get(val_start..idx).unwrap_or_default();
                decode_html_entities(raw_val)
            }
        } else {
            String::new()
        };

        if !attr_name.is_empty() && attrs.len() < MAX_ATTRS_PER_TAG {
            attrs.push((attr_name, attr_value));
        }
    }

    *failed_scan_budget = failed_scan_budget.saturating_sub(idx);
    None
}

fn skip_until_closing_tag(input: &str, start_pos: usize, tag_name: &str) -> usize {
    let rest_bytes = input.as_bytes().get(start_pos..).unwrap_or_default();
    let tag_bytes = tag_name.as_bytes();
    let mut search_from = 0usize;

    while let Some(rel) = rest_bytes
        .get(search_from..)
        .and_then(|slice| slice.iter().position(|&byte| byte == b'<'))
    {
        let lt_pos = search_from.saturating_add(rel);
        let slash_pos = lt_pos.saturating_add(1);
        let name_start = lt_pos.saturating_add(2);
        let after_name = name_start.saturating_add(tag_bytes.len());

        if rest_bytes.get(slash_pos) == Some(&b'/')
            && rest_bytes
                .get(name_start..after_name)
                .is_some_and(|slice| slice.eq_ignore_ascii_case(tag_bytes))
            && rest_bytes
                .get(after_name)
                .is_none_or(|&byte| byte == b'>' || byte.is_ascii_whitespace())
        {
            if let Some(gt_rel) = rest_bytes
                .get(after_name..)
                .and_then(|slice| slice.iter().position(|&byte| byte == b'>'))
            {
                return start_pos
                    .saturating_add(after_name)
                    .saturating_add(gt_rel)
                    .saturating_add(1);
            }
            return input.len();
        }
        search_from = slash_pos;
    }

    input.len()
}

fn is_raw_ignored_tag(tag: &str) -> bool {
    matches!(tag, "script" | "style" | "noscript" | "template")
}

fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_auto_close_sibling(tag: &str) -> bool {
    matches!(tag, "p" | "li" | "dt" | "dd" | "tr" | "td" | "th")
}
