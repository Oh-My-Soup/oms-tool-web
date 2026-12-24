//! URL selector parser and line-range slicer (`:raw`, `:N`, `:N-M`, `:N+K`, `:N-`, `:-N`).
//!
//! Mirrors `oh-my-soup`'s URL read selector syntax:
//! - `https://example.com/doc:raw` — raw unrendered response body
//! - `https://example.com/doc:10-25` — 1-indexed inclusive lines 10 through 25
//! - `https://example.com/doc:5-10,20-30` — comma-separated ranges (sorted & merged)
//! - `https://example.com/doc:50+10` — 10 lines starting at line 50 (`50..=59`)
//! - `https://example.com/doc:50-` — line 50 through end of document
//! - `https://example.com/doc:-20` — last 20 lines (tail selector)
//! - `https://example.com/doc:raw:10-25` or `:10-25:raw` — combined raw + range
//!
//! Authority port numbers (`https://example.com:8443` with no trailing slash) are never
//! misinterpreted as line selectors; append `/` before a root selector (`https://example.com/:80`).

use crate::error::WebToolError;

/// Maximum line ranges allowed in a single comma-separated selector (`CS-37`).
pub const MAX_LINE_RANGES: usize = 32;

/// One 1-indexed inclusive line range (`start_line..=end_line`, or open-ended when `end_line` is `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineRange {
    pub start_line: usize,
    pub end_line: Option<usize>,
}

/// Selected line window extracted from a URL selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineSelection {
    /// Whole document (subject to default line/byte caps).
    All,
    /// One or more sorted, merged 1-indexed inclusive line ranges.
    Ranges(Vec<LineRange>),
    /// Last `count` lines of the document (`:-N`).
    Tail(usize),
}

/// Complete parsed URL target split from any trailing `:raw` / `:N-M` selector tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrlTarget {
    /// Target URL with any trailing selector stripped and collapsed schemes repaired.
    pub url: String,
    /// Whether `:raw` mode was requested.
    pub raw: bool,
    /// Optional line-range or tail selector.
    pub selection: LineSelection,
}

/// Result of applying a [`LineSelection`] to document text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedLines {
    /// Sliced output text (joined with `\n`).
    pub text: String,
    /// Total lines in the full source document.
    pub total_lines: usize,
    /// Number of lines returned in `text`.
    pub returned_lines: usize,
    /// Whether the selection omitted any lines from the full document.
    pub sliced: bool,
}

/// Restore a collapsed HTTP(S) scheme (`https:/example.com` -> `https://example.com`).
pub fn repair_collapsed_scheme(value: &str) -> String {
    let trimmed = value.trim();
    for (prefix, replacement) in [("https:/", "https://"), ("http:/", "http://")] {
        if let Some(rest) = strip_ascii_prefix(trimmed, prefix) {
            if !rest.starts_with('/') {
                return format!("{replacement}{rest}");
            }
        }
    }
    trimmed.to_owned()
}

/// Parse a URL string that may include trailing `:raw`, `:N`, `:N-M`, `:N+K`, `:N-`, `:-N`,
/// or comma-separated line-range selectors.
pub fn parse_url_target(input: &str) -> Result<ParsedUrlTarget, WebToolError> {
    let repaired = repair_collapsed_scheme(input);
    if repaired.is_empty() {
        return Err(WebToolError::InvalidArgument(
            "URL must not be empty".to_owned(),
        ));
    }

    let (base_url, tokens) = extract_trailing_selectors(&repaired)?;

    let mut raw = false;
    let mut range_token: Option<String> = None;
    for token in tokens {
        if token.eq_ignore_ascii_case("raw") {
            raw = true;
            continue;
        }
        if range_token.is_some() {
            return Err(WebToolError::InvalidArgument(
                "URL selector has multiple range groups; combine them with commas (e.g. `:5-10,20-30`)"
                    .to_owned(),
            ));
        }
        range_token = Some(token);
    }

    let selection = match range_token {
        None => LineSelection::All,
        Some(token) => parse_selection_token(&token)?,
    };

    Ok(ParsedUrlTarget {
        url: base_url,
        raw,
        selection,
    })
}

/// Apply a [`LineSelection`] to `content`, returning 1-indexed sliced lines and counts.
pub fn apply_line_selection(content: &str, selection: &LineSelection) -> SelectedLines {
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    match selection {
        LineSelection::All => SelectedLines {
            text: content.to_owned(),
            total_lines,
            returned_lines: total_lines,
            sliced: false,
        },
        LineSelection::Tail(count) => {
            let take = (*count).min(total_lines);
            let start = total_lines.saturating_sub(take);
            let slice = lines.get(start..).unwrap_or_default();
            SelectedLines {
                text: slice.join("\n"),
                total_lines,
                returned_lines: slice.len(),
                sliced: slice.len() < total_lines,
            }
        }
        LineSelection::Ranges(ranges) => {
            if total_lines == 0 {
                return SelectedLines {
                    text: String::new(),
                    total_lines: 0,
                    returned_lines: 0,
                    sliced: false,
                };
            }
            let mut out_lines: Vec<&str> = Vec::new();
            for range in ranges {
                let start_idx = range.start_line.saturating_sub(1);
                if start_idx >= total_lines {
                    continue;
                }
                let end_exclusive = range
                    .end_line
                    .map_or(total_lines, |end| end.min(total_lines));
                if start_idx < end_exclusive {
                    if let Some(chunk) = lines.get(start_idx..end_exclusive) {
                        out_lines.extend_from_slice(chunk);
                    }
                }
            }
            let returned_lines = out_lines.len();
            SelectedLines {
                text: out_lines.join("\n"),
                total_lines,
                returned_lines,
                sliced: returned_lines < total_lines,
            }
        }
    }
}

fn extract_trailing_selectors(input: &str) -> Result<(String, Vec<String>), WebToolError> {
    let scheme_end = input.find("://").map_or(0, |pos| pos.saturating_add(3));

    // Only peel selectors after a path slash (so `https://example.com:8080` stays host:port),
    // UNLESS the trailing token is unambiguously `:raw` or a range with `-`/`+`/`,` (`:1-10`).
    let mut base = input;
    let mut tokens: Vec<String> = Vec::new();

    while let Some(colon_idx) = base.rfind(':') {
        if colon_idx < scheme_end {
            break;
        }
        let remainder = base.get(..colon_idx).unwrap_or_default();
        let candidate = base.get(colon_idx.saturating_add(1)..).unwrap_or_default();

        if candidate.is_empty() {
            break;
        }

        // Do not peel a port number on a bare authority (`https://example.com:8080` or IPv6 `[::1]:8080`).
        let authority_part = remainder.get(scheme_end..).unwrap_or_default();
        let has_path_slash = authority_part.contains('/');
        let is_unambiguous_selector = candidate.eq_ignore_ascii_case("raw")
            || candidate.contains('-')
            || candidate.contains('+')
            || candidate.contains(',')
            || candidate.contains("..");
        if !has_path_slash && !is_unambiguous_selector {
            break;
        }
        // Inside IPv6 brackets (`https://[::1]`), never peel anything inside `[...]`.
        if candidate.contains(']') || remainder.ends_with('[') {
            break;
        }

        if !looks_like_selector_token(candidate) {
            break;
        }

        // Validate that remainder is still a plausible URL before accepting the peel.
        if url::Url::parse(remainder).is_err() {
            break;
        }

        // Catch invalid bounds eagerly when the candidate clearly matches selector syntax.
        if !candidate.eq_ignore_ascii_case("raw") {
            let _validated = parse_selection_token(candidate)?;
        }

        tokens.push(candidate.to_owned());
        base = remainder;
    }

    tokens.reverse();
    Ok((base.to_owned(), tokens))
}

fn looks_like_selector_token(token: &str) -> bool {
    if token.eq_ignore_ascii_case("raw") {
        return true;
    }
    if let Some(tail_digits) = token.strip_prefix('-') {
        return !tail_digits.is_empty() && tail_digits.bytes().all(|byte| byte.is_ascii_digit());
    }
    token.split(',').all(looks_like_range_chunk)
}

fn looks_like_range_chunk(chunk: &str) -> bool {
    if chunk.is_empty() {
        return false;
    }
    let trimmed = chunk
        .strip_prefix('L')
        .or_else(|| chunk.strip_prefix('l'))
        .unwrap_or(chunk);
    if trimmed.is_empty() {
        return false;
    }

    if let Some((left, right)) = trimmed.split_once("..") {
        let right = right
            .strip_prefix('L')
            .or_else(|| right.strip_prefix('l'))
            .unwrap_or(right);
        return is_digits(left) && (right.is_empty() || is_digits(right));
    }
    if let Some((left, right)) = trimmed.split_once('-') {
        let right = right
            .strip_prefix('L')
            .or_else(|| right.strip_prefix('l'))
            .unwrap_or(right);
        return is_digits(left) && (right.is_empty() || is_digits(right));
    }
    if let Some((left, right)) = trimmed.split_once('+') {
        return is_digits(left) && is_digits(right);
    }
    is_digits(trimmed)
}

fn parse_selection_token(token: &str) -> Result<LineSelection, WebToolError> {
    if let Some(tail_digits) = token.strip_prefix('-') {
        let count = tail_digits.parse::<usize>().map_err(|_| {
            WebToolError::InvalidArgument(format!("invalid tail selector `:{token}`"))
        })?;
        if count == 0 {
            return Err(WebToolError::InvalidArgument(
                "tail line count must be >= 1".to_owned(),
            ));
        }
        return Ok(LineSelection::Tail(count));
    }

    let chunks: Vec<&str> = token.split(',').collect();
    if chunks.len() > MAX_LINE_RANGES {
        return Err(WebToolError::InvalidArgument(format!(
            "too many line ranges ({} > max {MAX_LINE_RANGES})",
            chunks.len()
        )));
    }

    let mut ranges = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        ranges.push(parse_range_chunk(chunk)?);
    }
    Ok(LineSelection::Ranges(merge_ranges(ranges)))
}

fn parse_range_chunk(chunk: &str) -> Result<LineRange, WebToolError> {
    let trimmed = chunk
        .strip_prefix('L')
        .or_else(|| chunk.strip_prefix('l'))
        .unwrap_or(chunk);

    if let Some((left, right)) = trimmed.split_once("..") {
        return parse_dash_range(left, right);
    }
    if let Some((left, right)) = trimmed.split_once('-') {
        return parse_dash_range(left, right);
    }
    if let Some((left, right)) = trimmed.split_once('+') {
        let start = parse_one_based_line(left)?;
        let count = right.parse::<usize>().map_err(|_| {
            WebToolError::InvalidArgument(format!("invalid range count in `{chunk}`"))
        })?;
        if count == 0 {
            return Err(WebToolError::InvalidArgument(format!(
                "invalid range `{chunk}`: count must be >= 1"
            )));
        }
        let end = start
            .checked_add(count.saturating_sub(1))
            .ok_or_else(|| WebToolError::InvalidArgument(format!("range `{chunk}` overflows")))?;
        return Ok(LineRange {
            start_line: start,
            end_line: Some(end),
        });
    }

    let single = parse_one_based_line(trimmed)?;
    Ok(LineRange {
        start_line: single,
        end_line: Some(single),
    })
}

fn parse_dash_range(left: &str, right: &str) -> Result<LineRange, WebToolError> {
    let start = parse_one_based_line(left)?;
    let right = right
        .strip_prefix('L')
        .or_else(|| right.strip_prefix('l'))
        .unwrap_or(right);
    if right.is_empty() {
        return Ok(LineRange {
            start_line: start,
            end_line: None,
        });
    }
    let end = parse_one_based_line(right)?;
    if end < start {
        return Err(WebToolError::InvalidArgument(format!(
            "invalid line range `{start}-{end}`: end must be >= start"
        )));
    }
    Ok(LineRange {
        start_line: start,
        end_line: Some(end),
    })
}

fn parse_one_based_line(digits: &str) -> Result<usize, WebToolError> {
    let line = digits
        .parse::<usize>()
        .map_err(|_| WebToolError::InvalidArgument(format!("invalid line number `{digits}`")))?;
    if line == 0 {
        return Err(WebToolError::InvalidArgument(
            "line selector 0 is invalid; lines are 1-indexed (use `:1`)".to_owned(),
        ));
    }
    Ok(line)
}

fn merge_ranges(mut ranges: Vec<LineRange>) -> Vec<LineRange> {
    ranges.sort_by_key(|range| range.start_line);
    let mut merged: Vec<LineRange> = Vec::with_capacity(ranges.len());
    for current in ranges {
        let Some(last) = merged.last_mut() else {
            merged.push(current);
            continue;
        };
        let Some(last_end) = last.end_line else {
            break;
        };
        if current.start_line > last_end.saturating_add(1) {
            merged.push(current);
        } else {
            last.end_line = current.end_line.map(|cur_end| last_end.max(cur_end));
        }
    }
    merged
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn strip_ascii_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        value.get(prefix.len()..)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_raw_and_line_range_selectors_without_breaking_ports() {
        let port_url = parse_url_target("https://example.com:8443/path").unwrap();
        assert_eq!(port_url.url, "https://example.com:8443/path");
        assert!(!port_url.raw);
        assert_eq!(port_url.selection, LineSelection::All);

        let bare_port = parse_url_target("https://example.com:8443").unwrap();
        assert_eq!(bare_port.url, "https://example.com:8443");
        assert_eq!(bare_port.selection, LineSelection::All);

        let root_line = parse_url_target("https://example.com/:80").unwrap();
        assert_eq!(root_line.url, "https://example.com/");
        assert_eq!(
            root_line.selection,
            LineSelection::Ranges(vec![LineRange {
                start_line: 80,
                end_line: Some(80),
            }])
        );

        let raw_only = parse_url_target("https://example.com/page.html:raw").unwrap();
        assert_eq!(raw_only.url, "https://example.com/page.html");
        assert!(raw_only.raw);
        assert_eq!(raw_only.selection, LineSelection::All);

        let combined = parse_url_target("https://example.com/doc:raw:5-10,8-12,20+3").unwrap();
        assert_eq!(combined.url, "https://example.com/doc");
        assert!(combined.raw);
        assert_eq!(
            combined.selection,
            LineSelection::Ranges(vec![
                LineRange {
                    start_line: 5,
                    end_line: Some(12),
                },
                LineRange {
                    start_line: 20,
                    end_line: Some(22),
                },
            ])
        );

        let reversed_order = parse_url_target("https://example.com/doc:10-20:raw").unwrap();
        assert_eq!(reversed_order.url, "https://example.com/doc");
        assert!(reversed_order.raw);
        assert_eq!(
            reversed_order.selection,
            LineSelection::Ranges(vec![LineRange {
                start_line: 10,
                end_line: Some(20),
            }])
        );

        let tail = parse_url_target("https://example.com/log:-5").unwrap();
        assert_eq!(tail.url, "https://example.com/log");
        assert_eq!(tail.selection, LineSelection::Tail(5));

        let repaired = parse_url_target("https:/example.com/doc:1-2").unwrap();
        assert_eq!(repaired.url, "https://example.com/doc");
    }

    #[test]
    fn rejects_invalid_line_selector_bounds() {
        assert!(parse_url_target("https://example.com/doc:0").is_err());
        assert!(parse_url_target("https://example.com/doc:10-5").is_err());
        assert!(parse_url_target("https://example.com/doc:10+0").is_err());
        assert!(parse_url_target("https://example.com/doc:-0").is_err());
        assert!(parse_url_target("https://example.com/doc:1-5:10-20").is_err());
    }

    #[test]
    fn applies_line_ranges_and_tail_cleanly() {
        let doc = "line1\nline2\nline3\nline4\nline5";
        let ranges = LineSelection::Ranges(vec![
            LineRange {
                start_line: 2,
                end_line: Some(3),
            },
            LineRange {
                start_line: 5,
                end_line: Some(10),
            },
        ]);
        let selected = apply_line_selection(doc, &ranges);
        assert_eq!(selected.text, "line2\nline3\nline5");
        assert_eq!(selected.total_lines, 5);
        assert_eq!(selected.returned_lines, 3);
        assert!(selected.sliced);

        let tail = apply_line_selection(doc, &LineSelection::Tail(2));
        assert_eq!(tail.text, "line4\nline5");
        assert_eq!(tail.returned_lines, 2);
        assert!(tail.sliced);
    }
}
