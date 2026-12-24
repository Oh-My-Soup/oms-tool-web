//! Pure-Rust HTML character entity decoder (named, decimal, and hexadecimal numeric references).

/// Decode HTML named (`&amp;`, `&nbsp;`, `&mdash;`, …) and numeric (`&#39;`, `&#x1F600;`)
/// character references cleanly without panics or allocation blowup.
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(amp_idx) = rest.find('&') {
        if let Some(prefix) = rest.get(..amp_idx) {
            out.push_str(prefix);
        }
        let after_amp = rest.get(amp_idx.saturating_add(1)..).unwrap_or_default();

        // Entity names/numbers are bounded to at most 16 bytes before `;`.
        let search_limit = after_amp.len().min(16);
        let search_slice = floor_prefix(after_amp, search_limit);

        if let Some(semi_idx) = search_slice.find(';') {
            let entity = search_slice.get(..semi_idx).unwrap_or_default();
            if let Some(decoded) = decode_single_entity(entity) {
                match decoded {
                    DecodedEntity::Static(text) => out.push_str(text),
                    DecodedEntity::Char(ch) => out.push(ch),
                }
                rest = after_amp
                    .get(semi_idx.saturating_add(1)..)
                    .unwrap_or_default();
                continue;
            }
        }

        out.push('&');
        rest = after_amp;
    }

    out.push_str(rest);
    out
}

fn floor_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary = boundary.saturating_sub(1);
    }
    text.get(..boundary).unwrap_or_default()
}

enum DecodedEntity {
    Static(&'static str),
    Char(char),
}

fn decode_single_entity(entity: &str) -> Option<DecodedEntity> {
    if entity.is_empty() {
        return None;
    }
    if let Some(numeric) = entity.strip_prefix('#') {
        let code_point = if let Some(hex) = numeric
            .strip_prefix('x')
            .or_else(|| numeric.strip_prefix('X'))
        {
            if hex.is_empty() || hex.len() > 6 {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else {
            if numeric.is_empty() || numeric.len() > 7 {
                return None;
            }
            numeric.parse::<u32>().ok()?
        };
        // Reject NUL and invalid surrogate code points.
        if code_point == 0 {
            return None;
        }
        let decoded = windows_1252_remap(code_point).or_else(|| char::from_u32(code_point))?;
        return Some(DecodedEntity::Char(decoded));
    }

    decode_named_entity(entity).map(DecodedEntity::Static)
}

/// HTML5 standard remaps C1 control references (`0x80..=0x9F`) from Windows-1252.
const fn windows_1252_remap(code: u32) -> Option<char> {
    match code {
        0x80 => Some('\u{20AC}'),
        0x82 => Some('\u{201A}'),
        0x83 => Some('\u{0192}'),
        0x84 => Some('\u{201E}'),
        0x85 => Some('\u{2026}'),
        0x86 => Some('\u{2020}'),
        0x87 => Some('\u{2021}'),
        0x88 => Some('\u{02C6}'),
        0x89 => Some('\u{2030}'),
        0x8B => Some('\u{2039}'),
        0x91 => Some('\u{2018}'),
        0x92 => Some('\u{2019}'),
        0x93 => Some('\u{201C}'),
        0x94 => Some('\u{201D}'),
        0x95 => Some('\u{2022}'),
        0x96 => Some('\u{2013}'),
        0x97 => Some('\u{2014}'),
        0x98 => Some('\u{02DC}'),
        0x99 => Some('\u{2122}'),
        0x9B => Some('\u{203A}'),
        _ => None,
    }
}

fn decode_named_entity(name: &str) -> Option<&'static str> {
    match name {
        "amp" | "AMP" => Some("&"),
        "lt" | "LT" => Some("<"),
        "gt" | "GT" => Some(">"),
        "quot" | "QUOT" => Some("\""),
        "apos" => Some("'"),
        "nbsp" | "ensp" | "emsp" | "thinsp" => Some(" "),
        "shy" | "zwj" | "zwnj" => Some(""),
        "ndash" => Some("\u{2013}"),
        "mdash" => Some("\u{2014}"),
        "hellip" => Some("\u{2026}"),
        "lsquo" => Some("\u{2018}"),
        "rsquo" => Some("\u{2019}"),
        "ldquo" => Some("\u{201C}"),
        "rdquo" => Some("\u{201D}"),
        "laquo" => Some("\u{00AB}"),
        "raquo" => Some("\u{00BB}"),
        "bull" => Some("\u{2022}"),
        "middot" => Some("\u{00B7}"),
        "copy" | "COPY" => Some("\u{00A9}"),
        "reg" | "REG" => Some("\u{00AE}"),
        "trade" => Some("\u{2122}"),
        "sect" => Some("\u{00A7}"),
        "para" => Some("\u{00B6}"),
        "deg" => Some("\u{00B0}"),
        "plusmn" => Some("\u{00B1}"),
        "times" => Some("\u{00D7}"),
        "divide" => Some("\u{00F7}"),
        "euro" => Some("\u{20AC}"),
        "pound" => Some("\u{00A3}"),
        "yen" => Some("\u{00A5}"),
        "cent" => Some("\u{00A2}"),
        "larr" => Some("\u{2190}"),
        "uarr" => Some("\u{2191}"),
        "rarr" => Some("\u{2192}"),
        "darr" => Some("\u{2193}"),
        "harr" => Some("\u{2194}"),
        "ne" => Some("\u{2260}"),
        "le" => Some("\u{2264}"),
        "ge" => Some("\u{2265}"),
        "approx" => Some("\u{2248}"),
        "infin" => Some("\u{221E}"),
        "check" => Some("\u{2713}"),
        "cross" => Some("\u{2717}"),
        "sol" => Some("/"),
        "colon" => Some(":"),
        "num" => Some("#"),
        "lpar" => Some("("),
        "rpar" => Some(")"),
        "lsqb" => Some("["),
        "rsqb" => Some("]"),
        "lcub" => Some("{"),
        "rcub" => Some("}"),
        "vert" => Some("|"),
        _ => None,
    }
}
