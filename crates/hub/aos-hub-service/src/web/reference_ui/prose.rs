//! Safe, escaped structured prose renderer for module documentation.
//!
//! Renders paragraphs, inline backtick `` `code` `` spans, unordered and
//! ordered lists, and fenced code blocks. Every text span passes through
//! Maud's HTML escaping with zero raw HTML passthrough.

use maud::{Html, html};

/// Block-level prose structures extracted from plain module documentation text.
#[derive(Debug, Eq, PartialEq)]
enum Block {
    Paragraph(String),
    UnorderedList(Vec<String>),
    OrderedList(Vec<String>),
    CodeFence {
        language: Option<String>,
        code: String,
    },
}

/// Renders structured documentation prose into XSS-safe HTML.
///
/// Supports paragraphs separated by blank lines, inline backtick `` `code` ``
/// spans, unordered lists (`- ` or `* `), ordered lists (`1. `), and triple-
/// backtick fenced code blocks. Raw HTML tags in the input are always escaped
/// as literal text.
#[must_use]
pub fn render_prose(text: &str) -> Html {
    let blocks = parse_blocks(text);
    if blocks.is_empty() {
        return html! {};
    }
    html! {
        div.ref-prose {
            @for block in &blocks {
                @match block {
                    Block::Paragraph(content) => {
                        p { (render_inline(content)) }
                    }
                    Block::UnorderedList(items) => {
                        ul.ref-prose-list {
                            @for item in items {
                                li { (render_inline(item)) }
                            }
                        }
                    }
                    Block::OrderedList(items) => {
                        ol.ref-prose-list {
                            @for item in items {
                                li { (render_inline(item)) }
                            }
                        }
                    }
                    Block::CodeFence { language, code } => {
                        pre.ref-code-block data-lang=[language.as_deref()] {
                            code { (code) }
                        }
                    }
                }
            }
        }
    }
}

/// Extracts a single-line plain-text summary truncated cleanly to `max_chars`.
///
/// Skips blank lines and fenced code blocks, strips leading list markers and
/// inline backtick delimiters, and appends `…` when truncated.
#[must_use]
pub fn summary_line(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let normalized = text.replace("\r\n", "\n");
    let mut in_fence = false;
    let mut candidate: Option<String> = None;

    for raw_line in normalized.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || trimmed.is_empty() {
            continue;
        }
        let cleaned = strip_list_marker(trimmed).replace('`', "");
        let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
        if !collapsed.is_empty() {
            candidate = Some(collapsed);
            break;
        }
    }

    let Some(line) = candidate else {
        return String::new();
    };
    truncate_chars(&line, max_chars)
}

fn strip_list_marker(line: &str) -> &str {
    if let Some(rest) = parse_unordered_item(line) {
        return rest;
    }
    if let Some(rest) = parse_ordered_item(line) {
        return rest;
    }
    line
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        // Leave room for the ellipsis while avoiding trailing whitespace.
        let clipped: String = head
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect::<String>()
            .trim_end()
            .to_string();
        format!("{clipped}…")
    } else {
        head
    }
}

fn parse_blocks(text: &str) -> Vec<Block> {
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let mut blocks = Vec::new();
    let mut index = 0usize;

    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            index += 1;
            continue;
        }

        if let Some(fence_rest) = trimmed.strip_prefix("```") {
            let language = sanitize_language(fence_rest.trim());
            index += 1;
            let mut code_lines = Vec::new();
            while index < lines.len() {
                if lines[index].trim().starts_with("```") {
                    index += 1;
                    break;
                }
                code_lines.push(lines[index]);
                index += 1;
            }
            blocks.push(Block::CodeFence {
                language,
                code: code_lines.join("\n"),
            });
            continue;
        }

        if parse_unordered_item(trimmed).is_some() {
            let mut items = Vec::new();
            while index < lines.len() {
                let current = lines[index];
                let current_trimmed = current.trim();
                if current_trimmed.is_empty() || current_trimmed.starts_with("```") {
                    break;
                }
                if let Some(item_text) = parse_unordered_item(current_trimmed) {
                    items.push(item_text.to_string());
                    index += 1;
                } else if is_indented_continuation(current)
                    && let Some(last) = items.last_mut()
                {
                    last.push(' ');
                    last.push_str(current_trimmed);
                    index += 1;
                } else {
                    break;
                }
            }
            blocks.push(Block::UnorderedList(items));
            continue;
        }

        if parse_ordered_item(trimmed).is_some() {
            let mut items = Vec::new();
            while index < lines.len() {
                let current = lines[index];
                let current_trimmed = current.trim();
                if current_trimmed.is_empty() || current_trimmed.starts_with("```") {
                    break;
                }
                if let Some(item_text) = parse_ordered_item(current_trimmed) {
                    items.push(item_text.to_string());
                    index += 1;
                } else if is_indented_continuation(current)
                    && let Some(last) = items.last_mut()
                {
                    last.push(' ');
                    last.push_str(current_trimmed);
                    index += 1;
                } else {
                    break;
                }
            }
            blocks.push(Block::OrderedList(items));
            continue;
        }

        let mut paragraph_lines = Vec::new();
        while index < lines.len() {
            let current_trimmed = lines[index].trim();
            if current_trimmed.is_empty()
                || current_trimmed.starts_with("```")
                || parse_unordered_item(current_trimmed).is_some()
                || parse_ordered_item(current_trimmed).is_some()
            {
                break;
            }
            paragraph_lines.push(current_trimmed);
            index += 1;
        }
        if !paragraph_lines.is_empty() {
            blocks.push(Block::Paragraph(paragraph_lines.join(" ")));
        }
    }

    blocks
}

fn parse_unordered_item(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .map(str::trim)
}

fn parse_ordered_item(trimmed: &str) -> Option<&str> {
    let dot = trimmed.find(". ")?;
    if dot == 0 || dot > 6 {
        return None;
    }
    let digits = &trimmed[..dot];
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(trimmed[dot + 2..].trim())
}

fn is_indented_continuation(line: &str) -> bool {
    line.starts_with("  ") || line.starts_with('\t')
}

fn sanitize_language(raw: &str) -> Option<String> {
    let token: String = raw
        .chars()
        .take(32)
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '+'))
        .collect();
    (!token.is_empty()).then_some(token)
}

/// Renders inline text with single-backtick `` `code` `` spans.
///
/// Unmatched backticks are emitted literally so incomplete prose never drops
/// characters or panics.
fn render_inline(text: &str) -> Html {
    let mut parts: Vec<(&str, bool)> = Vec::new();
    let mut rest = text;

    while let Some(open) = rest.find('`') {
        let before = &rest[..open];
        if !before.is_empty() {
            parts.push((before, false));
        }
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('`') {
            let code = &after_open[..close];
            if code.is_empty() {
                parts.push(("``", false));
            } else {
                parts.push((code, true));
            }
            rest = &after_open[close + 1..];
        } else {
            parts.push((&rest[open..], false));
            rest = "";
            break;
        }
    }
    if !rest.is_empty() {
        parts.push((rest, false));
    }

    html! {
        @for (segment, is_code) in parts {
            @if is_code {
                code { (segment) }
            } @else {
                (segment)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_paragraphs_inline_code_lists_and_fenced_blocks() {
        let input = "\
First paragraph with `aos.service.enable` inline code.
Continued on the next line.

- Alpha item with `x`
- Beta item
  with continuation

1. Step one
2. Step two

```nix
aos.example.port = 8080;
```
";
        let html = render_prose(input).into_string();
        assert!(html.contains("<p>First paragraph with <code>aos.service.enable</code> inline code. Continued on the next line.</p>"));
        assert!(html.contains("<ul class=\"ref-prose-list\">"));
        assert!(html.contains("<li>Alpha item with <code>x</code></li>"));
        assert!(html.contains("<li>Beta item with continuation</li>"));
        assert!(html.contains("<ol class=\"ref-prose-list\">"));
        assert!(html.contains("<li>Step one</li><li>Step two</li>"));
        assert!(html.contains("<pre class=\"ref-code-block\" data-lang=\"nix\"><code>aos.example.port = 8080;</code></pre>"));
    }

    #[test]
    fn escapes_raw_html_and_script_tags_everywhere() {
        let xss = "\
Hello <script>alert(1)</script> and `<img src=x onerror=alert(2)>`.

- <a href=\"javascript:alert(3)\">click</a>

```html
<script>evil()</script>
```
";
        let html = render_prose(xss).into_string();
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<a href=\"javascript:"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("<code>&lt;img src=x onerror=alert(2)&gt;</code>"));
        assert!(html.contains("&lt;a href=&quot;javascript:alert(3)&quot;&gt;click&lt;/a&gt;"));
        assert!(html.contains("&lt;script&gt;evil()&lt;/script&gt;"));
    }

    #[test]
    fn handles_unclosed_backticks_and_summary_truncation() {
        let unclosed = render_prose("Keep trailing `literal text").into_string();
        assert!(unclosed.contains("Keep trailing `literal text"));

        let summary = summary_line(
            "\n```nix\nskip = true;\n```\n\n- Configure `aos.network.port` for inbound traffic.",
            24,
        );
        assert!(summary.ends_with('…'));
        assert!(summary.chars().count() <= 24);
        assert!(!summary.contains('`'));
    }
}
