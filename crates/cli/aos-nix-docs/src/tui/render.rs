//! Frame layout, tab panes, search overlay, and lightweight Markdown rendering.

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Tabs, Wrap},
};

use crate::model::DocEntry;

use super::state::{App, Tab, TreeState};

/// Renders one frame: tab bar, active tab content, status bar, and the
/// search overlay when open.
pub(super) fn draw(f: &mut Frame, app: &mut App) {
    let size = f.area();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(size);

    draw_tab_bar(f, app, chunks[0]);
    draw_content(f, app, chunks[1]);
    draw_status_bar(f, app, chunks[2]);

    if app.searching {
        draw_search_overlay(f, app, size);
    }
}

/// Renders the numbered tab bar with the active tab highlighted.
fn draw_tab_bar(f: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let num = (i + 1).to_string();
            Line::from(vec![
                Span::styled(num, Style::default().bold()),
                Span::raw(" "),
                Span::raw(t.title()),
            ])
        })
        .collect();

    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(" aos doc "))
        .select(app.tab.index())
        .highlight_style(Style::default().fg(Color::Cyan).bold());

    f.render_widget(tabs, area);
}

/// Dispatches content rendering to the active tab's draw function.
fn draw_content(f: &mut Frame, app: &mut App, area: Rect) {
    match app.tab {
        Tab::Language => draw_language_tab(f, app, area),
        Tab::Functions => draw_functions_tab(f, app, area),
    }
}

/// Renders the one-line key help appropriate to the active tab.
fn draw_status_bar(f: &mut Frame, app: &App, area: Rect) {
    let help = match app.tab {
        Tab::Language => "j/k:navigate  Enter:expand/collapse  /:search  q:quit",
        Tab::Functions => {
            "j/k:navigate  Tab/h/l:switch pane  Enter:expand  d/u:scroll  /:search  q:quit"
        }
    };

    let bar = Paragraph::new(Line::from(vec![
        Span::styled(" ", Style::default()),
        Span::styled(help, Style::default().dim()),
    ]));
    f.render_widget(bar, area);
}

fn tree_list_items(tree: &TreeState) -> Vec<ListItem<'static>> {
    tree.visible
        .iter()
        .map(|&nid| {
            let node = &tree.nodes[nid];
            let indent = "  ".repeat(node.depth);
            let arrow = if !node.children.is_empty() {
                if node.expanded { "v " } else { "> " }
            } else {
                "  "
            };
            ListItem::new(format!("{indent}{arrow}{}", node.label))
        })
        .collect()
}

/// Renders the Language tab: chapter/topic tree (left), rendered markdown
/// content (right).
fn draw_language_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(30), Constraint::Percentage(70)])
        .split(area);

    let items = tree_list_items(&app.lang_tree);
    let tree_list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Chapters "))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(tree_list, chunks[0], &mut app.lang_tree.list_state);

    let content = if let Some((chapter, topic, summary, body)) = app.selected_lang_content() {
        let mut lines = vec![
            Line::from(Span::styled(
                format!("{chapter} > {topic}"),
                Style::default().bold(),
            )),
            Line::from(""),
        ];
        lines.extend(render_markdown_lines(summary));
        lines.push(Line::from(""));
        lines.extend(render_markdown_lines(body));
        Text::from(lines)
    } else {
        Text::from("Select a topic from the left panel.")
    };

    let para = Paragraph::new(content)
        .block(Block::default().borders(Borders::ALL).title(" Content "))
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    f.render_widget(para, chunks[1]);
}

/// Renders the Functions tab: module tree, function list (with abbreviated
/// return types), and entry detail. The focused pane gets a cyan border.
fn draw_functions_tab(f: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Percentage(30),
            Constraint::Percentage(50),
        ])
        .split(area);

    let border_for = |pane: u8| {
        if app.func_pane == pane {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default()
        }
    };

    let items = tree_list_items(&app.func_tree);
    let tree_list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Modules ")
                .border_style(border_for(0)),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(tree_list, chunks[0], &mut app.func_tree.list_state);

    let func_items: Vec<ListItem> = app
        .func_list
        .iter()
        .map(|&idx| {
            let entry = &app.entries[idx];
            let name = entry.path.rsplit('.').next().unwrap_or(&entry.path);
            let type_abbrev = entry
                .type_sig
                .as_ref()
                .map(|t| {
                    if let Some(pos) = t.rfind("->") {
                        t[pos + 2..].trim().to_string()
                    } else {
                        t.clone()
                    }
                })
                .unwrap_or_default();
            let display = if type_abbrev.is_empty() {
                name.to_string()
            } else {
                format!("{name}  {type_abbrev}")
            };
            ListItem::new(display)
        })
        .collect();

    let func_list_widget = List::new(func_items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Functions ")
                .border_style(border_for(1)),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(func_list_widget, chunks[1], &mut app.func_list_state);

    let detail = if let Some(entry) = app.selected_func_entry() {
        render_entry_detail(entry)
    } else {
        Text::from("Select a function.")
    };

    let detail_widget = Paragraph::new(detail)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Detail ")
                .border_style(border_for(2)),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    f.render_widget(detail_widget, chunks[2]);
}

/// Renders the search overlay anchored to the bottom of the screen, showing
/// the query line and scored results with the selection highlighted.
fn draw_search_overlay(f: &mut Frame, app: &mut App, area: Rect) {
    let height = (app.search_results.len() as u16 + 3)
        .min(area.height / 2)
        .max(3);
    let overlay_area = Rect {
        x: area.x + 1,
        y: area.y + area.height - height - 1,
        width: area.width.saturating_sub(2),
        height,
    };

    f.render_widget(Clear, overlay_area);

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled("/ ", Style::default().bold()),
        Span::raw(app.search_query.clone()),
        Span::styled("_", Style::default().dim()),
    ]));

    for (i, &(entry_idx, score)) in app.search_results.iter().enumerate() {
        let entry = &app.entries[entry_idx];
        let style = if app.search_list_state.selected() == Some(i) {
            Style::default().fg(Color::Cyan).bold()
        } else {
            Style::default()
        };
        lines.push(Line::from(vec![
            Span::styled(format!("[{}] ", entry.category), Style::default().dim()),
            Span::styled(entry.path.clone(), style),
            Span::styled(format!("  ({score})"), Style::default().dim()),
        ]));
    }

    let search_widget = Paragraph::new(Text::from(lines))
        .block(Block::default().borders(Borders::ALL).title(" Search "));
    f.render_widget(search_widget, overlay_area);
}

/// Appends the summary and additional prose as formatted Markdown.
fn append_description(lines: &mut Vec<Line<'static>>, entry: &DocEntry) {
    if !entry.summary.is_empty() {
        lines.extend(render_markdown_lines(&entry.summary));
        lines.push(Line::from(""));
    }

    if !entry.body.is_empty() {
        lines.extend(render_markdown_lines(&entry.body));
        lines.push(Line::from(""));
    }
}

/// Appends parsed parameters, examples, and cross-references once.
fn append_structured_sections(lines: &mut Vec<Line<'static>>, entry: &DocEntry) {
    if !entry.parameters.is_empty() {
        lines.push(Line::from(Span::styled(
            "Parameters:",
            Style::default().bold(),
        )));
        for (name, description) in &entry.parameters {
            lines.push(Line::from(vec![
                Span::styled(format!("  {name}"), Style::default().fg(Color::Yellow)),
                Span::styled(format!(" - {description}"), Style::default()),
            ]));
        }
        lines.push(Line::from(""));
    }

    if !entry.examples.is_empty() {
        lines.push(Line::from(Span::styled(
            "Examples:",
            Style::default().bold(),
        )));
        for example in &entry.examples {
            for line in example.lines() {
                lines.push(Line::from(Span::styled(
                    format!("  {line}"),
                    Style::default().dim(),
                )));
            }
            lines.push(Line::from(""));
        }
    }

    if !entry.see_also.is_empty() {
        lines.push(Line::from(Span::styled(
            "See also:",
            Style::default().bold(),
        )));
        lines.push(Line::from(format!("  {}", entry.see_also.join(", "))));
        lines.push(Line::from(""));
    }
}

/// Appends version-introduction and deprecation metadata when present.
fn append_lifecycle_metadata(lines: &mut Vec<Line<'static>>, entry: &DocEntry) {
    let mut appended = false;
    for (label, key) in [("Since", "since"), ("Deprecated", "deprecated")] {
        if let Some(value) = entry.extra.get(key) {
            lines.push(Line::from(vec![
                Span::styled(format!("{label}: "), Style::default().bold()),
                Span::raw(value.clone()),
            ]));
            appended = true;
        }
    }
    if appended {
        lines.push(Line::from(""));
    }
}

/// Renders a function/type entry as styled text: path, type signature,
/// summary, body, parameters, examples, see-also, and source location.
pub(super) fn render_entry_detail(entry: &DocEntry) -> Text<'static> {
    let mut lines: Vec<Line> = Vec::new();

    lines.push(Line::from(Span::styled(
        entry.path.clone(),
        Style::default().bold(),
    )));
    lines.push(Line::from(""));

    if let Some(ref sig) = entry.type_sig {
        lines.push(Line::from(Span::styled("Type:", Style::default().bold())));
        lines.push(Line::from(Span::styled(
            format!("  {sig}"),
            Style::default().fg(Color::Green),
        )));
        lines.push(Line::from(""));
    }

    append_description(&mut lines, entry);
    append_structured_sections(&mut lines, entry);
    append_lifecycle_metadata(&mut lines, entry);

    if let Some(ref src) = entry.source_file {
        let loc = if let Some(line) = entry.source_line {
            format!("{src}:{line}")
        } else {
            src.clone()
        };
        lines.push(Line::from(vec![
            Span::styled("Source: ", Style::default().bold()),
            Span::styled(loc, Style::default().dim()),
        ]));
    }

    Text::from(lines)
}

/// Converts markdown to styled lines: `#`/`##` headings become bold,
/// fenced code blocks are dimmed and indented, full-line `**bold**` is
/// bolded, and inline backtick spans are highlighted.
fn render_markdown_lines(text: &str) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut in_code_block = false;

    for line in text.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with("```") {
            in_code_block = !in_code_block;
            if in_code_block {
                lines.push(Line::from(""));
            }
            continue;
        }

        if in_code_block {
            lines.push(Line::from(Span::styled(
                format!("  {line}"),
                Style::default().dim(),
            )));
            continue;
        }

        if let Some(heading) = trimmed.strip_prefix("## ") {
            lines.push(Line::from(Span::styled(
                heading.to_string(),
                Style::default().bold().underlined(),
            )));
            continue;
        }
        if let Some(heading) = trimmed.strip_prefix("# ") {
            lines.push(Line::from(Span::styled(
                heading.to_string(),
                Style::default().bold(),
            )));
            continue;
        }

        if trimmed.starts_with("**") && trimmed.ends_with("**") && trimmed.len() > 4 {
            lines.push(Line::from(Span::styled(
                trimmed[2..trimmed.len() - 2].to_string(),
                Style::default().bold(),
            )));
            continue;
        }

        lines.push(Line::from(render_inline_code(line)));
    }

    lines
}

/// Splits a line into spans, coloring `` `code` `` segments yellow.
/// An unmatched backtick is emitted literally.
fn render_inline_code(text: &str) -> Vec<Span<'static>> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut rest = text;

    while let Some(start) = rest.find('`') {
        if start > 0 {
            spans.push(Span::raw(rest[..start].to_string()));
        }
        let after_tick = &rest[start + 1..];
        if let Some(end) = after_tick.find('`') {
            spans.push(Span::styled(
                after_tick[..end].to_string(),
                Style::default().fg(Color::Yellow),
            ));
            rest = &after_tick[end + 1..];
        } else {
            spans.push(Span::raw(rest[start..].to_string()));
            rest = "";
            break;
        }
    }

    if !rest.is_empty() {
        spans.push(Span::raw(rest.to_string()));
    }

    if spans.is_empty() {
        spans.push(Span::raw(String::new()));
    }

    spans
}
