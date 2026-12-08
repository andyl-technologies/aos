//! Interactive terminal browser for the documentation index.
//!
//! Built on ratatui + crossterm, the TUI presents repository-owned reference
//! data across two tabs, switched with the `1` and `2` keys:
//!
//! 1. **Language** -- chapter/topic tree of the Nix language reference
//! 2. **Functions** -- module tree, function list, and detail panes
//!
//! Package and option reference data is available through the authenticated
//! installed-package and Hub documentation modes.
//!
//! Navigation is vim-flavored (`j`/`k` move, `h`/`l`/Tab switch panes,
//! Enter expands tree nodes, `d`/`u` scroll the detail pane) and `/` opens
//! a fuzzy-search overlay backed by [`crate::search::fuzzy_search`] that can
//! jump to any entry. `q` or Ctrl+C quits.
//!
//! Submodules separate concerns cleanly:
//! - [`state`]: `Tab`, `TreeState`, `App`, and navigation-tree builders.
//! - [`input`]: key dispatch, search overlay updates, and pane focus navigation.
//! - [`render`]: frame layout, tab views, search overlay, and Markdown formatting.

mod input;
mod render;
mod state;

use std::io;

use crossterm::{
    ExecutableCommand,
    event::{self, Event},
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, prelude::CrosstermBackend};

use crate::model::DocIndex;

use self::input::handle_key_event;
use self::render::draw;
use self::state::App;

/// Runs the interactive documentation browser until the user quits.
///
/// Takes ownership of the index and drives the blocking TUI event loop on a
/// dedicated thread (via `tokio::task::spawn_blocking`) so the async runtime
/// is not stalled. The terminal is switched into raw mode and the alternate
/// screen for the duration of the session and restored on exit.
///
/// # Errors
///
/// Returns an error if the terminal cannot be put into raw mode or the
/// alternate screen, if reading input events or drawing a frame fails, or
/// if the TUI task panics.
pub async fn run(index: DocIndex) -> anyhow::Result<()> {
    // Run the blocking TUI event loop off the async runtime.
    tokio::task::spawn_blocking(move || run_blocking(&index))
        .await
        .map_err(|e| anyhow::anyhow!("TUI task panicked: {e}"))?
}

/// Sets up the terminal, runs the event loop, and restores the terminal.
///
/// Raw mode and the alternate screen are torn down even when the event loop
/// returns an error, so the user's shell is left usable.
fn run_blocking(index: &DocIndex) -> anyhow::Result<()> {
    enable_raw_mode()?;
    io::stdout().execute(EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let result = run_event_loop(&mut terminal, index);

    disable_raw_mode()?;
    io::stdout().execute(LeaveAlternateScreen)?;

    result
}

/// Draw/input loop: renders a frame, then blocks on the next key event.
fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    index: &DocIndex,
) -> anyhow::Result<()> {
    let mut app = App::new(index);

    loop {
        terminal.draw(|f| draw(f, &mut app))?;

        if let Event::Key(key) = event::read()?
            && handle_key_event(&mut app, key)
        {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ratatui::layout::{Constraint, Layout, Rect};
    use ratatui::style::Color;
    use ratatui::text::Text;

    use crate::model::{DocCategory, DocEntry};

    use super::render::render_entry_detail;
    use super::state::{build_language_content, build_language_tree};

    fn documented_entry(category: DocCategory) -> DocEntry {
        let mut extra = BTreeMap::new();
        extra.insert("since".to_string(), "1.0".to_string());
        extra.insert("deprecated".to_string(), "Use replacement.".to_string());

        DocEntry {
            path: "test.entry".to_string(),
            category,
            summary: "Returns `value`.".to_string(),
            body: "More detail.".to_string(),
            type_sig: Some("value -> value".to_string()),
            default: None,
            examples: vec!["example value".to_string()],
            see_also: vec!["replacement".to_string()],
            parameters: vec![("value".to_string(), "The input.".to_string())],
            source_file: None,
            source_line: None,
            section: None,
            extra,
        }
    }

    fn rendered_lines(text: &Text<'_>) -> Vec<String> {
        text.lines
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect()
            })
            .collect()
    }

    fn assert_entry_rendered_once(text: &Text<'_>) {
        let rendered_lines = rendered_lines(text);

        assert_eq!(
            rendered_lines
                .iter()
                .filter(|line| line.replace('`', "") == "Returns value.")
                .count(),
            1
        );
        assert!(text.lines.iter().any(|line| {
            line.spans.iter().any(|span| {
                span.content.as_ref() == "value" && span.style.fg == Some(Color::Yellow)
            })
        }));
        assert_eq!(
            rendered_lines
                .iter()
                .filter(|line| line.as_str() == "More detail.")
                .count(),
            1
        );
        for heading in ["Type:", "Parameters:", "Examples:", "See also:"] {
            assert_eq!(
                rendered_lines
                    .iter()
                    .filter(|line| line.starts_with(heading))
                    .count(),
                1,
                "{heading} should be rendered once"
            );
        }
        assert_eq!(
            rendered_lines
                .iter()
                .filter(|line| line.starts_with("Since:"))
                .count(),
            1
        );
        assert_eq!(
            rendered_lines
                .iter()
                .filter(|line| line.starts_with("Deprecated:"))
                .count(),
            1
        );
    }

    #[test]
    fn detail_views_render_every_section_once() {
        let function = documented_entry(DocCategory::Function);

        assert_entry_rendered_once(&render_entry_detail(&function));
    }

    #[test]
    fn language_content_includes_summary_and_body() {
        let content = build_language_content();
        let (_, _, summary, body) = &content[0];

        assert!(!summary.is_empty());
        assert!(!body.is_empty());
        assert_ne!(summary, body);
    }

    #[test]
    fn language_tree_links_topics_to_their_entries() {
        let chapter = &crate::data::language::chapters()[0];
        let topic = &chapter.topics[0];
        let entry = DocEntry {
            path: "language.test.topic".to_string(),
            category: DocCategory::LanguageRef,
            summary: topic.summary.to_string(),
            body: topic.body.to_string(),
            type_sig: None,
            default: None,
            examples: Vec::new(),
            see_also: Vec::new(),
            parameters: Vec::new(),
            source_file: None,
            source_line: None,
            section: Some(chapter.name.to_string()),
            extra: BTreeMap::new(),
        };

        let tree = build_language_tree(&[entry]);
        let topic_node = tree
            .nodes
            .iter()
            .find(|node| node.label == topic.name)
            .unwrap();

        assert_eq!(topic_node.entry_idx, Some(0));
    }

    #[test]
    fn layout_cache_evicts_old_rectangles_without_changing_results() {
        let layout = Layout::horizontal([Constraint::Length(1), Constraint::Fill(1)]);

        for width in 2..=64 {
            let areas = layout.split(Rect::new(0, 0, width, 1));

            assert_eq!(areas.len(), 2);
            assert_eq!(areas[0].width, 1);
            assert_eq!(areas[1].width, width - 1);
        }
    }
}
