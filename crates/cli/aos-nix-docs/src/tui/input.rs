//! Keyboard input handling, fuzzy-search overlay control, and pane navigation.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::ListState;

use crate::model::DocCategory;
use crate::search::fuzzy_search;

use super::state::{App, Tab};

/// Processes one key event, returning `true` when the user requested quit.
pub(super) fn handle_key_event(app: &mut App, key: KeyEvent) -> bool {
    if app.searching {
        handle_search_key(app, key.code);
        return false;
    }

    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return true;
    }

    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('1') => {
            app.tab = Tab::Language;
            app.detail_scroll = 0;
        }
        KeyCode::Char('2') => {
            app.tab = Tab::Functions;
            app.detail_scroll = 0;
        }
        KeyCode::Char('/') => {
            app.searching = true;
            app.search_query.clear();
            app.search_results.clear();
            app.search_list_state = ListState::default();
        }
        KeyCode::Char('j') | KeyCode::Down => handle_nav_down(app),
        KeyCode::Char('k') | KeyCode::Up => handle_nav_up(app),
        KeyCode::Enter => handle_enter(app),
        KeyCode::Tab => handle_tab_cycle(app),
        KeyCode::Char('h') | KeyCode::Left => handle_pane_left(app),
        KeyCode::Char('l') | KeyCode::Right => handle_pane_right(app),
        KeyCode::Char('d') => {
            app.detail_scroll = app.detail_scroll.saturating_add(5);
        }
        KeyCode::Char('u') => {
            app.detail_scroll = app.detail_scroll.saturating_sub(5);
        }
        _ => {}
    }

    false
}

/// Captures keys while the fuzzy-search overlay is open.
fn handle_search_key(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Esc => {
            app.searching = false;
            app.search_query.clear();
            app.search_results.clear();
        }
        KeyCode::Enter => {
            if let Some(sel) = app.search_list_state.selected()
                && let Some(&(entry_idx, _)) = app.search_results.get(sel)
            {
                navigate_to_entry(app, entry_idx);
            }
            app.searching = false;
            app.search_query.clear();
            app.search_results.clear();
        }
        KeyCode::Backspace => {
            app.search_query.pop();
            update_search(app);
        }
        KeyCode::Char(c) => {
            app.search_query.push(c);
            update_search(app);
        }
        KeyCode::Down => {
            if let Some(sel) = app.search_list_state.selected()
                && sel + 1 < app.search_results.len()
            {
                app.search_list_state.select(Some(sel + 1));
            }
        }
        KeyCode::Up => {
            if let Some(sel) = app.search_list_state.selected()
                && sel > 0
            {
                app.search_list_state.select(Some(sel - 1));
            }
        }
        _ => {}
    }
}

/// Re-runs the fuzzy search for the current query, keeping the top 20 hits.
fn update_search(app: &mut App) {
    app.search_results = fuzzy_search(&app.entries, &app.search_query);
    app.search_results.truncate(20);
    if !app.search_results.is_empty() {
        app.search_list_state.select(Some(0));
    } else {
        app.search_list_state.select(None);
    }
}

/// Jumps to the tab that owns a search result's category.
fn navigate_to_entry(app: &mut App, entry_idx: usize) {
    let entry = &app.entries[entry_idx];
    match entry.category {
        DocCategory::LanguageRef => app.tab = Tab::Language,
        DocCategory::Function | DocCategory::Type => {
            app.tab = Tab::Functions;
            app.func_pane = 1;
        }
    }
    app.detail_scroll = 0;
}

/// Handles `j`/Down for the focused pane of the active tab.
fn handle_nav_down(app: &mut App) {
    match app.tab {
        Tab::Language => app.lang_tree.move_down(),
        Tab::Functions => match app.func_pane {
            0 => {
                app.func_tree.move_down();
                app.update_func_list();
            }
            1 => {
                if let Some(sel) = app.func_list_state.selected()
                    && sel + 1 < app.func_list.len()
                {
                    app.func_list_state.select(Some(sel + 1));
                    app.detail_scroll = 0;
                }
            }
            _ => app.detail_scroll = app.detail_scroll.saturating_add(1),
        },
    }
}

/// Handles `k`/Up for the focused pane of the active tab.
fn handle_nav_up(app: &mut App) {
    match app.tab {
        Tab::Language => app.lang_tree.move_up(),
        Tab::Functions => match app.func_pane {
            0 => {
                app.func_tree.move_up();
                app.update_func_list();
            }
            1 => {
                if let Some(sel) = app.func_list_state.selected()
                    && sel > 0
                {
                    app.func_list_state.select(Some(sel - 1));
                    app.detail_scroll = 0;
                }
            }
            _ => app.detail_scroll = app.detail_scroll.saturating_sub(1),
        },
    }
}

/// Handles Enter: expands/collapses the focused tree node.
fn handle_enter(app: &mut App) {
    match app.tab {
        Tab::Language => app.lang_tree.toggle_expand(),
        Tab::Functions => {
            if app.func_pane == 0 {
                app.func_tree.toggle_expand();
                app.update_func_list();
            }
        }
    }
}

/// Handles Tab: cycles pane focus in the Functions tab.
fn handle_tab_cycle(app: &mut App) {
    match app.tab {
        Tab::Language => {}
        Tab::Functions => {
            app.func_pane = (app.func_pane + 1) % 3;
            app.detail_scroll = 0;
        }
    }
}

/// Handles `h`/Left: moves pane focus one pane to the left.
fn handle_pane_left(app: &mut App) {
    if app.tab == Tab::Functions && app.func_pane > 0 {
        app.func_pane -= 1;
        app.detail_scroll = 0;
    }
}

/// Handles `l`/Right: moves pane focus one pane to the right.
fn handle_pane_right(app: &mut App) {
    if app.tab == Tab::Functions && app.func_pane < 2 {
        app.func_pane += 1;
        app.detail_scroll = 0;
    }
}
