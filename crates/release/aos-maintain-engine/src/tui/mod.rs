//! Read-only full-screen cockpit for local package-maintenance state.
//!
//! Submodules:
//!
//! - [`draw`] renders the Ratatui inbox, retained-runs list, and detail panes.

mod draw;
#[cfg(test)]
mod tests;

use std::io;
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_package_maintenance::discovery::{AdvisoryKind, DiscoverySnapshotV1, UnitDiscovery};
use aos_package_maintenance::identity::RunId;
use aos_package_maintenance::run::PackageUpdateRunV1;
use aos_package_maintenance::workflow::DiscoveryDecision;
use crossterm::ExecutableCommand as _;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::widgets::ListState;

use self::draw::draw;

/// Opens the local cockpit and restores the terminal on every ordinary exit.
pub(super) async fn run(
    runs: Vec<PackageUpdateRunV1>,
    discovery: Option<DiscoverySnapshotV1>,
    selected_run: Option<&RunId>,
    warning_banner: Option<String>,
) -> Result<()> {
    let selected_run = selected_run.cloned();
    tokio::task::spawn_blocking(move || {
        run_blocking(runs, discovery, selected_run.as_ref(), warning_banner)
    })
    .await
    .context("maintenance cockpit task panicked")?
}

fn run_blocking(
    runs: Vec<PackageUpdateRunV1>,
    discovery: Option<DiscoverySnapshotV1>,
    selected_run: Option<&RunId>,
    warning_banner: Option<String>,
) -> Result<()> {
    let mut guard = TerminalGuard::enter()?;
    let mut app = App::new(runs, discovery, selected_run, warning_banner);
    loop {
        guard.terminal.draw(|frame| draw(frame, &mut app))?;
        if event::poll(Duration::from_millis(250))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
            && app.handle_key(key.code, key.modifiers)
        {
            break;
        }
    }
    Ok(())
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("enabling terminal raw mode")?;
        let mut stdout = io::stdout();
        if let Err(error) = stdout.execute(EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error).context("entering alternate screen");
        }
        let terminal = match Terminal::new(CrosstermBackend::new(stdout)) {
            Ok(terminal) => terminal,
            Err(error) => {
                let _ = disable_raw_mode();
                let _ = io::stdout().execute(LeaveAlternateScreen);
                return Err(error).context("initializing maintenance terminal");
            }
        };
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = self.terminal.backend_mut().execute(LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tab {
    Inbox,
    Runs,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InboxFilter {
    All,
    Outdated,
    Vulnerable,
    Unknown,
    Advisory,
}

impl InboxFilter {
    const fn next(self) -> Self {
        match self {
            Self::All => Self::Outdated,
            Self::Outdated => Self::Vulnerable,
            Self::Vulnerable => Self::Unknown,
            Self::Unknown => Self::Advisory,
            Self::Advisory => Self::All,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Outdated => "Outdated",
            Self::Vulnerable => "Vulnerable",
            Self::Unknown => "Unknown",
            Self::Advisory => "Advisory",
        }
    }

    fn matches(self, unit: &UnitDiscovery) -> bool {
        match self {
            Self::All => true,
            Self::Outdated => unit.decision == DiscoveryDecision::UpdateAvailable,
            Self::Vulnerable => unit
                .advisories
                .iter()
                .any(|finding| finding.kind == AdvisoryKind::VulnerableCurrent),
            Self::Unknown => unit.decision == DiscoveryDecision::Unknown,
            Self::Advisory => !unit.advisories.is_empty(),
        }
    }
}

struct App {
    tab: Tab,
    runs: Vec<PackageUpdateRunV1>,
    units: Vec<UnitDiscovery>,
    filtered_units: Vec<usize>,
    filter: InboxFilter,
    search_query: String,
    search_active: bool,
    warning_banner: Option<String>,
    run_state: ListState,
    inbox_state: ListState,
}

impl App {
    fn new(
        runs: Vec<PackageUpdateRunV1>,
        discovery: Option<DiscoverySnapshotV1>,
        selected_run: Option<&RunId>,
        warning_banner: Option<String>,
    ) -> Self {
        let units = discovery.map(|value| value.units).unwrap_or_default();
        let mut run_state = ListState::default();
        if !runs.is_empty() {
            let selected = selected_run
                .and_then(|id| runs.iter().position(|run| &run.run_id == id))
                .unwrap_or(0);
            run_state.select(Some(selected));
        }
        let mut app = Self {
            tab: selected_run.map_or(Tab::Inbox, |_| Tab::Runs),
            runs,
            units,
            filtered_units: Vec::new(),
            filter: InboxFilter::All,
            search_query: String::new(),
            search_active: false,
            warning_banner,
            run_state,
            inbox_state: ListState::default(),
        };
        app.recompute_filtered_units();
        app
    }

    /// Processes one key event and returns `true` when the user requested quit.
    fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> bool {
        if matches!((code, modifiers), (KeyCode::Char('c'), m) if m.contains(KeyModifiers::CONTROL))
        {
            return true;
        }

        if self.search_active {
            match code {
                KeyCode::Esc => {
                    self.search_query.clear();
                    self.search_active = false;
                    self.recompute_filtered_units();
                }
                KeyCode::Enter => {
                    self.search_active = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.recompute_filtered_units();
                }
                KeyCode::Char(ch) if !ch.is_control() && self.search_query.len() < 128 => {
                    self.search_query.push(ch);
                    self.recompute_filtered_units();
                }
                _ => {}
            }
            return false;
        }

        match code {
            KeyCode::Char('q') => return true,
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.recompute_filtered_units();
                } else {
                    return true;
                }
            }
            KeyCode::Char('1') => self.tab = Tab::Inbox,
            KeyCode::Char('2') => self.tab = Tab::Runs,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => self.next_tab(),
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => self.previous_tab(),
            KeyCode::Char('f') if self.tab == Tab::Inbox => self.cycle_filter(),
            KeyCode::Char('/') if self.tab == Tab::Inbox => {
                self.search_active = true;
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Home => self.select_first(),
            KeyCode::End => self.select_last(),
            _ => {}
        }
        false
    }

    fn cycle_filter(&mut self) {
        self.filter = self.filter.next();
        self.recompute_filtered_units();
    }

    fn recompute_filtered_units(&mut self) {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.filtered_units = self
            .units
            .iter()
            .enumerate()
            .filter(|(_, unit)| self.filter.matches(unit) && matches_search(unit, &query))
            .map(|(index, _)| index)
            .collect();

        if self.filtered_units.is_empty() {
            self.inbox_state.select(None);
        } else {
            let current = self.inbox_state.selected().unwrap_or(0);
            self.inbox_state
                .select(Some(current.min(self.filtered_units.len() - 1)));
        }
    }

    fn selected_unit(&self) -> Option<&UnitDiscovery> {
        let filtered_index = self.inbox_state.selected()?;
        let unit_index = *self.filtered_units.get(filtered_index)?;
        self.units.get(unit_index)
    }

    fn next_tab(&mut self) {
        self.tab = match self.tab {
            Tab::Inbox => Tab::Runs,
            Tab::Runs => Tab::Inbox,
        };
    }

    fn previous_tab(&mut self) {
        self.next_tab();
    }

    fn move_selection(&mut self, delta: isize) {
        let (state, length) = match self.tab {
            Tab::Inbox => (&mut self.inbox_state, self.filtered_units.len()),
            Tab::Runs => (&mut self.run_state, self.runs.len()),
        };
        if length == 0 {
            return;
        }
        let current = state.selected().unwrap_or(0);
        state.select(Some(current.saturating_add_signed(delta).min(length - 1)));
    }

    fn select_first(&mut self) {
        match self.tab {
            Tab::Inbox => self
                .inbox_state
                .select((!self.filtered_units.is_empty()).then_some(0)),
            Tab::Runs => self.run_state.select((!self.runs.is_empty()).then_some(0)),
        }
    }

    fn select_last(&mut self) {
        match self.tab {
            Tab::Inbox => self
                .inbox_state
                .select(self.filtered_units.len().checked_sub(1)),
            Tab::Runs => self.run_state.select(self.runs.len().checked_sub(1)),
        }
    }
}

fn matches_search(unit: &UnitDiscovery, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    if unit.unit_id.to_ascii_lowercase().contains(query_lower) {
        return true;
    }
    if unit.components.iter().any(|component| {
        component.selected.as_ref().is_some_and(|version| {
            version
                .comparison_version
                .to_ascii_lowercase()
                .contains(query_lower)
                || version
                    .upstream_id
                    .to_ascii_lowercase()
                    .contains(query_lower)
        })
    }) {
        return true;
    }
    unit.advisories.iter().any(|finding| {
        finding.project.to_ascii_lowercase().contains(query_lower)
            || advisory_kind_name(finding.kind).contains(query_lower)
            || finding
                .candidate_versions
                .iter()
                .any(|version| version.to_ascii_lowercase().contains(query_lower))
    })
}

fn advisory_kind_name(kind: AdvisoryKind) -> &'static str {
    match kind {
        AdvisoryKind::NewerVersion => "newer",
        AdvisoryKind::VulnerableCurrent => "vulnerable",
        AdvisoryKind::LicenseChange => "license-change",
    }
}
