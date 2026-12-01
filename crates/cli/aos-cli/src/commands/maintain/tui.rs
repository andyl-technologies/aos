//! Read-only full-screen cockpit for local package-maintenance state.

use std::io;
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_package_maintenance::discovery::{AdvisoryKind, DiscoverySnapshotV1, UnitDiscovery};
use aos_package_maintenance::identity::RunId;
use aos_package_maintenance::presentation::escape_terminal;
use aos_package_maintenance::run::PackageUpdateRunV1;
use aos_package_maintenance::workflow::{DiscoveryDecision, RunState};
use crossterm::ExecutableCommand as _;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap};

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

fn draw(frame: &mut ratatui::Frame<'_>, app: &mut App) {
    let mut constraints = vec![Constraint::Length(3)];
    if app.warning_banner.is_some() {
        constraints.push(Constraint::Length(3));
    }
    constraints.push(Constraint::Min(8));
    constraints.push(Constraint::Length(2));

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(frame.area());
    let selected = match app.tab {
        Tab::Inbox => 0,
        Tab::Runs => 1,
    };
    let tabs = Tabs::new(["1  Update inbox", "2  Active & retained runs"])
        .select(selected)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" AOS Maintainer "),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, sections[0]);

    let (body_index, help_index) = if let Some(warning) = &app.warning_banner {
        let banner = Paragraph::new(Line::styled(
            escape_terminal(warning, 512),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" Snapshot Warning "),
        )
        .wrap(Wrap { trim: false });
        frame.render_widget(banner, sections[1]);
        (2, 3)
    } else {
        (1, 2)
    };

    match app.tab {
        Tab::Inbox => draw_inbox(frame, sections[body_index], app),
        Tab::Runs => draw_runs(frame, sections[body_index], app),
    }

    let help_line = if app.search_active {
        Line::from(vec![
            Span::styled(" /", Style::default().fg(Color::Yellow)),
            Span::styled(
                escape_terminal(&app.search_query, 128),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("_   ", Style::default().fg(Color::Yellow)),
            Span::styled("Enter", Style::default().fg(Color::Cyan)),
            Span::raw(" apply   "),
            Span::styled("Esc", Style::default().fg(Color::Cyan)),
            Span::raw(" clear"),
        ])
    } else {
        Line::from(vec![
            Span::styled(" j/k ", Style::default().fg(Color::Cyan)),
            Span::raw("move   "),
            Span::styled(" f ", Style::default().fg(Color::Cyan)),
            Span::raw("filter   "),
            Span::styled(" / ", Style::default().fg(Color::Cyan)),
            Span::raw("search   "),
            Span::styled(" tab/h/l ", Style::default().fg(Color::Cyan)),
            Span::raw("switch view   "),
            Span::styled(" q ", Style::default().fg(Color::Cyan)),
            Span::raw("quit   read-only"),
        ])
    };
    frame.render_widget(Paragraph::new(help_line), sections[help_index]);
}

fn draw_inbox(frame: &mut ratatui::Frame<'_>, area: Rect, app: &mut App) {
    let panes = split_panes(area);
    let items = app
        .filtered_units
        .iter()
        .filter_map(|index| app.units.get(*index))
        .map(|unit| {
            let (symbol, color) = discovery_badge(unit.decision);
            let mut spans = vec![
                Span::styled(format!(" {symbol} "), Style::default().fg(color)),
                Span::raw(escape_terminal(&unit.unit_id, 256)),
            ];
            if unit
                .advisories
                .iter()
                .any(|finding| finding.kind == AdvisoryKind::VulnerableCurrent)
            {
                spans.push(Span::styled(" [VULN]", Style::default().fg(Color::Red)));
            } else if unit
                .advisories
                .iter()
                .any(|finding| finding.kind == AdvisoryKind::LicenseChange)
            {
                spans.push(Span::styled(" [LIC]", Style::default().fg(Color::Yellow)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect::<Vec<_>>();
    let title = if app.search_query.is_empty() {
        format!(
            " Inbox [{}] · {}/{} units ",
            app.filter.label(),
            app.filtered_units.len(),
            app.units.len()
        )
    } else {
        format!(
            " Inbox [{} · /{}] · {}/{} units ",
            app.filter.label(),
            escape_terminal(&app.search_query, 32),
            app.filtered_units.len(),
            app.units.len()
        )
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("›");
    frame.render_stateful_widget(list, panes[0], &mut app.inbox_state);

    let detail = app.selected_unit().map(inbox_detail).unwrap_or_else(|| {
        if app.units.is_empty() {
            Text::from("No cached discovery. Run `aos maintain scan`.")
        } else {
            Text::from("No units match the active filter or search query.")
        }
    });
    frame.render_widget(
        Paragraph::new(detail)
            .block(Block::default().borders(Borders::ALL).title(" Selection "))
            .wrap(Wrap { trim: false }),
        panes[1],
    );
}

fn draw_runs(frame: &mut ratatui::Frame<'_>, area: Rect, app: &mut App) {
    let panes = split_panes(area);
    let active = app
        .runs
        .iter()
        .filter(|run| !run.state.is_terminal())
        .count();
    let items = app
        .runs
        .iter()
        .map(|run| {
            let (symbol, color) = run_badge(run.state);
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {symbol} "), Style::default().fg(color)),
                Span::raw(short_identity(run.run_id.as_str())),
                Span::styled(
                    format!("  {}", run_state_name(run.state)),
                    Style::default().fg(Color::Gray),
                ),
            ]))
        })
        .collect::<Vec<_>>();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Runs · {active} active / {} retained ",
            app.runs.len()
        )))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("›");
    frame.render_stateful_widget(list, panes[0], &mut app.run_state);

    let detail = app
        .run_state
        .selected()
        .and_then(|index| app.runs.get(index))
        .map(run_detail)
        .unwrap_or_else(|| Text::from("No retained maintenance runs."));
    frame.render_widget(
        Paragraph::new(detail)
            .block(Block::default().borders(Borders::ALL).title(" Run detail "))
            .wrap(Wrap { trim: false }),
        panes[1],
    );
}

fn split_panes(area: Rect) -> std::rc::Rc<[Rect]> {
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(43), Constraint::Percentage(57)])
        .split(area)
}

fn inbox_detail(unit: &UnitDiscovery) -> Text<'static> {
    let target = unit
        .components
        .iter()
        .filter_map(|component| component.selected.as_ref())
        .map(|version| escape_terminal(&version.comparison_version, 128))
        .collect::<Vec<_>>()
        .join(", ");
    let mut lines = vec![
        Line::styled(
            escape_terminal(&unit.unit_id, 256),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Line::raw(""),
        labeled("Decision", discovery_name(unit.decision)),
        labeled("Candidate", if target.is_empty() { "-" } else { &target }),
        labeled("Components", &unit.components.len().to_string()),
    ];
    if !unit.advisories.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "Advisories",
            Style::default().add_modifier(Modifier::BOLD),
        ));
        for finding in &unit.advisories {
            let color = match finding.kind {
                AdvisoryKind::VulnerableCurrent => Color::Red,
                AdvisoryKind::LicenseChange => Color::Yellow,
                AdvisoryKind::NewerVersion => Color::Cyan,
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("• {} ", advisory_kind_name(finding.kind)),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "{}:{} (current {})",
                    escape_terminal(&finding.provider, 64),
                    escape_terminal(&finding.project, 128),
                    escape_terminal(&finding.current_version, 128),
                )),
            ]));
            if !finding.candidate_versions.is_empty() {
                let candidates = finding
                    .candidate_versions
                    .iter()
                    .map(|value| escape_terminal(value, 64))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(Line::raw(format!("  candidates: {candidates}")));
            }
            if finding.kind == AdvisoryKind::LicenseChange
                || !finding.current_licenses.is_empty()
                || !finding.candidate_licenses.is_empty()
            {
                let from = if finding.current_licenses.is_empty() {
                    "-".to_string()
                } else {
                    finding
                        .current_licenses
                        .iter()
                        .map(|value| escape_terminal(value, 64))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let to = if finding.candidate_licenses.is_empty() {
                    "-".to_string()
                } else {
                    finding
                        .candidate_licenses
                        .iter()
                        .map(|value| escape_terminal(value, 64))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                lines.push(Line::raw(format!("  licenses:   {from} -> {to}")));
            }
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        inbox_hint(unit),
        Style::default().fg(Color::Cyan),
    ));
    Text::from(lines)
}

fn run_detail(run: &PackageUpdateRunV1) -> Text<'static> {
    let next = next_step(run.state, &run.run_id);
    Text::from(vec![
        Line::styled(
            run.run_id.to_string(),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Line::raw(""),
        labeled("State", run_state_name(run.state)),
        labeled("Attempt", &run.attempt.to_string()),
        labeled("Branch", &run.branch),
        labeled("Worktree", &run.worktree),
        Line::raw(""),
        Line::styled("Next", Style::default().fg(Color::Gray)),
        Line::raw(next),
    ])
}

fn labeled(label: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<12}"), Style::default().fg(Color::Gray)),
        Span::raw(value.to_string()),
    ])
}

fn inbox_hint(unit: &UnitDiscovery) -> String {
    match unit.decision {
        DiscoveryDecision::UpdateAvailable => format!("aos maintain plan {}", unit.unit_id),
        DiscoveryDecision::Current => "No action needed.".to_string(),
        DiscoveryDecision::Unknown => {
            "Refresh or investigate incomplete upstream evidence.".to_string()
        }
        DiscoveryDecision::Quarantined => {
            "Investigate conflicting upstream identity evidence.".to_string()
        }
    }
}

fn next_step(state: RunState, run: &RunId) -> String {
    match state {
        RunState::WorktreeReady | RunState::Materializing | RunState::PolicyValid => {
            format!("aos maintain resume {run}")
        }
        RunState::QuickGated => format!("aos maintain accept {run}"),
        RunState::Repairing => format!("aos maintain repair {run}"),
        RunState::CandidateAccepted => format!("aos maintain commit {run}"),
        RunState::Committed => format!("aos maintain test {run} --final"),
        RunState::FinalGated => format!("aos maintain prepare-pr {run}"),
        RunState::ReadyForPr => {
            format!("aos maintain publish-pr {run} --expected-remote-head absent")
        }
        RunState::PrPublished
        | RunState::AwaitingRemoteAuthorization
        | RunState::MergeEligibleObserved => format!("aos maintain observe-pr {run}"),
        RunState::MergedObserved => format!("aos maintain handoff {run}"),
        _ => "No automatic next action from this state.".to_string(),
    }
}

fn advisory_kind_name(kind: AdvisoryKind) -> &'static str {
    match kind {
        AdvisoryKind::NewerVersion => "newer",
        AdvisoryKind::VulnerableCurrent => "vulnerable",
        AdvisoryKind::LicenseChange => "license-change",
    }
}

fn short_identity(value: &str) -> String {
    value.chars().take(18).collect()
}

fn discovery_badge(decision: DiscoveryDecision) -> (&'static str, Color) {
    match decision {
        DiscoveryDecision::Current => ("●", Color::Green),
        DiscoveryDecision::UpdateAvailable => ("↑", Color::Cyan),
        DiscoveryDecision::Unknown => ("?", Color::Yellow),
        DiscoveryDecision::Quarantined => ("!", Color::Red),
    }
}

fn run_badge(state: RunState) -> (&'static str, Color) {
    match state {
        RunState::ReleaseHandoff | RunState::NoChange => ("●", Color::Green),
        RunState::BlockedHuman | RunState::Repairing => ("◆", Color::Yellow),
        RunState::Quarantined | RunState::Failed | RunState::Rejected => ("!", Color::Red),
        RunState::Abandoned | RunState::Superseded => ("○", Color::DarkGray),
        _ => ("●", Color::Cyan),
    }
}

fn discovery_name(decision: DiscoveryDecision) -> &'static str {
    match decision {
        DiscoveryDecision::Current => "current",
        DiscoveryDecision::UpdateAvailable => "update available",
        DiscoveryDecision::Unknown => "upstream unknown",
        DiscoveryDecision::Quarantined => "quarantined",
    }
}

fn run_state_name(state: RunState) -> &'static str {
    match state {
        RunState::Observed => "observed",
        RunState::Selected => "selected",
        RunState::Planned => "planned",
        RunState::WorktreeReady => "worktree ready",
        RunState::Materializing => "materializing",
        RunState::PolicyValid => "policy valid",
        RunState::QuickGated => "quick gates passed",
        RunState::Repairing => "repair awaiting review",
        RunState::CandidateAccepted => "candidate accepted",
        RunState::Committed => "candidate committed",
        RunState::FinalGated => "final gates passed",
        RunState::ReadyForPr => "ready for PR",
        RunState::PrPublished => "PR published",
        RunState::AwaitingRemoteAuthorization => "awaiting remote authorization",
        RunState::MergeEligibleObserved => "merge eligible",
        RunState::MergedObserved => "merge observed",
        RunState::ReleaseHandoff => "release handoff",
        RunState::NoChange => "no change",
        RunState::Superseded => "superseded",
        RunState::BlockedHuman => "blocked on maintainer",
        RunState::Quarantined => "quarantined",
        RunState::Rejected => "rejected",
        RunState::Abandoned => "abandoned",
        RunState::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aos_core::Sha256Digest;
    use aos_package_maintenance::DISCOVERY_SNAPSHOT_V1;
    use aos_package_maintenance::discovery::{AdvisoryFinding, ComponentDiscovery};
    use aos_package_maintenance::inventory::ComponentVersion;

    use super::*;

    fn fixture_snapshot() -> DiscoverySnapshotV1 {
        DiscoverySnapshotV1 {
            schema: DISCOVERY_SNAPSHOT_V1.to_string(),
            inventory_envelope_digest: Sha256Digest::of_bytes(b"inv"),
            observations: BTreeMap::new(),
            units: vec![
                UnitDiscovery {
                    unit_id: "curl-8".to_string(),
                    decision: DiscoveryDecision::UpdateAvailable,
                    components: vec![ComponentDiscovery {
                        component: "main".to_string(),
                        decision: DiscoveryDecision::UpdateAvailable,
                        selected: Some(ComponentVersion {
                            upstream_id: "curl-8_12_1".to_string(),
                            comparison_version: "8.12.1".to_string(),
                        }),
                        rejected: Vec::new(),
                    }],
                    advisories: vec![AdvisoryFinding {
                        component: "main".to_string(),
                        provider: "repology".to_string(),
                        project: "curl".to_string(),
                        kind: AdvisoryKind::VulnerableCurrent,
                        current_version: "8.12.0".to_string(),
                        candidate_versions: vec!["8.12.1".to_string()],
                        current_licenses: Vec::new(),
                        candidate_licenses: Vec::new(),
                    }],
                },
                UnitDiscovery {
                    unit_id: "openssl-3".to_string(),
                    decision: DiscoveryDecision::Current,
                    components: Vec::new(),
                    advisories: vec![AdvisoryFinding {
                        component: "main".to_string(),
                        provider: "repology".to_string(),
                        project: "openssl".to_string(),
                        kind: AdvisoryKind::LicenseChange,
                        current_version: "3.4.0".to_string(),
                        candidate_versions: vec!["3.4.1".to_string()],
                        current_licenses: vec!["Apache-2.0".to_string()],
                        candidate_licenses: vec!["GPL-3.0-only".to_string()],
                    }],
                },
                UnitDiscovery {
                    unit_id: "zlib-1".to_string(),
                    decision: DiscoveryDecision::Unknown,
                    components: Vec::new(),
                    advisories: Vec::new(),
                },
            ],
            evaluated_at_unix: 100,
        }
    }

    #[test]
    fn filter_cycling_and_live_search_narrow_inbox_units() {
        let mut app = App::new(Vec::new(), Some(fixture_snapshot()), None, None);
        assert_eq!(app.filter, InboxFilter::All);
        assert_eq!(app.filtered_units.len(), 3);

        // f: All -> Outdated -> Vulnerable -> Unknown -> Advisory -> All
        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(app.filter, InboxFilter::Outdated);
        assert_eq!(app.filtered_units.len(), 1);
        assert_eq!(
            app.selected_unit().map(|u| u.unit_id.as_str()),
            Some("curl-8")
        );

        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(app.filter, InboxFilter::Vulnerable);
        assert_eq!(app.filtered_units.len(), 1);
        assert_eq!(
            app.selected_unit().map(|u| u.unit_id.as_str()),
            Some("curl-8")
        );

        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(app.filter, InboxFilter::Unknown);
        assert_eq!(app.filtered_units.len(), 1);
        assert_eq!(
            app.selected_unit().map(|u| u.unit_id.as_str()),
            Some("zlib-1")
        );

        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(app.filter, InboxFilter::Advisory);
        assert_eq!(app.filtered_units.len(), 2);

        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(app.filter, InboxFilter::All);
        assert_eq!(app.filtered_units.len(), 3);

        // `/` enters live search and filters by unit id or advisory project.
        app.handle_key(KeyCode::Char('/'), KeyModifiers::NONE);
        assert!(app.search_active);
        for ch in "openssl".chars() {
            app.handle_key(KeyCode::Char(ch), KeyModifiers::NONE);
        }
        assert_eq!(app.filtered_units.len(), 1);
        assert_eq!(
            app.selected_unit().map(|u| u.unit_id.as_str()),
            Some("openssl-3")
        );

        // Enter confirms search; Esc clears query without quitting.
        app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
        assert!(!app.search_active);
        assert!(!app.handle_key(KeyCode::Esc, KeyModifiers::NONE));
        assert!(app.search_query.is_empty());
        assert_eq!(app.filtered_units.len(), 3);
    }

    #[test]
    fn inbox_detail_renders_vulnerable_and_license_change_advisories() {
        let snapshot = fixture_snapshot();
        let vuln_text = inbox_detail(&snapshot.units[0]).to_string();
        assert!(vuln_text.contains("vulnerable"));
        assert!(vuln_text.contains("repology:curl"));
        assert!(vuln_text.contains("8.12.1"));

        let lic_text = inbox_detail(&snapshot.units[1]).to_string();
        assert!(lic_text.contains("license-change"));
        assert!(lic_text.contains("repology:openssl"));
        assert!(lic_text.contains("Apache-2.0 -> GPL-3.0-only"));
    }

    #[test]
    fn next_step_guides_ready_and_published_runs_accurately() -> Result<()> {
        let run_id = RunId::parse("run-fixture")?;
        assert_eq!(
            next_step(RunState::ReadyForPr, &run_id),
            "aos maintain publish-pr run-fixture --expected-remote-head absent"
        );
        assert_eq!(
            next_step(RunState::PrPublished, &run_id),
            "aos maintain observe-pr run-fixture"
        );
        assert_eq!(
            next_step(RunState::MergeEligibleObserved, &run_id),
            "aos maintain observe-pr run-fixture"
        );
        Ok(())
    }
}
