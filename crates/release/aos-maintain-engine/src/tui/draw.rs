//! Ratatui rendering for the package-maintenance inbox and runs views.

use aos_package_maintenance::discovery::{AdvisoryKind, UnitDiscovery};
use aos_package_maintenance::identity::RunId;
use aos_package_maintenance::presentation::escape_terminal;
use aos_package_maintenance::run::PackageUpdateRunV1;
use aos_package_maintenance::workflow::{DiscoveryDecision, RunState};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Tabs, Wrap};

use super::{App, Tab, advisory_kind_name};

pub(super) fn draw(frame: &mut ratatui::Frame<'_>, app: &mut App) {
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

pub(super) fn inbox_detail(unit: &UnitDiscovery) -> Text<'static> {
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

pub(super) fn next_step(state: RunState, run: &RunId) -> String {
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
