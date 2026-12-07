//! Unified diff generation and human-readable presentation for `aos maintain migrate`.

use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::escape_terminal;

use super::{FileStatus, MigrateReport};

pub(super) fn unified_diff(path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }

    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();

    // Trim shared prefix and suffix to keep LCS memory small even on long recipes.
    let prefix_len = old_lines
        .iter()
        .zip(new_lines.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let old_rem = old_lines.len().saturating_sub(prefix_len);
    let new_rem = new_lines.len().saturating_sub(prefix_len);
    let suffix_len = old_lines[prefix_len..]
        .iter()
        .rev()
        .zip(new_lines[prefix_len..].iter().rev())
        .take(old_rem.min(new_rem))
        .take_while(|(left, right)| left == right)
        .count();

    let old_mid = &old_lines[prefix_len..old_lines.len() - suffix_len];
    let new_mid = &new_lines[prefix_len..new_lines.len() - suffix_len];

    #[derive(Clone, Copy)]
    enum DiffOp<'a> {
        Equal(&'a str),
        Delete(&'a str),
        Insert(&'a str),
    }

    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    for line in &old_lines[..prefix_len] {
        ops.push(DiffOp::Equal(line));
    }

    // Standard DP LCS on the changed middle window.
    let rows = old_mid.len();
    let cols = new_mid.len();
    let mut table = vec![0_usize; (rows + 1) * (cols + 1)];
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            table[i * (cols + 1) + j] = if old_mid[i] == new_mid[j] {
                table[(i + 1) * (cols + 1) + (j + 1)] + 1
            } else {
                table[(i + 1) * (cols + 1) + j].max(table[i * (cols + 1) + (j + 1)])
            };
        }
    }

    let (mut i, mut j) = (0_usize, 0_usize);
    while i < rows && j < cols {
        if old_mid[i] == new_mid[j] {
            ops.push(DiffOp::Equal(old_mid[i]));
            i += 1;
            j += 1;
        } else if table[(i + 1) * (cols + 1) + j] >= table[i * (cols + 1) + (j + 1)] {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    }
    while i < rows {
        ops.push(DiffOp::Delete(old_mid[i]));
        i += 1;
    }
    while j < cols {
        ops.push(DiffOp::Insert(new_mid[j]));
        j += 1;
    }

    for line in &old_lines[old_lines.len() - suffix_len..] {
        ops.push(DiffOp::Equal(line));
    }

    // Group non-equal operations into hunks with 3 lines of context.
    const CONTEXT: usize = 3;
    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(index, op)| (!matches!(op, DiffOp::Equal(_))).then_some(index))
        .collect();
    if changed_indices.is_empty() {
        return String::new();
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for index in changed_indices {
        let start = index.saturating_sub(CONTEXT);
        let end = (index + CONTEXT + 1).min(ops.len());
        if let Some(last) = hunks.last_mut()
            && start <= last.1
        {
            last.1 = end;
            continue;
        }
        hunks.push((start, end));
    }

    let mut output = String::new();
    output.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
    for (hunk_start, hunk_end) in hunks {
        let old_start = ops[..hunk_start]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Insert(_)))
            .count()
            + 1;
        let new_start = ops[..hunk_start]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Delete(_)))
            .count()
            + 1;
        let old_count = ops[hunk_start..hunk_end]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Insert(_)))
            .count();
        let new_count = ops[hunk_start..hunk_end]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Delete(_)))
            .count();

        output.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[hunk_start..hunk_end] {
            match op {
                DiffOp::Equal(line) => {
                    output.push(' ');
                    output.push_str(line);
                    output.push('\n');
                }
                DiffOp::Delete(line) => {
                    output.push('-');
                    output.push_str(line);
                    output.push('\n');
                }
                DiffOp::Insert(line) => {
                    output.push('+');
                    output.push_str(line);
                    output.push('\n');
                }
            }
        }
    }

    output
}

pub(super) fn render_human(report: &MigrateReport, screen_reader: bool, printer: &Printer) {
    let title = if screen_reader {
        "AOS package maintenance migrate"
    } else {
        "AOS Package Maintenance Migrate"
    };
    printer.header(title);
    printer.kv("Mode", report.mode);
    printer.kv("Status", &report.status);
    if let Some(provider) = &report.provider {
        printer.kv("Provider", provider);
    }
    printer.kv("Targets", &report.files.len().to_string());

    printer.plain("");
    for file in &report.files {
        let label = file.path.as_deref().unwrap_or(file.target.as_str());
        let status = match file.status {
            FileStatus::Preview => "preview",
            FileStatus::Migrated => "migrated",
            FileStatus::AlreadyMigrated => "already-migrated",
            FileStatus::NeedsMigration => "needs-migration",
            FileStatus::Unsupported => "unsupported",
            FileStatus::Error => "error",
        };
        let mut summary = format!("{}  status={status}", escape_terminal(label, 512));
        if let Some(helper) = &file.helper {
            summary.push_str(&format!("  helper={helper}"));
        }
        if let Some(provider) = &file.provider {
            summary.push_str(&format!("  provider={provider}"));
        }
        if let Some(unit_id) = &file.unit_id {
            summary.push_str(&format!("  unit={}", escape_terminal(unit_id, 128)));
        }
        if let Some(version) = &file.version {
            summary.push_str(&format!("  version={}", escape_terminal(version, 64)));
        }
        printer.plain(&summary);
        if let Some(error) = &file.error {
            printer.error(&format!("  {}", escape_terminal(error, 1024)));
        }
        for warning in &file.warnings {
            printer.warning(&format!("  {}", escape_terminal(warning, 1024)));
        }
    }

    if !report.patch.is_empty() && report.mode == "preview" {
        printer.plain("");
        printer.header("Patch");
        for line in report.patch.lines() {
            printer.plain(&escape_terminal(line, 4096));
        }
    }
}

