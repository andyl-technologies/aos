//! `terrane` — client command-line interface for the Terrane content-addressed
//! tree store (`Terrane.Cli`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fmt::Write as _;
use std::process::ExitCode;

use terrane_cli::{
    ArgSpec, Arity, COMMANDS, CommandSpec, Failure, FlagSpec, GLOBAL_FLAGS, Kind, choose, execute,
    parse,
};

fn kind_placeholder(kind: Kind) -> &'static str {
    match kind {
        Kind::View => "VIEW",
        Kind::Rev => "REV",
        Kind::Digest => "DIGEST",
        Kind::Ref => "REF",
        Kind::RefPath => "NAME",
        Kind::TreePath => "PATH",
        Kind::StoreUrl => "URL",
        Kind::Domain => "DOMAIN",
        Kind::Path => "PATH",
        Kind::Policy => "POLICY",
        Kind::Number => "NUMBER",
        Kind::Grant => "PATTERN=VERBS",
        Kind::Pattern => "PATTERN",
        Kind::Freshness => "FRESHNESS",
        Kind::Selector => "SPEC",
        Kind::Claim => "KEY=VALUE",
        Kind::Provenance => "SCOPE.KEY=VALUE",
        Kind::Text => "TEXT",
    }
}

fn format_arg(arg: &ArgSpec) -> String {
    let upper = arg.field.to_ascii_uppercase();
    match arg.arity {
        Arity::One => format!("<{upper}>"),
        Arity::Optional => format!("[{upper}]"),
        Arity::Many => format!("[{upper}...]"),
    }
}

fn format_flag_line(flag: &FlagSpec) -> String {
    let mut spec = format!("--{}", flag.long);
    if let Some(kind) = flag.value {
        let _ = write!(spec, " <{}>", kind_placeholder(kind));
    }
    let mut tags = Vec::new();
    if flag.required {
        tags.push("required");
    }
    if flag.many {
        tags.push("repeatable");
    }
    if tags.is_empty() {
        format!("  {spec}")
    } else {
        format!("  {spec} ({})", tags.join(", "))
    }
}

fn render_global_help() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "terrane {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "Client CLI for the Terrane content-addressed tree store."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Usage:");
    let _ = writeln!(out, "  terrane <command> [args...] [flags...]");
    let _ = writeln!(out, "  terrane <command> --help");
    let _ = writeln!(out, "  terrane --help | -h");
    let _ = writeln!(out, "  terrane --version | -V");
    let _ = writeln!(out);
    let _ = writeln!(out, "Commands:");
    for cmd in COMMANDS {
        let mut line = format!("  {}", cmd.words.join(" "));
        for arg in cmd.args {
            line.push(' ');
            line.push_str(&format_arg(arg));
        }
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Global flags:");
    for flag in GLOBAL_FLAGS {
        let _ = writeln!(out, "{}", format_flag_line(flag));
    }
    out
}

fn render_command_help(cmd: &CommandSpec) -> String {
    let mut out = String::new();
    let name = cmd.words.join(" ");
    let mut usage = format!("terrane {name}");
    for arg in cmd.args {
        usage.push(' ');
        usage.push_str(&format_arg(arg));
    }
    usage.push_str(" [flags...]");

    let _ = writeln!(out, "Usage:");
    let _ = writeln!(out, "  {usage}");
    if !cmd.flags.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Command flags:");
        for flag in cmd.flags {
            let _ = writeln!(out, "{}", format_flag_line(flag));
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Global flags:");
    for flag in GLOBAL_FLAGS {
        let _ = writeln!(out, "{}", format_flag_line(flag));
    }
    out
}

fn render_version() -> String {
    format!("terrane {}", env!("CARGO_PKG_VERSION"))
}

/// Checks for top-level or per-command `--help`/`-h` and `--version`/`-V`
/// flags (stopping at bare `--`) before handing off to the strict `Terrane.Cli`
/// parser.
fn maybe_meta_output(args: &[String]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    let pre_double_dash = match args.iter().position(|t| t == "--") {
        Some(pos) => &args[..pos],
        None => args,
    };

    if pre_double_dash.len() == 1 && matches!(pre_double_dash[0].as_str(), "--version" | "-V") {
        return Some(render_version());
    }

    if pre_double_dash
        .iter()
        .any(|t| matches!(t.as_str(), "--help" | "-h"))
    {
        let non_help: Vec<String> = pre_double_dash
            .iter()
            .filter(|t| !matches!(t.as_str(), "--help" | "-h"))
            .cloned()
            .collect();
        if let Ok((cmd, _)) = choose(&non_help) {
            return Some(render_command_help(cmd));
        }
        return Some(render_global_help());
    }

    None
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(meta) = maybe_meta_output(&args) {
        print!("{meta}");
        if !meta.ends_with('\n') {
            println!();
        }
        return ExitCode::SUCCESS;
    }

    let invocation = match parse(&args) {
        Ok(inv) => inv,
        Err(err) => {
            let (code, about) = err.code();
            if about.is_empty() {
                eprintln!("terrane: {code}");
            } else {
                eprintln!("terrane: {code}: {}", about.join(" "));
            }
            return ExitCode::from(Failure::Usage.status());
        }
    };

    match execute(&invocation).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("terrane: {}", err.message);
            ExitCode::from(err.failure.status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn help_and_version_flags_render_expected_text() {
        let ver = maybe_meta_output(&s(&["--version"]));
        assert_eq!(
            ver.as_deref(),
            Some(concat!("terrane ", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(maybe_meta_output(&s(&["-V"])), ver);

        let top = maybe_meta_output(&s(&["--help"])).unwrap_or_default();
        assert!(top.contains("Usage:"));
        assert!(top.contains("commit <DIR>"));
        assert!(top.contains("--store <URL>"));
        assert_eq!(
            maybe_meta_output(&s(&["-h"])).as_deref(),
            Some(top.as_str())
        );

        let commit_help = maybe_meta_output(&s(&["commit", "--help"])).unwrap_or_default();
        assert!(commit_help.contains("terrane commit <DIR>"));
        assert!(commit_help.contains("--message <TEXT>"));

        let two_word_help = maybe_meta_output(&s(&["token", "issue", "-h"])).unwrap_or_default();
        assert!(two_word_help.contains("terrane token issue"));
        assert!(two_word_help.contains("--subject <TEXT>"));

        // `--help` after `--` is a literal positional argument (e.g., job command).
        assert!(
            maybe_meta_output(&s(&["job", "run", "j", "heads/main", "--", "--help"])).is_none()
        );
    }
}
