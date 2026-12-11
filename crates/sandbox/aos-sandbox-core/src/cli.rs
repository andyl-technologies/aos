//! Command-line command table, unambiguous prefix resolution, and argument parsers.
//!
//! Mirrors `Sandbox.Cli`. Commands may be abbreviated to any unambiguous prefix
//! at each word level; flags are always long (`--name`, `--name=value`, or
//! `--name value`) and are never abbreviated.

use crate::addr::{Cidr, LOCALHOST, parse_dotted};
use crate::authz::Share;
use crate::spec::{Proto, Publish, valid_env_name, valid_env_value, valid_port, valid_store_path};
use crate::text::{parse_number, valid_name, valid_path};

/// Parses a byte size with optional binary suffix `K`, `M`, `G`, or `T`.
#[must_use]
pub fn parse_size(raw: &str) -> Option<u64> {
    if let Some(digits) = raw.strip_suffix('K') {
        parse_number(digits)?.checked_mul(1_024)
    } else if let Some(digits) = raw.strip_suffix('M') {
        parse_number(digits)?.checked_mul(1_048_576)
    } else if let Some(digits) = raw.strip_suffix('G') {
        parse_number(digits)?.checked_mul(1_073_741_824)
    } else if let Some(digits) = raw.strip_suffix('T') {
        parse_number(digits)?.checked_mul(1_099_511_627_776)
    } else {
        parse_number(raw)
    }
}

/// Network rule target as typed on the CLI (sandbox still named by label or ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTarget {
    /// IPv4 CIDR range.
    Cidr(Cidr),
    /// Non-reserved internet addresses.
    Internet,
    /// Another sandbox by name.
    Sandbox(String),
}

/// Network allow/deny rule as parsed from CLI syntax (`DEST[:PORT][/tcp|/udp]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleArg {
    /// Rule destination.
    pub target: RuleTarget,
    /// Optional destination port.
    pub port: Option<u32>,
    /// Optional transport protocol.
    pub proto: Option<Proto>,
}

fn split_proto(raw: &str) -> (&str, Option<Proto>) {
    if let Some(rest) = raw.strip_suffix("/tcp") {
        (rest, Some(Proto::Tcp))
    } else if let Some(rest) = raw.strip_suffix("/udp") {
        (rest, Some(Proto::Udp))
    } else {
        (raw, None)
    }
}

fn parse_opt_port(raw: Option<&str>) -> Option<Option<u32>> {
    match raw {
        None => Some(None),
        Some(digits) => {
            let num = parse_number(digits)?;
            let port = u32::try_from(num).ok()?;
            if valid_port(port) {
                Some(Some(port))
            } else {
                None
            }
        }
    }
}

/// Parses a CLI network rule (`DEST[:PORT][/tcp|/udp]`).
#[must_use]
pub fn parse_rule(raw: &str) -> Option<RuleArg> {
    let (body, proto) = split_proto(raw);
    let (target, tail): (Option<RuleTarget>, Option<&str>) = match body.split_once(':') {
        Some((head, rest)) => {
            if head == "sandbox" {
                let (name, tail) = match rest.split_once(':') {
                    Some((n, t)) => (n, Some(t)),
                    None => (rest, None),
                };
                let target = if valid_name(name) {
                    Some(RuleTarget::Sandbox(name.to_string()))
                } else {
                    None
                };
                (target, tail)
            } else if head == "internet" {
                (Some(RuleTarget::Internet), Some(rest))
            } else {
                (Cidr::parse(head).map(RuleTarget::Cidr), Some(rest))
            }
        }
        None => {
            if body == "internet" {
                (Some(RuleTarget::Internet), None)
            } else {
                (Cidr::parse(body).map(RuleTarget::Cidr), None)
            }
        }
    };

    let target = target?;
    let port = parse_opt_port(tail)?;
    Some(RuleArg {
        target,
        port,
        proto,
    })
}

/// Parses a published port specification (`[HOSTADDR:]HOSTPORT:SANDBOXPORT`).
#[must_use]
pub fn parse_publish(raw: &str) -> Option<Publish> {
    let parse_ports = |host_address: u32, host: &str, sandbox: &str| -> Option<Publish> {
        let host_port = u32::try_from(parse_number(host)?).ok()?;
        let sandbox_port = u32::try_from(parse_number(sandbox)?).ok()?;
        if valid_port(host_port) && valid_port(sandbox_port) {
            Some(Publish {
                host_address,
                host_port,
                sandbox_port,
            })
        } else {
            None
        }
    };

    let parts: Vec<&str> = raw.split(':').collect();
    match parts.as_slice() {
        [host, sandbox] => parse_ports(LOCALHOST, host, sandbox),
        [addr, host, sandbox] => parse_ports(parse_dotted(addr)?, host, sandbox),
        _ => None,
    }
}

/// Grant argument parsed from `user:NAME=ROLE` or `group:NAME=ROLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantArg {
    /// `true` for a group grant, `false` for a user grant.
    pub group: bool,
    /// User or group name.
    pub name: String,
    /// Granted role (`viewer` or `operator`).
    pub share: Share,
}

/// Parses a CLI grant (`user:NAME=ROLE` or `group:NAME=ROLE`).
#[must_use]
pub fn parse_grant(raw: &str) -> Option<GrantArg> {
    let (subject, role) = raw.split_once('=')?;
    let share = match role {
        "viewer" => Share::Viewer,
        "operator" => Share::Operator,
        _ => return None,
    };
    let (kind, name) = subject.split_once(':')?;
    if !valid_name(name) {
        return None;
    }
    match kind {
        "user" => Some(GrantArg {
            group: false,
            name: name.to_string(),
            share,
        }),
        "group" => Some(GrantArg {
            group: true,
            name: name.to_string(),
            share,
        }),
        _ => None,
    }
}

/// Source for a CLI-supplied secret value (`--secret`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretFrom {
    /// Read secret value from CLI stdin (`NAME=-`).
    Stdin,
    /// Read secret value from CLI environment variable (`NAME=env:VAR`).
    Env(String),
    /// Read secret value from a file (`NAME=file:PATH`).
    File(String),
}

/// Parses a `--secret` argument (`NAME=-`, `NAME=env:VAR`, or `NAME=file:PATH`).
#[must_use]
pub fn parse_secret(raw: &str) -> Option<(String, SecretFrom)> {
    let (name, source) = raw.split_once('=')?;
    if !valid_name(name) {
        return None;
    }
    if source == "-" {
        return Some((name.to_string(), SecretFrom::Stdin));
    }
    let (kind, value) = source.split_once(':')?;
    if kind == "env" && valid_env_name(value) {
        Some((name.to_string(), SecretFrom::Env(value.to_string())))
    } else if kind == "file" && !value.is_empty() {
        Some((name.to_string(), SecretFrom::File(value.to_string())))
    } else {
        None
    }
}

/// Resolves `path` against `cwd` without following symlinks, rejecting `..`.
#[must_use]
pub fn canonical_path(cwd: &str, path: &str) -> Option<String> {
    let joined = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{cwd}/{path}")
    };
    let parts: Vec<&str> = joined
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let abs = format!("/{}", parts.join("/"));
    if valid_path(&abs) { Some(abs) } else { None }
}

/// Argument or flag value kind (`Sandbox.Cli.Kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// Sandbox name or numeric ID.
    Sandbox,
    /// Safe single-component name.
    Name,
    /// Non-empty host path without NUL.
    Path,
    /// `/nix/store/<name>` path.
    StorePath,
    /// Decimal number.
    Number,
    /// Byte size (`K`/`M`/`G`/`T` suffix allowed).
    Size,
    /// Network allow/deny rule.
    Rule,
    /// Published port specification.
    Publish,
    /// Access grant (`user:NAME=ROLE` or `group:NAME=ROLE`).
    Grant,
    /// Supplied secret specification.
    Secret,
    /// `VAR=VALUE` assignment.
    Assign,
    /// `SANDBOX/EXPORT` reference.
    ExportRef,
    /// Lifecycle phase name.
    Phase,
    /// `on` or `off`.
    Switch,
    /// Signal number (`1..=64`) or POSIX signal name (`TERM`, `SIGKILL`, ...).
    Signal,
    /// Guest user or group name or numeric ID.
    User,
    /// Any string.
    Free,
}

/// Parses a POSIX signal number (`1..=64`) or name (`HUP`, `INT`, `QUIT`, `KILL`,
/// `USR1`, `USR2`, `TERM`, case-insensitive, with optional `SIG` prefix).
#[must_use]
pub fn parse_signal(raw: &str) -> Option<u32> {
    if let Some(n) = parse_number(raw) {
        if (1..=64).contains(&n) {
            return u32::try_from(n).ok();
        }
        return None;
    }
    let upper = raw.to_ascii_uppercase();
    let stripped = upper.strip_prefix("SIG").unwrap_or(&upper);
    match stripped {
        "HUP" => Some(1),
        "INT" => Some(2),
        "QUIT" => Some(3),
        "KILL" => Some(9),
        "USR1" => Some(10),
        "USR2" => Some(12),
        "TERM" => Some(15),
        _ => None,
    }
}

/// Returns whether `raw` is acceptable for `kind`.
#[must_use]
pub fn accepts(kind: ValueKind, raw: &str) -> bool {
    match kind {
        ValueKind::Sandbox => valid_name(raw) || parse_number(raw).is_some(),
        ValueKind::Name => valid_name(raw),
        ValueKind::Path => !raw.is_empty() && !raw.contains('\0'),
        ValueKind::StorePath => valid_store_path(raw),
        ValueKind::Number => parse_number(raw).is_some(),
        ValueKind::Size => parse_size(raw).is_some(),
        ValueKind::Rule => parse_rule(raw).is_some(),
        ValueKind::Publish => parse_publish(raw).is_some(),
        ValueKind::Grant => parse_grant(raw).is_some(),
        ValueKind::Secret => parse_secret(raw).is_some(),
        ValueKind::Assign => match raw.split_once('=') {
            Some((name, value)) => valid_env_name(name) && valid_env_value(value),
            None => false,
        },
        ValueKind::ExportRef => match raw.split_once('/') {
            Some((sandbox, name)) => {
                (valid_name(sandbox) || parse_number(sandbox).is_some()) && valid_name(name)
            }
            None => false,
        },
        ValueKind::Phase => matches!(raw, "stopped" | "running" | "frozen" | "removed"),
        ValueKind::Switch => matches!(raw, "on" | "off"),
        ValueKind::Signal => parse_signal(raw).is_some(),
        ValueKind::User => valid_name(raw) || parse_number(raw).is_some(),
        ValueKind::Free => true,
    }
}

/// Static flag specification for a CLI command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagDef {
    /// Long option name (without `--`).
    pub long: &'static str,
    /// Value kind (`None` for boolean switch).
    pub value: Option<ValueKind>,
    /// Whether the flag may appear multiple times.
    pub many: bool,
}

/// Static CLI command definition (`Sandbox.Cli.Command`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDef {
    /// Command words (1 or 2 words).
    pub words: &'static [&'static str],
    /// Positional arguments as `(field_name, kind)`.
    pub args: &'static [(&'static str, ValueKind)],
    /// Whether trailing tokens after positional args form a verbatim command.
    pub rest: bool,
    /// Declared flags.
    pub flags: &'static [FlagDef],
    /// Daemon wire verb sent by this command.
    pub sends: &'static str,
}

const fn flag_one(long: &'static str, kind: ValueKind) -> FlagDef {
    FlagDef {
        long,
        value: Some(kind),
        many: false,
    }
}

const fn flag_many(long: &'static str, kind: ValueKind) -> FlagDef {
    FlagDef {
        long,
        value: Some(kind),
        many: true,
    }
}

const fn flag_switch(long: &'static str) -> FlagDef {
    FlagDef {
        long,
        value: None,
        many: false,
    }
}

const CONFIGURE_FLAGS: &[FlagDef] = &[
    flag_one("image", ValueKind::StorePath),
    flag_many("root", ValueKind::StorePath),
    flag_many("config", ValueKind::Path),
    flag_one("memory", ValueKind::Size),
    flag_one("cpu", ValueKind::Number),
    flag_one("tasks", ValueKind::Number),
    flag_one("disk", ValueKind::Size),
    flag_one("fuse", ValueKind::Switch),
    flag_one("dns", ValueKind::Switch),
    flag_many("allow", ValueKind::Rule),
    flag_many("publish", ValueKind::Publish),
    flag_many("cache", ValueKind::Free),
    flag_many("secret-file", ValueKind::Assign),
    flag_many("secret-supplied", ValueKind::Name),
    flag_many("socket", ValueKind::Assign),
    flag_one("user", ValueKind::Number),
    flag_one("group", ValueKind::Number),
    flag_one("workdir", ValueKind::Free),
    flag_many("env", ValueKind::Assign),
    flag_switch("dry-run"),
    flag_switch("json"),
];

const CREATE_FLAGS: &[FlagDef] = &[
    flag_one("image", ValueKind::StorePath),
    flag_many("root", ValueKind::StorePath),
    flag_many("config", ValueKind::Path),
    flag_one("memory", ValueKind::Size),
    flag_one("cpu", ValueKind::Number),
    flag_one("tasks", ValueKind::Number),
    flag_one("disk", ValueKind::Size),
    flag_one("fuse", ValueKind::Switch),
    flag_one("dns", ValueKind::Switch),
    flag_many("allow", ValueKind::Rule),
    flag_many("publish", ValueKind::Publish),
    flag_many("cache", ValueKind::Free),
    flag_many("secret-file", ValueKind::Assign),
    flag_many("secret-supplied", ValueKind::Name),
    flag_many("socket", ValueKind::Assign),
    flag_one("user", ValueKind::Number),
    flag_one("group", ValueKind::Number),
    flag_one("workdir", ValueKind::Free),
    flag_many("env", ValueKind::Assign),
    flag_one("seed", ValueKind::Path),
    flag_one("seed-export", ValueKind::ExportRef),
    flag_one("seed-git", ValueKind::Path),
    flag_one("seed-terrane", ValueKind::Free),
    flag_one("terrane-domain", ValueKind::Free),
    flag_one("spec", ValueKind::Path),
    flag_one("profile", ValueKind::Free),
    flag_many("share", ValueKind::Grant),
    flag_switch("dry-run"),
    flag_switch("json"),
];

const RUN_FLAGS: &[FlagDef] = &[
    flag_switch("tty"),
    flag_switch("no-tty"),
    flag_switch("no-stdin"),
    flag_switch("detach"),
    flag_one("output-limit", ValueKind::Size),
    flag_one("stdout-limit", ValueKind::Size),
    flag_one("stderr-limit", ValueKind::Size),
    flag_one("timeout", ValueKind::Number),
    flag_one("shell", ValueKind::Free),
    flag_one("user", ValueKind::User),
    flag_one("group", ValueKind::User),
    flag_one("workdir", ValueKind::Free),
    flag_many("env", ValueKind::Assign),
    flag_switch("start"),
];

const BOX_ARG: (&str, ValueKind) = ("sandbox", ValueKind::Sandbox);

/// Complete `aos-sandbox` command table (`Sandbox.Cli.commands`).
pub const COMMANDS: &[CommandDef] = &[
    CommandDef {
        words: &["create"],
        args: &[("name", ValueKind::Name)],
        rest: false,
        flags: CREATE_FLAGS,
        sends: "create",
    },
    CommandDef {
        words: &["configure"],
        args: &[BOX_ARG],
        rest: false,
        flags: CONFIGURE_FLAGS,
        sends: "configure",
    },
    CommandDef {
        words: &["fork"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[flag_one("from-snapshot", ValueKind::Name)],
        sends: "fork",
    },
    CommandDef {
        words: &["start"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_many("secret", ValueKind::Secret)],
        sends: "start",
    },
    CommandDef {
        words: &["stop"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[],
        sends: "stop",
    },
    CommandDef {
        words: &["freeze"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[],
        sends: "freeze",
    },
    CommandDef {
        words: &["thaw"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[],
        sends: "thaw",
    },
    CommandDef {
        words: &["hibernate"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_one("snapshot", ValueKind::Name)],
        sends: "stop",
    },
    CommandDef {
        words: &["remove"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[],
        sends: "remove",
    },
    CommandDef {
        words: &["repair"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("dry-run")],
        sends: "repair",
    },
    CommandDef {
        words: &["list"],
        args: &[],
        rest: false,
        flags: &[flag_switch("all"), flag_switch("json")],
        sends: "list",
    },
    CommandDef {
        words: &["limits"],
        args: &[],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "limits",
    },
    CommandDef {
        words: &["status"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "status",
    },
    CommandDef {
        words: &["logs"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_switch("follow"),
            flag_one("lines", ValueKind::Number),
            flag_one("since", ValueKind::Free),
            flag_switch("json"),
            flag_switch("json-lines"),
        ],
        sends: "logs",
    },
    CommandDef {
        words: &["events"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_switch("follow"),
            flag_one("since", ValueKind::Free),
            flag_switch("audit-only"),
            flag_one("resume-after", ValueKind::Free),
            flag_switch("json"),
            flag_switch("json-lines"),
        ],
        sends: "events",
    },
    CommandDef {
        words: &["stats"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "stats",
    },
    CommandDef {
        words: &["wait"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_one("for", ValueKind::Phase),
            flag_one("timeout", ValueKind::Number),
        ],
        sends: "wait",
    },
    CommandDef {
        words: &["exec"],
        args: &[BOX_ARG],
        rest: true,
        flags: RUN_FLAGS,
        sends: "exec",
    },
    CommandDef {
        words: &["shell"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_one("user", ValueKind::User),
            flag_one("group", ValueKind::User),
            flag_one("workdir", ValueKind::Free),
            flag_many("env", ValueKind::Assign),
            flag_switch("start"),
        ],
        sends: "exec",
    },
    CommandDef {
        words: &["sessions"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "sessions",
    },
    CommandDef {
        words: &["forward"],
        args: &[BOX_ARG, ("ports", ValueKind::Free)],
        rest: false,
        flags: &[],
        sends: "dial",
    },
    CommandDef {
        words: &["job", "list"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "job",
    },
    CommandDef {
        words: &["job", "logs"],
        args: &[BOX_ARG, ("job", ValueKind::Number)],
        rest: false,
        flags: &[flag_switch("follow")],
        sends: "job",
    },
    CommandDef {
        words: &["job", "wait"],
        args: &[BOX_ARG, ("job", ValueKind::Number)],
        rest: false,
        flags: &[],
        sends: "job",
    },
    CommandDef {
        words: &["job", "kill"],
        args: &[BOX_ARG, ("job", ValueKind::Number)],
        rest: false,
        flags: &[flag_one("signal", ValueKind::Signal)],
        sends: "job",
    },
    CommandDef {
        words: &["snapshot", "create"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "snapshot",
    },
    CommandDef {
        words: &["snapshot", "list"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "snapshots",
    },
    CommandDef {
        words: &["snapshot", "delete"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "snapshot-delete",
    },
    CommandDef {
        words: &["restore"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "restore",
    },
    CommandDef {
        words: &["store", "add"],
        args: &[BOX_ARG, ("add", ValueKind::StorePath)],
        rest: false,
        flags: &[],
        sends: "roots",
    },
    CommandDef {
        words: &["store", "install"],
        args: &[BOX_ARG, ("package", ValueKind::Free)],
        rest: false,
        flags: &[],
        sends: "roots",
    },
    CommandDef {
        words: &["store", "remove"],
        args: &[BOX_ARG, ("remove", ValueKind::StorePath)],
        rest: false,
        flags: &[],
        sends: "roots",
    },
    CommandDef {
        words: &["store", "list"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "status",
    },
    CommandDef {
        words: &["attach"],
        args: &[
            BOX_ARG,
            ("name", ValueKind::Name),
            ("source", ValueKind::Free),
        ],
        rest: false,
        flags: &[
            flag_switch("write"),
            flag_switch("replace"),
            flag_switch("export"),
            flag_switch("noexec"),
            flag_switch("terrane"),
            flag_one("domain", ValueKind::Free),
            flag_one("subpath", ValueKind::Free),
            flag_switch("follow"),
        ],
        sends: "attach",
    },
    CommandDef {
        words: &["detach"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "detach",
    },
    CommandDef {
        words: &["export", "create"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[flag_one("subpath", ValueKind::Free), flag_switch("freeze")],
        sends: "export",
    },
    CommandDef {
        words: &["export", "list"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exports",
    },
    CommandDef {
        words: &["export", "delete"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "export-delete",
    },
    CommandDef {
        words: &["export", "path"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "export-view",
    },
    CommandDef {
        words: &["export", "git-bundle"],
        args: &[BOX_ARG, ("output", ValueKind::Path)],
        rest: false,
        flags: &[flag_one("ref", ValueKind::Free)],
        sends: "exec",
    },
    CommandDef {
        words: &["export", "terrane"],
        args: &[BOX_ARG, ("ref", ValueKind::Free)],
        rest: false,
        flags: &[
            flag_one("subpath", ValueKind::Free),
            flag_one("domain", ValueKind::Free),
            flag_switch("freeze"),
            flag_one("message", ValueKind::Free),
            flag_switch("json"),
        ],
        sends: "export",
    },
    CommandDef {
        words: &["refresh"],
        args: &[BOX_ARG, ("name", ValueKind::Name)],
        rest: false,
        flags: &[],
        sends: "attach",
    },
    CommandDef {
        words: &["inspect-files"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_one("export", ValueKind::Name),
            flag_one("subpath", ValueKind::Free),
            flag_switch("json"),
        ],
        sends: "export-view",
    },
    CommandDef {
        words: &["net", "allow"],
        args: &[BOX_ARG, ("rule", ValueKind::Rule)],
        rest: false,
        flags: &[],
        sends: "allow",
    },
    CommandDef {
        words: &["net", "deny"],
        args: &[BOX_ARG, ("rule", ValueKind::Rule)],
        rest: false,
        flags: &[],
        sends: "deny",
    },
    CommandDef {
        words: &["net", "show"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "status",
    },
    CommandDef {
        words: &["share"],
        args: &[BOX_ARG, ("grant", ValueKind::Grant)],
        rest: false,
        flags: &[flag_one("as", ValueKind::User)],
        sends: "share",
    },
    CommandDef {
        words: &["unshare"],
        args: &[BOX_ARG, ("subject", ValueKind::Free)],
        rest: false,
        flags: &[],
        sends: "share",
    },
    CommandDef {
        words: &["access"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "access",
    },
    CommandDef {
        words: &["cache", "clear"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[],
        sends: "cache-clear",
    },
    CommandDef {
        words: &["cache", "status"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "status",
    },
    CommandDef {
        words: &["config", "sync"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_many("config", ValueKind::Path),
            flag_switch("apply"),
            flag_switch("clear"),
            flag_switch("json"),
        ],
        sends: "config-sync",
    },
    CommandDef {
        words: &["config", "status"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "list"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "add"],
        args: &[BOX_ARG, ("file", ValueKind::Path)],
        rest: false,
        flags: &[flag_one("name", ValueKind::Free), flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "replace"],
        args: &[
            BOX_ARG,
            ("name", ValueKind::Free),
            ("file", ValueKind::Path),
        ],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "remove"],
        args: &[BOX_ARG, ("name", ValueKind::Free)],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "diff"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "apply"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "rollback"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[
            flag_one("generation", ValueKind::Number),
            flag_switch("json"),
        ],
        sends: "exec",
    },
    CommandDef {
        words: &["config", "discard"],
        args: &[BOX_ARG],
        rest: false,
        flags: &[flag_switch("json")],
        sends: "exec",
    },
];

/// CLI parse error (`Sandbox.Cli.Error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// Missing command word.
    NoCommand,
    /// Unrecognized command or sandbox name.
    UnknownCommand(String),
    /// Prefix matches multiple commands or sandbox names.
    Ambiguous(String, Vec<String>),
    /// Unrecognized option token.
    UnknownFlag(String),
    /// Value flag omitted its argument.
    MissingValue(String),
    /// Switch flag received an inline `=value`.
    UnexpectedValue(String),
    /// Non-repeatable flag passed more than once.
    Repeated(String),
    /// Argument or flag value failed kind validation.
    BadValue(String, String),
    /// Required positional argument missing.
    MissingArgument(String),
    /// Extra positional argument supplied.
    ExtraArgument(String),
}

impl CliError {
    /// Error code and detail strings matching `Sandbox.Cli.Error.code`.
    #[must_use]
    pub fn code(&self) -> (&'static str, Vec<String>) {
        match self {
            Self::NoCommand => ("noCommand", Vec::new()),
            Self::UnknownCommand(w) => ("unknownCommand", vec![w.clone()]),
            Self::Ambiguous(w, cands) => {
                let mut out = vec![w.clone()];
                out.extend(cands.iter().cloned());
                ("ambiguous", out)
            }
            Self::UnknownFlag(t) => ("unknownFlag", vec![t.clone()]),
            Self::MissingValue(f) => ("missingValue", vec![f.clone()]),
            Self::UnexpectedValue(f) => ("unexpectedValue", vec![f.clone()]),
            Self::Repeated(f) => ("repeated", vec![f.clone()]),
            Self::BadValue(f, raw) => ("badValue", vec![f.clone(), raw.clone()]),
            Self::MissingArgument(f) => ("missingArgument", vec![f.clone()]),
            Self::ExtraArgument(raw) => ("extraArgument", vec![raw.clone()]),
        }
    }
}

/// Resolves `word` against `candidates` by exact match or unique prefix.
///
/// # Errors
/// Returns [`CliError::UnknownCommand`] or [`CliError::Ambiguous`].
pub fn resolve<'a>(words: &[&'a str], word: &str) -> Result<&'a str, CliError> {
    if let Some(&exact) = words.iter().find(|&&candidate| candidate == word) {
        return Ok(exact);
    }

    let mut matches: Vec<&'a str> = Vec::new();
    for &candidate in words {
        if candidate.starts_with(word) && !matches.contains(&candidate) {
            matches.push(candidate);
        }
    }

    match matches.as_slice() {
        [] => Err(CliError::UnknownCommand(word.to_string())),
        [only] => Ok(only),
        several => Err(CliError::Ambiguous(
            word.to_string(),
            several.iter().map(|s| (*s).to_string()).collect(),
        )),
    }
}

/// Parsed command invocation (`Sandbox.Cli.Invocation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// Selected command definition.
    pub command: &'static CommandDef,
    /// Positional arguments in order.
    pub args: Vec<String>,
    /// Parsed flags in order (`None` value for switches).
    pub flags: Vec<(String, Option<String>)>,
    /// Verbatim trailing command tokens (for `exec`).
    pub rest: Vec<String>,
}

fn choose(tokens: &[String]) -> Result<(&'static CommandDef, &[String]), CliError> {
    let Some((first, rest)) = tokens.split_first() else {
        return Err(CliError::NoCommand);
    };

    let top_words: Vec<&str> = COMMANDS
        .iter()
        .filter_map(|cmd| cmd.words.first().copied())
        .collect();
    let word = resolve(&top_words, first)?;

    let group: Vec<&CommandDef> = COMMANDS
        .iter()
        .filter(|cmd| cmd.words.first().copied() == Some(word))
        .collect();

    if let Some(&cmd) = group.iter().find(|cmd| cmd.words.len() == 1) {
        return Ok((cmd, rest));
    }

    let Some((second, rest)) = rest.split_first() else {
        return Err(CliError::NoCommand);
    };
    let sub_words: Vec<&str> = group
        .iter()
        .filter_map(|cmd| cmd.words.get(1).copied())
        .collect();
    let sub = resolve(&sub_words, second)?;

    group
        .into_iter()
        .find(|cmd| cmd.words == [word, sub])
        .map(|cmd| (cmd, rest))
        .ok_or_else(|| CliError::UnknownCommand(second.clone()))
}

fn flag_token(token: &str) -> Option<(&str, Option<&str>)> {
    let body = token.strip_prefix("--")?;
    if body.is_empty() {
        return None;
    }
    match body.split_once('=') {
        Some((name, val)) => Some((name, Some(val))),
        None => Some((body, None)),
    }
}

fn add_flag(
    flag: &FlagDef,
    value: Option<&str>,
    flags: &mut Vec<(String, Option<String>)>,
) -> Result<(), CliError> {
    if !flag.many && flags.iter().any(|(used, _)| used == flag.long) {
        return Err(CliError::Repeated(flag.long.to_string()));
    }

    match (flag.value, value) {
        (None, None) => {
            flags.push((flag.long.to_string(), None));
            Ok(())
        }
        (None, Some(_)) => Err(CliError::UnexpectedValue(flag.long.to_string())),
        (Some(_), None) => Err(CliError::MissingValue(flag.long.to_string())),
        (Some(kind), Some(raw)) => {
            if accepts(kind, raw) {
                flags.push((flag.long.to_string(), Some(raw.to_string())));
                Ok(())
            } else {
                Err(CliError::BadValue(flag.long.to_string(), raw.to_string()))
            }
        }
    }
}

/// Parses an `aos-sandbox` argument vector (without `argv[0]`).
///
/// # Errors
/// Returns [`CliError`] when the command, flags, or positional arguments are invalid.
pub fn parse(tokens: &[String]) -> Result<Invocation, CliError> {
    let (command, mut remaining) = choose(tokens)?;
    let mut args = Vec::new();
    let mut flags = Vec::new();
    let mut rest = Vec::new();
    let mut pending: Option<&FlagDef> = None;

    while let Some((token, tail)) = remaining.split_first() {
        remaining = tail;

        if let Some(flag) = pending.take() {
            add_flag(flag, Some(token), &mut flags)?;
            continue;
        }

        if command.rest && args.len() == command.args.len() {
            if token == "--" {
                rest.extend(tail.iter().cloned());
            } else {
                rest.push(token.clone());
                rest.extend(tail.iter().cloned());
            }
            break;
        }

        if token == "--" {
            let missing = command.args.len().saturating_sub(args.len());
            if command.rest {
                let take_count = missing.min(tail.len());
                args.extend(tail[..take_count].iter().cloned());
                rest.extend(tail[take_count..].iter().cloned());
            } else {
                args.extend(tail.iter().cloned());
            }
            break;
        }

        if let Some((name, inline)) = flag_token(token) {
            let Some(flag) = command.flags.iter().find(|f| f.long == name) else {
                return Err(CliError::UnknownFlag(token.clone()));
            };
            if flag.value.is_some() && inline.is_none() {
                pending = Some(flag);
            } else {
                add_flag(flag, inline, &mut flags)?;
            }
        } else if token.starts_with('-') && token != "-" {
            return Err(CliError::UnknownFlag(token.clone()));
        } else {
            args.push(token.clone());
        }
    }

    if let Some(flag) = pending {
        return Err(CliError::MissingValue(flag.long.to_string()));
    }

    for (index, (field, kind)) in command.args.iter().enumerate() {
        let Some(raw) = args.get(index) else {
            return Err(CliError::MissingArgument((*field).to_string()));
        };
        if !accepts(*kind, raw) {
            return Err(CliError::BadValue((*field).to_string(), raw.clone()));
        }
    }
    if let Some(extra) = args.get(command.args.len()) {
        return Err(CliError::ExtraArgument(extra.clone()));
    }

    Ok(Invocation {
        command,
        args,
        flags,
        rest,
    })
}

/// Resolves a user-typed sandbox name or numeric ID against visible `(id, name)` entries.
///
/// # Errors
/// Returns [`CliError::UnknownCommand`] or [`CliError::Ambiguous`].
pub fn pick(visible: &[(u64, String)], typed: &str) -> Result<u64, CliError> {
    let matches: Vec<u64> = visible
        .iter()
        .filter(|(_, name)| name == typed)
        .map(|(id, _)| *id)
        .collect();
    match matches.as_slice() {
        [id] => Ok(*id),
        [] => parse_number(typed).ok_or_else(|| CliError::UnknownCommand(typed.to_string())),
        several => Err(CliError::Ambiguous(
            typed.to_string(),
            several.iter().map(u64::to_string).collect(),
        )),
    }
}

/// Renders a concise usage summary derived directly from [`COMMANDS`].
#[must_use]
pub fn render_help(program: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "Usage: {program} <command> [args...] [flags...]");
    let _ = writeln!(out);
    let _ = writeln!(out, "Commands:");
    for cmd in COMMANDS {
        let name = cmd.words.join(" ");
        let args: Vec<String> = cmd
            .args
            .iter()
            .map(|(field, _)| format!("<{field}>"))
            .collect();
        let rest = if cmd.rest { " [-- <cmd>...]" } else { "" };
        if args.is_empty() {
            let _ = writeln!(out, "  {name}{rest}");
        } else {
            let _ = writeln!(out, "  {name} {}{rest}", args.join(" "));
        }
    }
    let _ = writeln!(out, "  completions <bash|fish|zsh>");
    out
}

/// Generates a shell completion script (`bash`, `fish`, or `zsh`) for `bin_name`
/// derived directly from [`COMMANDS`].
#[must_use]
pub fn generate_completions(bin_name: &str, shell: &str) -> Option<String> {
    use std::collections::BTreeMap;
    use std::fmt::Write;

    let mut top_words: Vec<&str> = Vec::new();
    let mut sub_words: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut flags_by_cmd: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for cmd in COMMANDS {
        if let Some(&first) = cmd.words.first() {
            if !top_words.contains(&first) {
                top_words.push(first);
            }
            if let Some(&second) = cmd.words.get(1) {
                sub_words.entry(first).or_default().push(second);
            }
        }
        let key = cmd.words.join(" ");
        let flags: Vec<String> = cmd.flags.iter().map(|f| format!("--{}", f.long)).collect();
        flags_by_cmd.insert(key, flags);
    }
    top_words.push("completions");
    sub_words.insert("completions", vec!["bash", "fish", "zsh"]);

    let fn_name = bin_name.replace(['-', ' '], "_");
    let mut out = String::new();

    match shell {
        "bash" => {
            let _ = writeln!(out, "_{fn_name}() {{");
            let _ = writeln!(out, "  local cur prev cmd sub");
            let _ = writeln!(out, "  COMPREPLY=()");
            let _ = writeln!(out, "  cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
            let _ = writeln!(out, "  cmd=\"${{COMP_WORDS[1]:-}}\"");
            let _ = writeln!(out, "  sub=\"${{COMP_WORDS[2]:-}}\"");
            let _ = writeln!(out, "  if [[ $COMP_CWORD -eq 1 ]]; then");
            let _ = writeln!(
                out,
                "    COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )",
                top_words.join(" ")
            );
            let _ = writeln!(out, "    return 0");
            let _ = writeln!(out, "  fi");
            let _ = writeln!(out, "  if [[ $COMP_CWORD -eq 2 ]]; then");
            let _ = writeln!(out, "    case \"$cmd\" in");
            for (first, subs) in &sub_words {
                let _ = writeln!(
                    out,
                    "      {first}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;;",
                    subs.join(" ")
                );
            }
            let _ = writeln!(out, "    esac");
            let _ = writeln!(out, "  fi");
            let _ = writeln!(out, "  if [[ \"$cur\" == -* ]]; then");
            let _ = writeln!(out, "    case \"$cmd $sub\" in");
            for (key, flags) in &flags_by_cmd {
                if key.contains(' ') && !flags.is_empty() {
                    let _ = writeln!(
                        out,
                        "      \"{key}\") COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;;",
                        flags.join(" ")
                    );
                }
            }
            let _ = writeln!(out, "    esac");
            let _ = writeln!(out, "    case \"$cmd\" in");
            for (key, flags) in &flags_by_cmd {
                if !key.contains(' ') && !flags.is_empty() {
                    let _ = writeln!(
                        out,
                        "      {key}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;;",
                        flags.join(" ")
                    );
                }
            }
            let _ = writeln!(out, "    esac");
            let _ = writeln!(out, "  fi");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "complete -F _{fn_name} {bin_name}");
            Some(out)
        }
        "fish" => {
            let _ = writeln!(out, "# Fish completions for {bin_name}");
            for top in &top_words {
                let _ = writeln!(
                    out,
                    "complete -c {bin_name} -n '__fish_use_subcommand' -a '{top}'"
                );
            }
            for (first, subs) in &sub_words {
                for sub in subs {
                    let _ = writeln!(
                        out,
                        "complete -c {bin_name} -n '__fish_seen_subcommand_from {first}' -a '{sub}'"
                    );
                }
            }
            for cmd in COMMANDS {
                let cond = if let Some(&second) = cmd.words.get(1) {
                    format!(
                        "__fish_seen_subcommand_from {}; and __fish_seen_subcommand_from {second}",
                        cmd.words[0]
                    )
                } else {
                    format!("__fish_seen_subcommand_from {}", cmd.words[0])
                };
                for flag in cmd.flags {
                    let req = if flag.value.is_some() { " -r" } else { "" };
                    let _ = writeln!(
                        out,
                        "complete -c {bin_name} -n '{cond}' -l '{}'{req}",
                        flag.long
                    );
                }
            }
            Some(out)
        }
        "zsh" => {
            let _ = writeln!(out, "#compdef {bin_name}");
            let _ = writeln!(out, "_{fn_name}() {{");
            let _ = writeln!(out, "  local -a commands");
            let _ = writeln!(out, "  commands=(");
            for top in &top_words {
                let _ = writeln!(out, "    '{top}:{top} command'");
            }
            let _ = writeln!(out, "  )");
            let _ = writeln!(out, "  if (( CURRENT == 2 )); then");
            let _ = writeln!(out, "    _describe 'command' commands");
            let _ = writeln!(out, "    return");
            let _ = writeln!(out, "  fi");
            let _ = writeln!(out, "  case \"$words[2]\" in");
            for (first, subs) in &sub_words {
                let _ = writeln!(out, "    {first}) compadd -- {} ;;", subs.join(" "));
            }
            for (key, flags) in &flags_by_cmd {
                if !key.contains(' ') && !flags.is_empty() {
                    let _ = writeln!(out, "    {key}) compadd -- {} ;;", flags.join(" "));
                }
            }
            let _ = writeln!(out, "  esac");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "compdef _{fn_name} {bin_name}");
            Some(out)
        }
        _ => None,
    }
}
