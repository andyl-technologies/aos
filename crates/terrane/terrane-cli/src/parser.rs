//! Exact hand-written Terrane CLI parser matching `Terrane.Cli` verbatim.
//!
//! Rules enforced identically to `formal/terrane/Terrane/Cli.lean`:
//! - Full-word 1-word or 2-word command dispatch (no abbreviations or aliases).
//! - Long flags only (`--name`, `--name=value`, `--name value`).
//! - Any token starting with `-` is a flag or an error, never a positional
//!   argument or a separate flag value (unless after bare `--`).
//! - Every flag and positional value is validated against its [`Kind`] before
//!   any store I/O occurs, along with cross-flag token bounds and required
//!   command flags.

use terrane_authz::token::pattern_valid;
use terrane_authz::{
    MAX_CLAIMS, MAX_GRANTS_PER_BLOCK, MAX_PATTERN_SEGMENTS, Pattern, Verb, provenance_key_valid,
};
pub use terrane_config::{
    Failure, MAX_SELECTOR_SPEC_BYTES, Rev, StoreUrl, View, parse_commit, parse_domain,
    parse_freshness, parse_number, parse_ref, parse_rev, parse_selector_spec, parse_store_url,
    parse_tree_path, parse_view,
};
use terrane_core::algebra::MergePolicy;
use terrane_core::base::{Digest, valid_utf8, valid_utf8_name};
use terrane_sdk::Selector;

/// Parses a `blake3:<64 lowercase hex>` digest (`Terrane.Cli.digest?`).
#[must_use]
pub fn parse_digest(raw: &str) -> Option<Digest> {
    terrane_core::ident::parse_digest(raw).ok()
}

/// Parses a merge policy (`"ours"`, `"theirs"`, or `"fail"`) (`Terrane.Cli.policy?`).
#[must_use]
pub fn parse_policy(raw: &str) -> Option<MergePolicy> {
    match raw {
        "ours" => Some(MergePolicy::Ours),
        "theirs" => Some(MergePolicy::Theirs),
        "fail" => Some(MergePolicy::Fail),
        _ => None,
    }
}

/// Parses an authorization verb (`"read"`, `"fork"`, `"commit"`, `"tag"`, `"admin"`)
/// (`Terrane.Cli.verb?`).
#[must_use]
pub fn parse_verb(raw: &str) -> Option<Verb> {
    match raw {
        "read" => Some(Verb::Read),
        "fork" => Some(Verb::Fork),
        "commit" => Some(Verb::Commit),
        "tag" => Some(Verb::Tag),
        "admin" => Some(Verb::Admin),
        _ => None,
    }
}

/// Parses a ref-name or WAL pattern, enforcing wire-format `patternValid` and
/// `MAX_PATTERN_SEGMENTS` (`Terrane.Cli.pattern?`).
#[must_use]
pub fn parse_pattern(raw: &str) -> Option<Pattern> {
    let pat = Pattern::parse(raw.as_bytes())?;
    if pattern_valid(&pat) && pat.segments.len() <= MAX_PATTERN_SEGMENTS {
        Some(pat)
    } else {
        None
    }
}

/// Parses a grant `PATTERN=VERB[,VERB...]` (`Terrane.Cli.grant?`).
#[must_use]
pub fn parse_grant(raw: &str) -> Option<(Pattern, Vec<Verb>)> {
    let (pattern_str, verbs_str) = raw.split_once('=')?;
    let pattern = parse_pattern(pattern_str)?;
    let verbs: Option<Vec<Verb>> = verbs_str.split(',').map(parse_verb).collect();
    Some((pattern, verbs?))
}

/// Parses a structured `--selector SPEC` string into a canonical [`Selector`]
/// (`Terrane.Cli.selector?`).
#[must_use]
pub fn parse_selector(raw: &str) -> Option<Selector> {
    Selector::parse_spec(raw).ok()
}

/// Parses a `KEY=VALUE` claim (`token issue --claim` or `endorse --label`)
/// (`Terrane.Cli.claim?`).
#[must_use]
pub fn parse_claim(raw: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (key, value) = raw.split_once('=')?;
    let kb = key.as_bytes();
    let vb = value.as_bytes();
    if valid_utf8_name(kb) && valid_utf8(vb) && !vb.contains(&0x00) {
        Some((kb.to_vec(), vb.to_vec()))
    } else {
        None
    }
}

/// Parses an `(origin|endorsed).<name>=VALUE` provenance caveat requirement
/// (`token attenuate --provenance`) (`Terrane.Cli.provenance?`).
#[must_use]
pub fn parse_provenance(raw: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (key, value) = raw.split_once('=')?;
    let kb = key.as_bytes();
    let vb = value.as_bytes();
    if provenance_key_valid(kb) && valid_utf8(vb) && !vb.contains(&0x00) {
        Some((kb.to_vec(), vb.to_vec()))
    } else {
        None
    }
}

/// The value kind of a positional argument or flag (`Terrane.Cli.Kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `REF[:SUBDIR]` or `COMMIT[:SUBDIR]`.
    View,
    /// A ref name or commit digest.
    Rev,
    /// A `blake3:<64-hex>` content, payload, or token digest.
    Digest,
    /// A full ref name.
    Ref,
    /// Path below `tags/` or `jobs/`.
    RefPath,
    /// Path inside a tree.
    TreePath,
    /// Store URL (`file://`, `s3://`, `gs://`, `https://`).
    StoreUrl,
    /// Disclosure domain (`public` or private domain name).
    Domain,
    /// Non-empty host filesystem path without NUL.
    Path,
    /// Merge policy (`ours`, `theirs`, `fail`).
    Policy,
    /// Unsigned decimal integer (1..=18 digits).
    Number,
    /// Grant (`PATTERN=VERB[,VERB...]`, ref or `wal/<writerId>` pattern).
    Grant,
    /// Wire-valid ref-name or WAL pattern.
    Pattern,
    /// Snapshot freshness mode (`monotonic` or `strict:<seconds>` with `seconds > 0`).
    Freshness,
    /// Structured provenance selector specification.
    Selector,
    /// `KEY=VALUE` root claim or endorsement label.
    Claim,
    /// `(origin|endorsed).<name>=VALUE` provenance caveat requirement.
    Provenance,
    /// Arbitrary text.
    Text,
}

/// Returns whether `raw` is acceptable for `kind` (`Terrane.Cli.accepts`).
#[must_use]
pub fn accepts(kind: Kind, raw: &str) -> bool {
    match kind {
        Kind::View => parse_view(raw).is_some(),
        Kind::Rev => parse_rev(raw).is_some(),
        Kind::Digest => parse_digest(raw).is_some(),
        Kind::Ref => parse_ref(raw).is_some(),
        Kind::RefPath => !raw.contains(':') && parse_tree_path(raw).is_some(),
        Kind::TreePath => parse_tree_path(raw).is_some(),
        Kind::StoreUrl => parse_store_url(raw).is_some(),
        Kind::Domain => parse_domain(raw).is_some(),
        Kind::Path => !raw.is_empty() && !raw.contains('\0'),
        Kind::Policy => parse_policy(raw).is_some(),
        Kind::Number => parse_number(raw).is_some(),
        Kind::Grant => parse_grant(raw).is_some(),
        Kind::Pattern => parse_pattern(raw).is_some(),
        Kind::Freshness => parse_freshness(raw).is_some(),
        Kind::Selector => parse_selector(raw).is_some(),
        Kind::Claim => parse_claim(raw).is_some(),
        Kind::Provenance => parse_provenance(raw).is_some(),
        Kind::Text => true,
    }
}

/// Positional argument multiplicity (`Terrane.Cli.Arity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arity {
    /// Exactly one value required.
    One,
    /// Zero or one value.
    Optional,
    /// Zero or more values.
    Many,
}

/// Positional argument declaration (`Terrane.Cli.Arg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgSpec {
    /// Field name in usage and error diagnostics.
    pub field: &'static str,
    /// Accepted value kind.
    pub kind: Kind,
    /// Argument arity.
    pub arity: Arity,
}

/// Flag declaration (`Terrane.Cli.Flag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagSpec {
    /// Long flag name without leading `--`.
    pub long: &'static str,
    /// Value kind (`None` for a boolean switch).
    pub value: Option<Kind>,
    /// Whether the flag may be repeated.
    pub many: bool,
    /// Whether the command requires this flag to be present.
    pub required: bool,
}

/// Command declaration (`Terrane.Cli.Command`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandSpec {
    /// Leading command words (1 or 2 words).
    pub words: &'static [&'static str],
    /// Declared positional arguments in order.
    pub args: &'static [ArgSpec],
    /// Command-specific flags (global flags are appended automatically).
    pub flags: &'static [FlagSpec],
}

impl CommandSpec {
    /// Returns every flag accepted by this command: its own flags followed by
    /// [`GLOBAL_FLAGS`] (`Terrane.Cli.Command.allFlags`).
    #[must_use]
    pub fn all_flags(&self) -> Vec<FlagSpec> {
        let mut all = Vec::with_capacity(self.flags.len() + GLOBAL_FLAGS.len());
        all.extend_from_slice(self.flags);
        all.extend_from_slice(GLOBAL_FLAGS);
        all
    }
}

const fn arg(field: &'static str, kind: Kind) -> ArgSpec {
    ArgSpec {
        field,
        kind,
        arity: Arity::One,
    }
}

const fn one(long: &'static str, kind: Kind) -> FlagSpec {
    FlagSpec {
        long,
        value: Some(kind),
        many: false,
        required: false,
    }
}

const fn req(long: &'static str, kind: Kind) -> FlagSpec {
    FlagSpec {
        long,
        value: Some(kind),
        many: false,
        required: true,
    }
}

const fn many(long: &'static str, kind: Kind) -> FlagSpec {
    FlagSpec {
        long,
        value: Some(kind),
        many: true,
        required: false,
    }
}

const fn switch(long: &'static str) -> FlagSpec {
    FlagSpec {
        long,
        value: None,
        many: false,
        required: false,
    }
}

/// Flags accepted by every command (`Terrane.Cli.globalFlags`).
pub const GLOBAL_FLAGS: &[FlagSpec] = &[
    one("store", Kind::StoreUrl),
    one("domain", Kind::Domain),
    one("ref", Kind::Ref),
    one("token", Kind::Path),
    one("selector", Kind::Selector),
    one("freshness", Kind::Freshness),
    switch("json"),
];

/// Complete authoritative table of all 29 Terrane CLI commands (`Terrane.Cli.commands`).
pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        words: &["init"],
        args: &[],
        flags: &[],
    },
    CommandSpec {
        words: &["commit"],
        args: &[arg("dir", Kind::Path)],
        flags: &[one("message", Kind::Text)],
    },
    CommandSpec {
        words: &["checkout"],
        args: &[arg("view", Kind::View), arg("dir", Kind::Path)],
        flags: &[],
    },
    CommandSpec {
        words: &["fork"],
        args: &[arg("new", Kind::Ref)],
        flags: &[one("from", Kind::Ref)],
    },
    CommandSpec {
        words: &["merge"],
        args: &[arg("rev", Kind::Rev)],
        flags: &[one("policy", Kind::Policy), one("message", Kind::Text)],
    },
    CommandSpec {
        words: &["fold"],
        args: &[arg("fork", Kind::Ref)],
        flags: &[
            one("into", Kind::Ref),
            one("policy", Kind::Policy),
            one("message", Kind::Text),
        ],
    },
    CommandSpec {
        words: &["diff"],
        args: &[arg("old", Kind::View), arg("new", Kind::View)],
        flags: &[switch("stat")],
    },
    CommandSpec {
        words: &["log"],
        args: &[ArgSpec {
            field: "rev",
            kind: Kind::Rev,
            arity: Arity::Optional,
        }],
        flags: &[],
    },
    CommandSpec {
        words: &["blame"],
        args: &[arg("view", Kind::View), arg("path", Kind::TreePath)],
        flags: &[],
    },
    CommandSpec {
        words: &["tag"],
        args: &[
            arg("name", Kind::RefPath),
            ArgSpec {
                field: "rev",
                kind: Kind::Rev,
                arity: Arity::Optional,
            },
        ],
        flags: &[],
    },
    CommandSpec {
        words: &["delete"],
        args: &[arg("name", Kind::Ref)],
        flags: &[],
    },
    CommandSpec {
        words: &["promote"],
        args: &[arg("rev", Kind::Rev)],
        flags: &[one("into", Kind::Domain), one("target", Kind::Ref)],
    },
    CommandSpec {
        words: &["endorse"],
        args: &[ArgSpec {
            field: "target",
            kind: Kind::Rev,
            arity: Arity::Optional,
        }],
        flags: &[
            one("ns", Kind::Text),
            one("catalog-key", Kind::Text),
            one("target", Kind::Digest),
            one("closure", Kind::Digest),
            req("label", Kind::Claim),
            req("key", Kind::Path),
            req("expires", Kind::Number),
        ],
    },
    CommandSpec {
        words: &["recall", "content"],
        args: &[arg("digest", Kind::Digest)],
        flags: &[one("reason", Kind::Text), switch("global")],
    },
    CommandSpec {
        words: &["recall", "payload"],
        args: &[arg("digest", Kind::Digest)],
        flags: &[one("reason", Kind::Text), switch("global")],
    },
    CommandSpec {
        words: &["recall", "token"],
        args: &[arg("tokenId", Kind::Digest)],
        flags: &[
            req("root-token", Kind::Path),
            one("expires", Kind::Number),
            one("reason", Kind::Text),
            switch("global"),
        ],
    },
    CommandSpec {
        words: &["push"],
        args: &[
            arg("remote", Kind::StoreUrl),
            ArgSpec {
                field: "refs",
                kind: Kind::Ref,
                arity: Arity::Many,
            },
        ],
        flags: &[],
    },
    CommandSpec {
        words: &["pull"],
        args: &[
            arg("remote", Kind::StoreUrl),
            ArgSpec {
                field: "refs",
                kind: Kind::Ref,
                arity: Arity::Many,
            },
        ],
        flags: &[],
    },
    CommandSpec {
        words: &["mount"],
        args: &[arg("view", Kind::View), arg("dir", Kind::Path)],
        flags: &[switch("writable"), switch("image")],
    },
    CommandSpec {
        words: &["unmount"],
        args: &[arg("dir", Kind::Path)],
        flags: &[],
    },
    CommandSpec {
        words: &["token", "issue"],
        args: &[],
        flags: &[
            one("subject", Kind::Text),
            many("grant", Kind::Grant),
            many("claim", Kind::Claim),
            one("expires", Kind::Number),
            one("holder", Kind::Path),
            one("key", Kind::Path),
            one("output", Kind::Path),
        ],
    },
    CommandSpec {
        words: &["token", "attenuate"],
        args: &[arg("file", Kind::Path)],
        flags: &[
            many("grant", Kind::Grant),
            one("before", Kind::Number),
            one("within", Kind::Pattern),
            many("provenance", Kind::Provenance),
            one("holder", Kind::Path),
            one("output", Kind::Path),
        ],
    },
    CommandSpec {
        words: &["token", "show"],
        args: &[arg("file", Kind::Path)],
        flags: &[],
    },
    CommandSpec {
        words: &["compact"],
        args: &[],
        flags: &[
            one("config", Kind::Path),
            one("age", Kind::Number),
            switch("dry-run"),
        ],
    },
    CommandSpec {
        words: &["gc"],
        args: &[],
        flags: &[
            one("config", Kind::Path),
            one("holder", Kind::Text),
            one("writer-ttl", Kind::Number),
            one("reader-ttl", Kind::Number),
            one("list-lag", Kind::Number),
            one("grace", Kind::Number),
            one("variant-ttl", Kind::Number),
            one("lease-term", Kind::Number),
            one("lease-margin", Kind::Number),
            switch("dry-run"),
        ],
    },
    CommandSpec {
        words: &["restore"],
        args: &[],
        flags: &[],
    },
    CommandSpec {
        words: &["job", "run"],
        args: &[
            arg("name", Kind::RefPath),
            arg("target", Kind::Rev),
            ArgSpec {
                field: "command",
                kind: Kind::Text,
                arity: Arity::Many,
            },
        ],
        flags: &[one("shards", Kind::Number), one("shard", Kind::Number)],
    },
    CommandSpec {
        words: &["job", "status"],
        args: &[arg("name", Kind::RefPath)],
        flags: &[],
    },
    CommandSpec {
        words: &["status"],
        args: &[],
        flags: &[],
    },
];

/// Why a command line was rejected (`Terrane.Cli.Error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Empty command line or two-word command missing its second word.
    NoCommand,
    /// Leading words matched no command.
    UnknownCommand(String),
    /// Token beginning with `-` is not a declared flag.
    UnknownFlag(String),
    /// Flag requiring a value had none.
    MissingValue(String),
    /// Switch flag received an inline value.
    UnexpectedValue(String),
    /// Non-repeatable flag appeared more than once.
    Repeated(String),
    /// Flag or positional value failed its [`Kind`] or cross-flag check.
    BadValue {
        /// Flag name or positional argument field name.
        field: String,
        /// Rejected raw token.
        raw: String,
    },
    /// Required positional argument was missing.
    MissingArgument(String),
    /// Required flag was missing.
    MissingFlag(String),
    /// Too many positional arguments were supplied.
    ExtraArgument(String),
}

impl ParseError {
    /// Returns the specification error code and detail arguments
    /// (`Terrane.Cli.Error.code`).
    #[must_use]
    pub fn code(&self) -> (&'static str, Vec<String>) {
        match self {
            Self::NoCommand => ("noCommand", Vec::new()),
            Self::UnknownCommand(word) => ("unknownCommand", vec![word.clone()]),
            Self::UnknownFlag(token) => ("unknownFlag", vec![token.clone()]),
            Self::MissingValue(flag) => ("missingValue", vec![flag.clone()]),
            Self::UnexpectedValue(flag) => ("unexpectedValue", vec![flag.clone()]),
            Self::Repeated(flag) => ("repeated", vec![flag.clone()]),
            Self::BadValue { field, raw } => ("badValue", vec![field.clone(), raw.clone()]),
            Self::MissingArgument(field) => ("missingArgument", vec![field.clone()]),
            Self::MissingFlag(flag) => ("missingFlag", vec![flag.clone()]),
            Self::ExtraArgument(raw) => ("extraArgument", vec![raw.clone()]),
        }
    }
}

/// Chooses the command matched by the leading tokens and returns the remaining
/// tokens (`Terrane.Cli.choose`).
///
/// # Errors
///
/// Returns [`ParseError::NoCommand`] or [`ParseError::UnknownCommand`].
pub fn choose(tokens: &[String]) -> Result<(&'static CommandSpec, &[String]), ParseError> {
    let Some((first, rest)) = tokens.split_first() else {
        return Err(ParseError::NoCommand);
    };

    if let Some(cmd) = COMMANDS
        .iter()
        .find(|cmd| cmd.words.len() == 1 && cmd.words[0] == first.as_str())
    {
        return Ok((cmd, rest));
    }

    if COMMANDS
        .iter()
        .all(|cmd| cmd.words.first().copied() != Some(first.as_str()))
    {
        return Err(ParseError::UnknownCommand(first.clone()));
    }

    let Some((second, tail)) = rest.split_first() else {
        return Err(ParseError::NoCommand);
    };

    if let Some(cmd) = COMMANDS.iter().find(|cmd| {
        cmd.words.len() == 2 && cmd.words[0] == first.as_str() && cmd.words[1] == second.as_str()
    }) {
        Ok((cmd, tail))
    } else {
        Err(ParseError::UnknownCommand(second.clone()))
    }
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

struct Scan {
    args: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

/// Cross-flag validation for repeatable token flags (`Terrane.Cli.flagUseAllowed`).
fn flag_use_allowed(flag: FlagSpec, raw: &str, used: &[(String, Option<String>)]) -> bool {
    let prior_count = used.iter().filter(|(name, _)| name == flag.long).count();
    match flag.value {
        Some(Kind::Claim) => {
            let Some((k, _)) = parse_claim(raw) else {
                return false;
            };
            prior_count < MAX_CLAIMS
                && !used.iter().any(|(name, val)| {
                    name == flag.long
                        && val
                            .as_deref()
                            .and_then(parse_claim)
                            .is_some_and(|(k2, _)| k2 == k)
                })
        }
        Some(Kind::Provenance) => {
            let Some(kv) = parse_provenance(raw) else {
                return false;
            };
            prior_count < MAX_CLAIMS
                && !used.iter().any(|(name, val)| {
                    name == flag.long
                        && val
                            .as_deref()
                            .and_then(parse_provenance)
                            .is_some_and(|kv2| kv2 == kv)
                })
        }
        Some(Kind::Grant) => prior_count < MAX_GRANTS_PER_BLOCK,
        _ => true,
    }
}

fn add_flag(flag: FlagSpec, value: Option<&str>, acc: &mut Scan) -> Result<(), ParseError> {
    if !flag.many && acc.flags.iter().any(|(name, _)| name == flag.long) {
        return Err(ParseError::Repeated(flag.long.to_owned()));
    }
    match (flag.value, value) {
        (None, None) => {
            acc.flags.push((flag.long.to_owned(), None));
            Ok(())
        }
        (None, Some(_)) => Err(ParseError::UnexpectedValue(flag.long.to_owned())),
        (Some(_), None) => Err(ParseError::MissingValue(flag.long.to_owned())),
        (Some(kind), Some(raw)) => {
            if accepts(kind, raw) && flag_use_allowed(flag, raw, &acc.flags) {
                acc.flags.push((flag.long.to_owned(), Some(raw.to_owned())));
                Ok(())
            } else {
                Err(ParseError::BadValue {
                    field: flag.long.to_owned(),
                    raw: raw.to_owned(),
                })
            }
        }
    }
}

fn scan(flags: &[FlagSpec], tokens: &[String]) -> Result<Scan, ParseError> {
    let mut acc = Scan {
        args: Vec::new(),
        flags: Vec::new(),
    };
    let mut pending: Option<FlagSpec> = None;

    for (idx, token) in tokens.iter().enumerate() {
        if let Some(flag) = pending {
            if token.starts_with('-') {
                return Err(ParseError::MissingValue(flag.long.to_owned()));
            }
            add_flag(flag, Some(token.as_str()), &mut acc)?;
            pending = None;
            continue;
        }

        if token == "--" {
            acc.args.extend_from_slice(&tokens[idx + 1..]);
            return Ok(acc);
        }

        if let Some((name, inline)) = flag_token(token) {
            let Some(&flag) = flags.iter().find(|f| f.long == name) else {
                return Err(ParseError::UnknownFlag(token.clone()));
            };
            if flag.value.is_some() && inline.is_none() {
                pending = Some(flag);
            } else {
                add_flag(flag, inline, &mut acc)?;
            }
        } else if token.starts_with('-') {
            return Err(ParseError::UnknownFlag(token.clone()));
        } else {
            acc.args.push(token.clone());
        }
    }

    if let Some(flag) = pending {
        return Err(ParseError::MissingValue(flag.long.to_owned()));
    }

    Ok(acc)
}

fn check_args(declared: &[ArgSpec], raw_args: &[String]) -> Result<(), ParseError> {
    let mut decl_idx = 0;
    let mut arg_idx = 0;

    while decl_idx < declared.len() {
        let spec = declared[decl_idx];
        if arg_idx >= raw_args.len() {
            if spec.arity == Arity::One {
                return Err(ParseError::MissingArgument(spec.field.to_owned()));
            }
            decl_idx += 1;
            continue;
        }

        let raw = &raw_args[arg_idx];
        if !accepts(spec.kind, raw) {
            return Err(ParseError::BadValue {
                field: spec.field.to_owned(),
                raw: raw.clone(),
            });
        }
        arg_idx += 1;
        if spec.arity != Arity::Many {
            decl_idx += 1;
        }
    }

    if let Some(extra) = raw_args.get(arg_idx) {
        return Err(ParseError::ExtraArgument(extra.clone()));
    }

    Ok(())
}

fn check_required_flags(
    flags: &[FlagSpec],
    used: &[(String, Option<String>)],
) -> Result<(), ParseError> {
    if let Some(missing) = flags
        .iter()
        .find(|f| f.required && !used.iter().any(|(name, _)| name == f.long))
    {
        return Err(ParseError::MissingFlag(missing.long.to_owned()));
    }
    Ok(())
}

/// A parsed and validated Terrane command invocation (`Terrane.Cli.Invocation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// Matched command specification.
    pub command: &'static CommandSpec,
    /// Validated positional arguments in order.
    pub args: Vec<String>,
    /// Validated flags in order, each with its optional value.
    pub flags: Vec<(String, Option<String>)>,
}

impl Invocation {
    /// Returns the last value given for `flag_name`, if present.
    #[must_use]
    pub fn flag_value(&self, flag_name: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(name, _)| name == flag_name)
            .and_then(|(_, val)| val.as_deref())
    }

    /// Returns all values given for a repeatable flag `flag_name`, in order.
    #[must_use]
    pub fn flag_values(&self, flag_name: &str) -> Vec<&str> {
        self.flags
            .iter()
            .filter(|(name, _)| name == flag_name)
            .filter_map(|(_, val)| val.as_deref())
            .collect()
    }

    /// Returns whether switch flag `flag_name` was passed.
    #[must_use]
    pub fn has_flag(&self, flag_name: &str) -> bool {
        self.flags.iter().any(|(name, _)| name == flag_name)
    }
}

/// Parses a Terrane command line (without `argv[0]`) (`Terrane.Cli.parse`).
///
/// # Errors
///
/// Returns [`ParseError`] on any unknown command, unknown/repeated/malformed
/// flag, missing required flag, or missing/extra/invalid positional argument.
pub fn parse(tokens: &[String]) -> Result<Invocation, ParseError> {
    let (command, rest) = choose(tokens)?;
    let all_flags = command.all_flags();
    let scanned = scan(&all_flags, rest)?;
    check_args(command.args, &scanned.args)?;
    check_required_flags(command.flags, &scanned.flags)?;
    Ok(Invocation {
        command,
        args: scanned.args,
        flags: scanned.flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn commands_and_flags_satisfy_specification_invariants() {
        assert_eq!(COMMANDS.len(), 29);
        assert_eq!(GLOBAL_FLAGS.len(), 7);
        let mut seen_words = std::collections::BTreeSet::new();
        for cmd in COMMANDS {
            assert!(seen_words.insert(cmd.words));
            for &word in cmd.words {
                assert!(!word.starts_with('-'));
            }
            let mut seen_flags = std::collections::BTreeSet::new();
            for flag in cmd.all_flags() {
                assert!(seen_flags.insert(flag.long));
            }
        }
    }

    #[test]
    fn parser_handles_double_dash_provenance_and_dot_domain_refusal() {
        let ok = parse(&toks(&[
            "promote",
            "heads/main",
            "--store",
            "https://store.example/",
            "--into",
            "public",
        ]));
        assert!(ok.is_ok());

        let retired = parse(&toks(&["fence", "--store", "https://store.example/"]));
        assert_eq!(retired, Err(ParseError::UnknownCommand("fence".to_owned())));

        let bad_domain = parse(&toks(&["status", "--domain", ".."]));
        assert_eq!(
            bad_domain,
            Err(ParseError::BadValue {
                field: "domain".to_owned(),
                raw: "..".to_owned(),
            })
        );

        let after_dd = parse(&toks(&[
            "job",
            "run",
            "reindex",
            "heads/main",
            "--",
            "--flag-for-worker",
            "-v",
        ]));
        assert!(after_dd.is_ok());
        if let Ok(inv) = after_dd {
            assert_eq!(
                inv.args,
                toks(&["reindex", "heads/main", "--flag-for-worker", "-v"])
            );
        }
    }
}
