//! `terrane-job` — runs one shard of a pinned Terrane tree job (with real store
//! auto-resume and signed CBOR cursor commits) or folds completed shards back
//! into a target ref.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::process::ExitCode;

use serde_json::json;
use terrane_config::{Failure, parse_commit, parse_domain, parse_number, parse_ref};
use terrane_core::base::{Digest, valid_utf8_name};
use terrane_core::ident::{format_digest, hex_encode};
use terrane_core::refs::RefName;
use terrane_format::domain::Domain;
use terrane_jobs::MAX_JOB_NAME_BYTES;
use terrane_jobs::runner::{
    JobCredentials, RunnerError, ShardRunRequest, fold_job_with_options, run_shard,
};

enum RunnerMode {
    Shard {
        shard: usize,
        resume_cursor: Option<usize>,
        keys: Vec<String>,
        command: Vec<String>,
    },
    Fold {
        into_ref: RefName,
    },
}

struct RunnerArgs {
    store_url: Option<String>,
    domain: Domain,
    token_path: Option<String>,
    key_file: Option<String>,
    job: String,
    base_commit: Digest,
    total_shards: usize,
    mode: RunnerMode,
    json_output: bool,
    allow_insecure_http: bool,
}

fn wants_help(args: &[String]) -> bool {
    args.is_empty()
        || args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == "--help" || a == "-h")
}

fn parse_args(args: &[String]) -> Result<RunnerArgs, String> {
    let mut store_url: Option<String> = None;
    let mut domain = Domain::Public;
    let mut token_path: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut job: Option<String> = None;
    let mut base: Option<Digest> = None;
    let mut total_shards: Option<usize> = None;
    let mut shard: Option<usize> = None;
    let mut resume_cursor: Option<usize> = None;
    let mut keys: Vec<String> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    let mut fold = false;
    let mut into_ref: Option<RefName> = None;
    let mut json_output = false;
    let mut allow_insecure_http = false;

    let mut idx = 0;
    while idx < args.len() {
        let token = &args[idx];
        if token == "--" {
            command.extend_from_slice(&args[idx + 1..]);
            break;
        }
        if token == "--json" {
            json_output = true;
            idx += 1;
            continue;
        }
        if token == "--fold" {
            fold = true;
            idx += 1;
            continue;
        }
        if token == "--allow-insecure-http" {
            allow_insecure_http = true;
            idx += 1;
            continue;
        }
        let Some((flag, value)) = take_flag_value(args, &mut idx) else {
            return Err(format!("unexpected or incomplete argument: {token}"));
        };
        match flag {
            "--store" => store_url = Some(value.to_owned()),
            "--domain" => {
                domain = parse_domain(value).ok_or_else(|| format!("invalid domain: {value}"))?;
            }
            "--token" => token_path = Some(value.to_owned()),
            "--key-file" => key_file = Some(value.to_owned()),
            "--job" => {
                if !valid_utf8_name(value.as_bytes()) || value.len() > MAX_JOB_NAME_BYTES {
                    return Err(format!("invalid job name: {value}"));
                }
                job = Some(value.to_owned());
            }
            "--base" => {
                let Some(digest) = parse_commit(value) else {
                    return Err(format!("invalid base commit digest: {value}"));
                };
                base = Some(digest);
            }
            "--shards" => {
                let n = parse_number(value)
                    .and_then(|v| usize::try_from(v).ok())
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid shard count: {value}"))?;
                total_shards = Some(n);
            }
            "--shard" => {
                let s = parse_number(value)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("invalid shard index: {value}"))?;
                shard = Some(s);
            }
            "--cursor" => {
                let c = parse_number(value)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("invalid resume cursor: {value}"))?;
                resume_cursor = Some(c);
            }
            "--into" => {
                let parsed = parse_ref(value).ok_or_else(|| format!("invalid ref: {value}"))?;
                into_ref = Some(parsed);
            }
            "--key" => keys.push(value.to_owned()),
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    let job = job.ok_or_else(|| "missing required flag --job".to_owned())?;
    let base_commit = base.ok_or_else(|| "missing required flag --base".to_owned())?;
    let total_shards = total_shards.ok_or_else(|| "missing required flag --shards".to_owned())?;

    let mode = if fold {
        let target = into_ref.ok_or_else(|| "--fold requires --into <REF>".to_owned())?;
        if store_url.is_none() {
            return Err("--fold requires --store <URL>".to_owned());
        }
        RunnerMode::Fold { into_ref: target }
    } else {
        let shard = shard.ok_or_else(|| "missing required flag --shard".to_owned())?;
        if shard >= total_shards {
            return Err(format!(
                "shard index {shard} out of range for {total_shards} shards"
            ));
        }
        if !keys
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
        {
            return Err("keys must be strictly ascending in unsigned UTF-8 byte order".to_owned());
        }
        RunnerMode::Shard {
            shard,
            resume_cursor,
            keys,
            command,
        }
    };

    Ok(RunnerArgs {
        store_url,
        domain,
        token_path,
        key_file,
        job,
        base_commit,
        total_shards,
        mode,
        json_output,
        allow_insecure_http,
    })
}

fn take_flag_value<'a>(args: &'a [String], idx: &mut usize) -> Option<(&'a str, &'a str)> {
    let token = args.get(*idx)?;
    if let Some((flag, val)) = token.split_once('=') {
        *idx += 1;
        return Some((flag, val));
    }
    let val = args.get(*idx + 1)?;
    if val.starts_with('-') {
        return None;
    }
    *idx += 2;
    Some((token.as_str(), val.as_str()))
}

fn map_runner_error(err: RunnerError) -> (u8, String) {
    let code = match &err {
        RunnerError::Usage(_) => Failure::Usage.status(),
        RunnerError::Unavailable(_) => Failure::Unavailable.status(),
        RunnerError::NotFound(_) => Failure::NotFound.status(),
        RunnerError::Conflict(_) => Failure::Conflict.status(),
        RunnerError::Corrupt(_) => Failure::Corrupt.status(),
        RunnerError::WorkerFailed { .. } => 1,
    };
    (code, err.to_string())
}

async fn run(args: &[String]) -> Result<(), (u8, String)> {
    if wants_help(args) {
        println!(
            "Usage: terrane-job [--store URL] [--allow-insecure-http] [--domain D] [--token BUNDLE | --key-file KEY] --job NAME --base DIGEST --shards N (--shard I [--cursor C] [--key K]... [-- CMD...] | --fold --into REF) [--json]"
        );
        return Ok(());
    }

    let parsed = parse_args(args).map_err(|msg| (Failure::Usage.status(), msg))?;
    let creds = JobCredentials::load(parsed.token_path.as_deref(), parsed.key_file.as_deref())
        .map_err(map_runner_error)?;

    match parsed.mode {
        RunnerMode::Fold { into_ref } => {
            let store_url = parsed.store_url.as_deref().ok_or_else(|| {
                (
                    Failure::Usage.status(),
                    "--fold requires --store".to_owned(),
                )
            })?;
            let out = fold_job_with_options(
                store_url,
                &parsed.domain,
                &parsed.job,
                parsed.base_commit,
                parsed.total_shards,
                &into_ref,
                &creds,
                parsed.allow_insecure_http,
            )
            .await
            .map_err(map_runner_error)?;

            if parsed.json_output {
                println!(
                    "{}",
                    json!({
                        "job": out.job,
                        "into": out.into_ref.render(),
                        "totalShards": out.total_shards,
                        "commit": format_digest(&out.commit_id),
                    })
                );
            } else {
                println!(
                    "folded job={} shards={} into={} commit={}",
                    out.job,
                    out.total_shards,
                    out.into_ref.render(),
                    format_digest(&out.commit_id)
                );
            }
            Ok(())
        }
        RunnerMode::Shard {
            shard,
            resume_cursor,
            keys,
            command,
        } => {
            let out = run_shard(
                ShardRunRequest {
                    store_url: parsed.store_url,
                    domain: parsed.domain,
                    job: parsed.job,
                    base_commit: parsed.base_commit,
                    total_shards: parsed.total_shards,
                    shard,
                    resume_cursor,
                    keys,
                    command,
                    allow_insecure_http: parsed.allow_insecure_http,
                },
                &creds,
            )
            .await
            .map_err(map_runner_error)?;

            if parsed.json_output {
                println!(
                    "{}",
                    json!({
                        "job": out.job,
                        "baseCommit": format_digest(&out.base_commit),
                        "shard": out.shard,
                        "totalShards": out.total_shards,
                        "cursor": out.cursor,
                        "processed": out.processed,
                        "cursorCborHex": hex_encode(&out.cursor_cbor),
                        "commit": out.commit_id.as_ref().map(format_digest),
                    })
                );
            } else {
                println!(
                    "job={} shard={}/{} base={} cursor={}/{}",
                    out.job,
                    out.shard,
                    out.total_shards,
                    format_digest(&out.base_commit),
                    out.cursor,
                    out.shard_len
                );
            }
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("terrane-job: {msg}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_flag_stops_at_double_dash_separator() {
        let child_help: Vec<String> = [
            "--job",
            "j1",
            "--base",
            "blake3:0000000000000000000000000000000000000000000000000000000000000000",
            "--shards",
            "1",
            "--shard",
            "0",
            "--",
            "echo",
            "--help",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(!wants_help(&child_help));

        let Ok(parsed) = parse_args(&child_help) else {
            panic!("parse_args must pass through child --help");
        };
        let RunnerMode::Shard { command, .. } = parsed.mode else {
            panic!("expected shard mode");
        };
        assert_eq!(command, vec!["echo".to_owned(), "--help".to_owned()]);
    }
}
