//! Human-readable and JSON output formatters for `aos-sandbox` replies.
//!
//! Renders tabular and key-value summaries for `list`, `limits`, `status`,
//! `stats`, `access`, `sessions`, `net show`, `store list`, `cache status`,
//! `repair --dry-run`, `export terrane`, name-list queries, and `--dry-run`
//! admission plans.

use serde_json::{Value, json};

/// Pretty-prints a JSON value to stdout.
pub(super) fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_default()
    );
}

/// Formats a numeric UID/GID alongside its optional resolved host or guest name.
pub(super) fn format_owner(id: &Value, name: Option<&str>) -> String {
    match name {
        Some(n) if !n.is_empty() => format!("{n}({id})"),
        _ => id.to_string(),
    }
}

/// Formats a column-aligned sandbox table for `list`.
pub(super) fn format_list_human(reply: &Value) -> String {
    use std::fmt::Write;

    let Some(arr) = reply.get("sandboxes").and_then(Value::as_array) else {
        return String::new();
    };
    if arr.is_empty() {
        return "(no sandboxes)\n".to_string();
    }

    let rows: Vec<[String; 5]> = arr
        .iter()
        .map(|s| {
            [
                s["id"].to_string(),
                s["name"].as_str().unwrap_or("").to_string(),
                s["phase"].as_str().unwrap_or("").to_string(),
                format_owner(&s["owner"], s.get("ownerName").and_then(Value::as_str)),
                s["slot"].to_string(),
            ]
        })
        .collect();

    const HEADERS: [&str; 5] = ["ID", "NAME", "PHASE", "OWNER", "SLOT"];
    let mut widths = [
        HEADERS[0].len(),
        HEADERS[1].len(),
        HEADERS[2].len(),
        HEADERS[3].len(),
        HEADERS[4].len(),
    ];
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}",
        HEADERS[0],
        HEADERS[1],
        HEADERS[2],
        HEADERS[3],
        HEADERS[4],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
    );
    for row in &rows {
        let _ = writeln!(
            out,
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
        );
    }
    out
}

/// Prints a human-readable sandbox table for `list`.
pub(super) fn print_list_human(reply: &Value) {
    print!("{}", format_list_human(reply));
}

/// Prints a newline-separated list from a reply array field (such as `names` or `roots`).
pub(super) fn print_string_array_human(reply: &Value, field: &str) {
    if let Some(items) = reply.get(field).and_then(Value::as_array) {
        for item in items {
            if let Some(s) = item.as_str() {
                println!("{s}");
            }
        }
    }
}

/// Prints a human-readable summary of daemon capacity and per-sandbox limits.
pub(super) fn print_limits_human(reply: &Value) {
    println!("capacity:\t{}", reply["capacity"]);
    println!("pool:\t\t{} bytes", reply["pool"]);
    println!("max_per_user:\t{}", reply["maxPerUser"]);
    println!("max_disk:\t{} bytes", reply["maxDisk"]);
    println!("max_memory:\t{} bytes", reply["maxMemory"]);
    println!("max_cpu:\t{}%", reply["maxCpu"]);
    println!("max_tasks:\t{}", reply["maxTasks"]);
    println!("internet:\t{}", reply["internet"]);
    if let Some(host_reg) = reply.get("hostRegistry").and_then(Value::as_str)
        && !host_reg.is_empty()
    {
        println!("host_registry:\t{host_reg}");
    }
    if let Some(images) = reply.get("images").and_then(Value::as_array) {
        let list: Vec<&str> = images.iter().filter_map(Value::as_str).collect();
        println!("images:\t\t{}", list.join(", "));
    }
}

/// Prints a human-readable summary of a sandbox `status` reply.
pub(super) fn print_status_human(reply: &Value) {
    println!("id:\t\t{}", reply["id"]);
    println!("name:\t\t{}", reply["name"].as_str().unwrap_or(""));
    println!(
        "owner:\t\t{}",
        format_owner(
            &reply["owner"],
            reply.get("ownerName").and_then(Value::as_str)
        )
    );
    println!("phase:\t\t{}", reply["phase"].as_str().unwrap_or(""));
    println!("slot:\t\t{}", reply["slot"]);
    println!("address:\t{}", reply["address"].as_str().unwrap_or(""));
    println!("unit:\t\t{}", reply["unit"].as_str().unwrap_or(""));
    println!(
        "memory:\t\t{} / {} bytes (peak {})",
        reply["memory_current"], reply["memory_max"], reply["memory_peak"]
    );
    println!(
        "disk:\t\t{} / {} bytes",
        reply["disk_used"], reply["disk_quota"]
    );
    println!(
        "tasks:\t\t{} / {}",
        reply["tasks_current"], reply["tasks_max"]
    );

    for (key, label) in [
        ("snapshots", "snapshots:\t"),
        ("exports", "exports:\t"),
        ("attachments", "attachments:\t"),
        ("configModules", "config:\t\t"),
        ("residue", "residue:\t"),
    ] {
        if let Some(items) = reply.get(key).and_then(Value::as_array)
            && !items.is_empty()
        {
            let names: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            println!("{label}{}", names.join(", "));
        }
    }
}

/// Prints a human-readable summary of a sandbox `stats` reply.
pub(super) fn print_stats_human(reply: &Value) {
    println!("memory_current:\t{} bytes", reply["memory_current"]);
    println!("memory_peak:\t{} bytes", reply["memory_peak"]);
    println!("memory_max:\t{} bytes", reply["memory_max"]);
    println!("cpu_usage:\t{} us", reply["cpu_usage"]);
    println!("cpu_throttled:\t{} us", reply["cpu_throttled"]);
    println!(
        "tasks:\t\t{} / {}",
        reply["tasks_current"], reply["tasks_max"]
    );
    println!(
        "disk:\t\t{} / {} bytes",
        reply["disk_used"], reply["disk_quota"]
    );
    println!("oom_kills:\t{}", reply["oom_kills"]);
}

/// Prints a human-readable summary of a sandbox `access` reply.
pub(super) fn print_access_human(reply: &Value) {
    println!(
        "owner:\t{}",
        format_owner(
            &reply["owner"],
            reply.get("ownerName").and_then(Value::as_str)
        )
    );
    if let Some(grants) = reply.get("grants").and_then(Value::as_array) {
        if grants.is_empty() {
            println!("grants:\t(none)");
        } else {
            for g in grants {
                let kind = g["kind"].as_str().unwrap_or("?");
                let subj = format_owner(&g["id"], g.get("subjectName").and_then(Value::as_str));
                let share = g["share"].as_str().unwrap_or("?");
                if let Some(guest_user) = g.get("guestUser").and_then(Value::as_str) {
                    println!("grant:\t{kind}:{subj}={share} [as {guest_user}]");
                } else {
                    println!("grant:\t{kind}:{subj}={share}");
                }
            }
        }
    }
}

/// Prints a human-readable table of active interactive or piped `sessions`.
pub(super) fn print_sessions_human(reply: &Value) {
    let Some(sessions) = reply.get("sessions").and_then(Value::as_array) else {
        return;
    };
    if sessions.is_empty() {
        println!("(no active sessions)");
        return;
    }
    for s in sessions {
        let sid = &s["sessionId"];
        let host = match (
            s.get("hostUser").and_then(Value::as_str),
            s.get("hostUid").and_then(Value::as_u64),
        ) {
            (Some(name), Some(uid)) => format!("{name}({uid})"),
            (None, Some(uid)) => uid.to_string(),
            _ => "unknown".to_string(),
        };
        let guest = format_owner(&s["guestUid"], s.get("guestUser").and_then(Value::as_str));
        let kind = if s.get("tty").and_then(Value::as_bool).unwrap_or(false) {
            "tty"
        } else {
            "pipe"
        };
        let pid = &s["pid"];
        let cmd = s.get("command").and_then(Value::as_str).unwrap_or("");
        println!("session={sid}\thost={host}\tguest={guest}\tkind={kind}\tpid={pid}\tcmd={cmd}");
    }
}

/// Prints a human-readable summary of a sandbox `net show` reply.
pub(super) fn print_net_human(reply: &Value) {
    let Some(net) = reply.get("network") else {
        println!("(no network info)");
        return;
    };
    println!("dns:\t{}", net["dns"]);
    if let Some(allow) = net.get("allow").and_then(Value::as_array) {
        for r in allow {
            println!("allow:\t{r}");
        }
    }
    if let Some(publish) = net.get("publish").and_then(Value::as_array) {
        for p in publish {
            println!("publish:\t{p}");
        }
    }
}

/// Prints a human-readable or JSON summary of persistent sandbox caches.
pub(super) fn print_cache_status(reply: &Value, json_output: bool) {
    let caches = reply.get("caches").cloned().unwrap_or_else(|| json!([]));
    if json_output {
        print_json(&json!({"caches": caches}));
    } else if let Some(arr) = caches.as_array() {
        if arr.is_empty() {
            println!("(no caches configured)");
        } else {
            for c in arr {
                let seed = c["seed"].as_str().unwrap_or("-");
                println!(
                    "{}\t{}\tbytes={}\tfiles={}\tseed={seed}",
                    c["index"],
                    c["path"].as_str().unwrap_or(""),
                    c["bytes"],
                    c["files"],
                );
            }
        }
    }
}

/// Prints the human-readable summary for `repair --dry-run`.
pub(super) fn print_repair_dry_run_human(id: u64, reply: &Value) {
    let phase = reply["phase"].as_str().unwrap_or("unknown");
    let actions: Vec<&str> = reply["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if actions.is_empty() {
        println!("sandbox {id} ({phase}): clean (no repair actions needed)");
    } else {
        println!("sandbox {id} ({phase}): would run {}", actions.join(", "));
    }
}

/// Prints the human-readable summary for `export terrane`.
pub(super) fn print_export_terrane_human(reply: &Value, fallback_ref: &str) {
    println!(
        "{}\t{}\tseq={}\tfiles={}\tbytes={}",
        reply.get("commit").and_then(Value::as_str).unwrap_or(""),
        reply
            .get("ref")
            .and_then(Value::as_str)
            .unwrap_or(fallback_ref),
        reply.get("seq").and_then(Value::as_u64).unwrap_or(0),
        reply.get("files").and_then(Value::as_u64).unwrap_or(0),
        reply.get("bytes").and_then(Value::as_u64).unwrap_or(0),
    );
}

/// Renders a `--dry-run` admission reply (either JSON or human-readable) and
/// returns `0` when admitted or `1` when rejected.
pub(super) fn print_dry_run_plan(reply: &Value, json_output: bool) -> i32 {
    let would_admit = reply
        .get("would_admit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if json_output {
        print_json(reply);
    } else if would_admit {
        if let Some(slot) = reply.get("slot").and_then(Value::as_u64) {
            println!("dry-run: admitted (next free slot {slot})");
        } else {
            println!("dry-run: admitted");
        }
    } else {
        println!("dry-run: rejected");
        for key in ["problems", "refusals", "conflicts", "exhausted"] {
            if let Some(arr) = reply.get(key).and_then(Value::as_array)
                && !arr.is_empty()
            {
                println!("  {key}: {}", Value::Array(arr.clone()));
            }
        }
    }
    if would_admit { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{format_list_human, format_owner, print_dry_run_plan};
    use crate::cli_app::CliRunOptions;

    #[test]
    fn format_list_human_renders_aligned_table_and_empty_placeholder() {
        assert_eq!(
            format_list_human(&json!({"sandboxes": []})),
            "(no sandboxes)\n"
        );

        let table = format_list_human(&json!({
            "sandboxes": [
                {"id": 1, "name": "dev", "phase": "running", "owner": 1000, "ownerName": "alice", "slot": 0},
                {"id": 12, "name": "ci-worker", "phase": "stopped", "owner": 0, "slot": 3}
            ]
        }));
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "ID  NAME       PHASE    OWNER        SLOT");
        assert_eq!(lines[1], "1   dev        running  alice(1000)  0");
        assert_eq!(lines[2], "12  ci-worker  stopped  0            3");
    }

    #[test]
    fn format_owner_includes_name_when_non_empty() {
        assert_eq!(format_owner(&json!(1000), Some("alice")), "alice(1000)");
        assert_eq!(format_owner(&json!(1000), Some("")), "1000");
        assert_eq!(format_owner(&json!(0), None), "0");
    }

    #[test]
    fn dry_run_plan_exit_code_reflects_admission() {
        assert_eq!(
            print_dry_run_plan(&json!({"would_admit": true, "slot": 3}), true),
            0
        );
        assert_eq!(
            print_dry_run_plan(
                &json!({"would_admit": false, "problems": ["disk too large"]}),
                true
            ),
            1
        );
    }

    #[test]
    fn cli_run_options_defaults_to_human_output() {
        let opts = CliRunOptions::default();
        assert!(!opts.json);
    }
}
