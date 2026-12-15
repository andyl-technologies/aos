//! Scenario authoring utilities (`crucible scenario seal` and `crucible scenario validate`).
//!
//! `seal` parses human-authored `v9` scenario TOML with omitted, empty, or stale
//! BLAKE3 content-hash IDs, validates every typed domain invariant fail-closed,
//! and emits canonical sealed `v9` TOML. `validate` enforces strict canonical
//! `v9` TOML parsing and reports the canonical IDs and topology/plan/property
//! counts.

use std::io::Read;

use serde::Serialize;

use super::*;

const SCENARIO_VALIDATE_REPORT_SCHEMA: &str = "crucible.cli.scenario-validate.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct ScenarioValidateReport {
    schema: &'static str,
    valid: bool,
    scenario_id: String,
    world_id: String,
    plan_id: String,
    properties_id: String,
    nodes: usize,
    links: usize,
    signals: usize,
    fault_bindings: usize,
    assertions: usize,
}

pub(super) fn run_scenario_invocation(cli: &Cli, args: &ScenarioArgs) -> Result<(), CliError> {
    match &args.command {
        ScenarioCommand::Seal(seal_args) => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            execute_scenario_seal(seal_args, &mut stdin.lock(), &mut stdout.lock())
        }
        ScenarioCommand::Validate(validate_args) => {
            let stdin = io::stdin();
            let rendered =
                execute_scenario_validate(validate_args, cli.output_format(), &mut stdin.lock());
            print_rendered(rendered)
        }
    }
}

fn is_stdin_path(path: &Path) -> bool {
    path == Path::new("-")
}

fn read_scenario_input(path: &Path, stdin: &mut impl Read) -> Result<String, CliError> {
    if is_stdin_path(path) {
        let mut bytes = Vec::new();
        stdin
            .take(CLI_SCENARIO_MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > CLI_SCENARIO_MAX_BYTES {
            return Err(CliError::InvalidScenario(format!(
                "scenario input from stdin exceeds hard limit of {CLI_SCENARIO_MAX_BYTES} bytes"
            )));
        }
        return String::from_utf8(bytes).map_err(|error| {
            CliError::InvalidScenario(format!(
                "scenario input from stdin is not valid UTF-8: {error}"
            ))
        });
    }

    read_cli_regular_string(path, CLI_SCENARIO_MAX_BYTES).map_err(CliError::Io)
}

fn write_scenario_atomic(path: &Path, contents: &str) -> Result<(), CliError> {
    aos_fs::write_atomic(
        path,
        contents.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .map_err(|error| CliError::Io(fs_error_to_io(error)))
}

fn execute_scenario_seal(
    args: &ScenarioSealArgs,
    stdin: &mut impl Read,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    if args.in_place && is_stdin_path(&args.input) {
        return Err(usage_error(
            "--in-place cannot be used when reading from stdin (`-`)",
        ));
    }

    let raw = read_scenario_input(&args.input, stdin)?;
    let form = crucible_engine::ScenarioDefForm::from_unsealed_toml(&raw)
        .map_err(|error| CliError::InvalidScenario(error.to_string()))?;
    let sealed = form
        .to_canonical_toml()
        .map_err(|error| CliError::InvalidScenario(error.to_string()))?;

    if args.in_place {
        write_scenario_atomic(&args.input, &sealed)?;
    } else if let Some(out_path) = &args.out {
        write_scenario_atomic(out_path, &sealed)?;
    } else {
        stdout.write_all(sealed.as_bytes())?;
        stdout.flush()?;
    }

    Ok(())
}

fn execute_scenario_validate(
    args: &ScenarioValidateArgs,
    format: OutputFormat,
    stdin: &mut impl Read,
) -> Result<String, CliError> {
    let raw = read_scenario_input(&args.input, stdin)?;
    let form = crucible_engine::ScenarioDefForm::from_canonical_toml(&raw)
        .map_err(|error| CliError::InvalidScenario(error.to_string()))?;

    let signals = form
        .plan()
        .fault_signals()
        .programs()
        .iter()
        .map(|program| program.nodes().len())
        .sum();
    let report = ScenarioValidateReport {
        schema: SCENARIO_VALIDATE_REPORT_SCHEMA,
        valid: true,
        scenario_id: format!("blake3:{}", form.id().to_hex()),
        world_id: format!("blake3:{}", form.world().id().to_hex()),
        plan_id: format!("blake3:{}", form.plan().content_hash().to_hex()),
        properties_id: format!("blake3:{}", form.properties().content_hash().to_hex()),
        nodes: form.world().nodes().len(),
        links: form.world().links().len(),
        signals,
        fault_bindings: form.plan().fault_signals().bindings().len(),
        assertions: form.properties().assertions().len(),
    };

    render_structured(
        &report,
        format,
        "encode scenario validation report",
        |human| {
            Ok(render_field_rows(
                [
                    ("scenario.id", report.scenario_id.clone()),
                    ("world.id", report.world_id.clone()),
                    ("plan.id", report.plan_id.clone()),
                    ("properties.id", report.properties_id.clone()),
                    ("nodes", report.nodes.to_string()),
                    ("links", report.links.to_string()),
                    ("signals", report.signals.to_string()),
                    ("fault_bindings", report.fault_bindings.to_string()),
                    ("assertions", report.assertions.to_string()),
                ],
                human,
                15,
            ))
        },
    )
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_unsealed_toml() -> String {
        let kernel = format!(
            "blake3:{}",
            crucible_engine::ContentHash::from_canonical_material(
                "crucible.cli.scenario-test.kernel",
                "kernel",
            )
            .to_hex()
        );
        let root_image = format!(
            "blake3:{}",
            crucible_engine::ContentHash::from_canonical_material(
                "crucible.cli.scenario-test.rootfs",
                "rootfs",
            )
            .to_hex()
        );
        let seed = format!("0x{}", "00".repeat(31) + "2a");

        format!(
            r#"schema = "crucible.scenario.v9"

[scenario]
seed = "{seed}"

[world]

[[world.node]]
id = "node-a"
arch = "x86_64"
memory_mib = 256
cmdline = "console=ttyS0"
smp_vcpus = 1
kernel = "{kernel}"
root_image = "{root_image}"
white_box = "disabled"

[world.node.ready_point]
kind = "console_marker"
marker = "READY"

[[world.node]]
id = "node-b"
arch = "x86_64"
memory_mib = 256
cmdline = "console=ttyS0"
smp_vcpus = 1
kernel = "{kernel}"
root_image = "{root_image}"
white_box = "disabled"

[world.node.ready_point]
kind = "console_marker"
marker = "READY"

[[world.link]]
endpoint_a = "node-a"
endpoint_b = "node-b"
latency_nanos = 1000000
jitter_nanos = 0
loss_millionths = 0

[plan]
fault_model = "signal_bindings_v2"
fault_signal_semantic_version = 2

[properties]

[[properties.assertion]]
id = "node-a-no-crash"
message = "node-a must not crash"

[properties.assertion.property]
kind = "always"

[properties.assertion.property.predicate]
kind = "not"

[properties.assertion.property.predicate.predicate]
kind = "node_state"
node = "node-a"
state = "crashed"
"#
        )
    }

    #[test]
    fn scenario_seal_stdout_and_stdin_produce_canonical_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input_path = dir.path().join("draft.toml");
        let unsealed = sample_unsealed_toml();
        fs::write(&input_path, &unsealed).expect("write draft");

        // File input -> stdout
        let mut stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: input_path,
                out: None,
                in_place: false,
            },
            &mut io::empty(),
            &mut stdout,
        )
        .expect("seal from file to stdout should succeed");
        let sealed_from_file = String::from_utf8(stdout).expect("utf8 stdout");
        let parsed = crucible_engine::ScenarioDefForm::from_canonical_toml(&sealed_from_file)
            .expect("sealed output must pass strict canonical TOML parsing");
        assert_eq!(parsed.app_random_draw_cap(), 0);

        // Stdin (`-`) -> stdout
        let mut stdin_bytes = unsealed.as_bytes();
        let mut stdin_stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: PathBuf::from("-"),
                out: None,
                in_place: false,
            },
            &mut stdin_bytes,
            &mut stdin_stdout,
        )
        .expect("seal from stdin to stdout should succeed");
        let sealed_from_stdin = String::from_utf8(stdin_stdout).expect("utf8 stdout");
        assert_eq!(sealed_from_stdin, sealed_from_file);
    }

    #[test]
    fn scenario_seal_out_and_in_place_write_canonically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input_path = dir.path().join("draft.toml");
        let out_path = dir.path().join("sealed.toml");
        let unsealed = sample_unsealed_toml();
        fs::write(&input_path, &unsealed).expect("write draft");

        // `--out`
        let mut stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: input_path.clone(),
                out: Some(out_path.clone()),
                in_place: false,
            },
            &mut io::empty(),
            &mut stdout,
        )
        .expect("seal --out should succeed");
        assert!(stdout.is_empty(), "seal --out should not write to stdout");
        let out_contents = fs::read_to_string(&out_path).expect("read --out file");
        let out_form = crucible_engine::ScenarioDefForm::from_canonical_toml(&out_contents)
            .expect("--out file must be valid canonical TOML");

        // `--in-place`
        let mut in_place_stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: input_path.clone(),
                out: None,
                in_place: true,
            },
            &mut io::empty(),
            &mut in_place_stdout,
        )
        .expect("seal --in-place should succeed");
        assert!(
            in_place_stdout.is_empty(),
            "seal --in-place should not write to stdout"
        );
        let in_place_contents = fs::read_to_string(&input_path).expect("read in-place file");
        assert_eq!(in_place_contents, out_contents);
        let in_place_form =
            crucible_engine::ScenarioDefForm::from_canonical_toml(&in_place_contents)
                .expect("in-place file must be valid canonical TOML");
        assert_eq!(in_place_form, out_form);
    }

    #[test]
    fn scenario_seal_rejects_in_place_with_stdin_and_invalid_input() {
        let mut stdout = Vec::new();
        let stdin_err = execute_scenario_seal(
            &ScenarioSealArgs {
                input: PathBuf::from("-"),
                out: None,
                in_place: true,
            },
            &mut io::empty(),
            &mut stdout,
        )
        .expect_err("--in-place with stdin must fail");
        assert_eq!(stdin_err.exit_code(), 64);

        let dir = tempfile::tempdir().expect("tempdir");
        let bad_path = dir.path().join("bad.toml");
        let bad_contents = sample_unsealed_toml().replace("smp_vcpus = 1", "smp_vcpus = 0");
        fs::write(&bad_path, &bad_contents).expect("write bad draft");

        let invalid_err = execute_scenario_seal(
            &ScenarioSealArgs {
                input: bad_path.clone(),
                out: None,
                in_place: true,
            },
            &mut io::empty(),
            &mut stdout,
        )
        .expect_err("invalid domain invariant must be rejected");
        assert!(matches!(invalid_err, CliError::InvalidScenario(_)));
        assert_eq!(
            fs::read_to_string(&bad_path).expect("read untouched file"),
            bad_contents,
            "failed in-place seal must not overwrite the original file"
        );
    }

    #[test]
    fn scenario_validate_accepts_sealed_and_rejects_unsealed_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let unsealed_path = dir.path().join("unsealed.toml");
        let sealed_path = dir.path().join("sealed.toml");
        let unsealed = sample_unsealed_toml();
        fs::write(&unsealed_path, &unsealed).expect("write unsealed");

        // Unsealed TOML must be rejected by strict validate.
        let unsealed_err = execute_scenario_validate(
            &ScenarioValidateArgs {
                input: unsealed_path.clone(),
            },
            OutputFormat::Json,
            &mut io::empty(),
        )
        .expect_err("validate must reject unsealed TOML");
        assert!(matches!(unsealed_err, CliError::InvalidScenario(_)));

        // Seal it, then validate in JSON, JSONL, Table, and Markdown formats.
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: unsealed_path,
                out: Some(sealed_path.clone()),
                in_place: false,
            },
            &mut io::empty(),
            &mut Vec::new(),
        )
        .expect("seal should succeed");

        let sealed_contents = fs::read_to_string(&sealed_path).expect("read sealed");
        let expected_form = crucible_engine::ScenarioDefForm::from_canonical_toml(&sealed_contents)
            .expect("sealed parses");

        let json_rendered = execute_scenario_validate(
            &ScenarioValidateArgs {
                input: sealed_path.clone(),
            },
            OutputFormat::Json,
            &mut io::empty(),
        )
        .expect("validate JSON should succeed");
        let json_value: serde_json::Value =
            serde_json::from_str(&json_rendered).expect("valid JSON");
        assert_eq!(json_value["schema"], SCENARIO_VALIDATE_REPORT_SCHEMA);
        assert_eq!(json_value["valid"], true);
        assert_eq!(
            json_value["scenario_id"],
            format!("blake3:{}", expected_form.id().to_hex())
        );
        assert_eq!(
            json_value["world_id"],
            format!("blake3:{}", expected_form.world().id().to_hex())
        );
        assert_eq!(
            json_value["plan_id"],
            format!("blake3:{}", expected_form.plan().content_hash().to_hex())
        );
        assert_eq!(
            json_value["properties_id"],
            format!(
                "blake3:{}",
                expected_form.properties().content_hash().to_hex()
            )
        );
        assert_eq!(json_value["nodes"], 2);
        assert_eq!(json_value["links"], 1);
        assert_eq!(json_value["signals"], 0);
        assert_eq!(json_value["fault_bindings"], 0);
        assert_eq!(json_value["assertions"], 1);

        // Stdin (`-`) validation in Table format
        let mut stdin_bytes = sealed_contents.as_bytes();
        let table_rendered = execute_scenario_validate(
            &ScenarioValidateArgs {
                input: PathBuf::from("-"),
            },
            OutputFormat::Table,
            &mut stdin_bytes,
        )
        .expect("validate from stdin in Table format should succeed");
        assert!(table_rendered.contains("scenario.id"));
        assert!(table_rendered.contains(&format!("blake3:{}", expected_form.id().to_hex())));
        assert!(table_rendered.contains("nodes"));
        assert!(table_rendered.contains("assertions"));

        // JSONL is single-line JSON
        let jsonl_rendered = execute_scenario_validate(
            &ScenarioValidateArgs { input: sealed_path },
            OutputFormat::Jsonl,
            &mut io::empty(),
        )
        .expect("validate JSONL should succeed");
        assert!(!jsonl_rendered.contains('\n'));
        let _: serde_json::Value = serde_json::from_str(&jsonl_rendered).expect("valid JSONL");
    }

    #[test]
    fn scenario_cli_args_enforce_out_and_in_place_conflict() {
        let parsed = Cli::try_parse_from([
            "crucible",
            "scenario",
            "seal",
            "draft.toml",
            "--out",
            "sealed.toml",
            "--in-place",
        ]);
        assert!(
            parsed.is_err(),
            "--out and --in-place must conflict in clap"
        );

        let short_conflict = Cli::try_parse_from([
            "crucible",
            "scenario",
            "seal",
            "draft.toml",
            "--out",
            "sealed.toml",
            "-i",
        ]);
        assert!(
            short_conflict.is_err(),
            "--out and -i must conflict in clap"
        );
    }
}
