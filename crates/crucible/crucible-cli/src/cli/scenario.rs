//! Scenario authoring utilities (`crucible scenario seal` and `crucible scenario validate`).
//!
//! `seal` parses human-authored `v9` scenario TOML with omitted, empty, or stale
//! BLAKE3 content-hash IDs, validates every typed domain invariant fail-closed,
//! and emits canonical sealed `v9` TOML. `validate` enforces strict canonical
//! `v9` TOML parsing and reports the canonical IDs and topology/plan/property
//! counts.

use std::ffi::OsString;
use std::io::Read;

use serde::Serialize;

use super::*;

const SCENARIO_VALIDATE_REPORT_SCHEMA: &str = "crucible.cli.scenario-validate.v1";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ScenarioSealAssets {
    kernel: Option<PathBuf>,
    root_image: Option<PathBuf>,
    initrd: Option<PathBuf>,
    node_kernels: BTreeMap<String, PathBuf>,
    node_root_images: BTreeMap<String, PathBuf>,
    node_initrds: BTreeMap<String, PathBuf>,
    block_artifacts: BTreeMap<String, PathBuf>,
}

impl ScenarioSealAssets {
    fn has_any(&self) -> bool {
        self.kernel.is_some()
            || self.root_image.is_some()
            || self.initrd.is_some()
            || !self.node_kernels.is_empty()
            || !self.node_root_images.is_empty()
            || !self.node_initrds.is_empty()
            || !self.block_artifacts.is_empty()
    }
}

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
            execute_scenario_seal(
                seal_args,
                cli.store.as_deref(),
                &mut stdin.lock(),
                &mut stdout.lock(),
            )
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

fn env_asset_path(
    env_lookup: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Option<PathBuf> {
    env_lookup(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn resolve_seal_assets(
    args: &ScenarioSealArgs,
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<ScenarioSealAssets, CliError> {
    validate_optional_nonempty_path("--kernel", args.kernel.as_deref())?;
    validate_optional_nonempty_path("--root-image", args.root_image.as_deref())?;
    validate_optional_nonempty_path("--initrd", args.initrd.as_deref())?;

    let node_kernels = parse_node_path_overrides("--node-kernel", &args.node_kernel)?;
    let node_root_images = parse_node_path_overrides("--node-root-image", &args.node_root_image)?;
    let node_initrds = parse_node_path_overrides("--node-initrd", &args.node_initrd)?;
    let block_artifacts = parse_node_path_overrides("--block-artifact", &args.block_artifact)?;

    let (kernel, root_image, initrd) = if args.use_env_assets {
        (
            args.kernel
                .clone()
                .or_else(|| env_asset_path(&env_lookup, "CRUCIBLE_KERNEL")),
            args.root_image
                .clone()
                .or_else(|| env_asset_path(&env_lookup, "CRUCIBLE_ROOT_IMAGE")),
            args.initrd
                .clone()
                .or_else(|| env_asset_path(&env_lookup, "CRUCIBLE_INITRD")),
        )
    } else {
        (
            args.kernel.clone(),
            args.root_image.clone(),
            args.initrd.clone(),
        )
    };

    Ok(ScenarioSealAssets {
        kernel,
        root_image,
        initrd,
        node_kernels,
        node_root_images,
        node_initrds,
        block_artifacts,
    })
}

fn patch_scenario_toml_assets(
    raw: &str,
    assets: &ScenarioSealAssets,
    store_root: Option<&Path>,
) -> Result<String, CliError> {
    let mut doc: toml::Value = toml::from_str(raw)
        .map_err(|error| CliError::InvalidScenario(format!("parse scenario TOML: {error}")))?;

    let nodes = doc
        .as_table_mut()
        .and_then(|root| root.get_mut("world"))
        .and_then(toml::Value::as_table_mut)
        .and_then(|world| world.get_mut("node"))
        .and_then(toml::Value::as_array_mut)
        .ok_or_else(|| {
            CliError::InvalidScenario(String::from(
                "scenario TOML is missing `[[world.node]]` array",
            ))
        })?;

    // Classify VM nodes (no `kind` tag) vs I/O nodes (`kind = "block"` or `"nine_p"`).
    let mut vm_node_ids = BTreeSet::new();
    let mut block_io_node_ids = BTreeSet::new();
    let mut other_io_node_kinds = BTreeMap::new();

    for (index, node) in nodes.iter().enumerate() {
        let table = node.as_table().ok_or_else(|| {
            CliError::InvalidScenario(format!("world.node[{index}] must be a TOML table"))
        })?;
        let id = table
            .get("id")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| {
                CliError::InvalidScenario(format!("world.node[{index}] is missing string `id`"))
            })?;

        match table.get("kind") {
            None => {
                vm_node_ids.insert(id.to_owned());
            }
            Some(kind_value) => {
                let kind = kind_value.as_str().ok_or_else(|| {
                    CliError::InvalidScenario(format!(
                        "world.node `{id}` has non-string `kind` field"
                    ))
                })?;
                if kind == "block" {
                    block_io_node_ids.insert(id.to_owned());
                } else {
                    other_io_node_kinds.insert(id.to_owned(), kind.to_owned());
                }
            }
        }
    }

    // Fail closed on any unknown or mis-typed node target before hashing files or writing --store.
    for (flag, overrides) in [
        ("--node-kernel", &assets.node_kernels),
        ("--node-root-image", &assets.node_root_images),
        ("--node-initrd", &assets.node_initrds),
    ] {
        for node in overrides.keys() {
            if !vm_node_ids.contains(node) {
                if block_io_node_ids.contains(node) || other_io_node_kinds.contains_key(node) {
                    return Err(usage_error(format!(
                        "{flag} targets I/O node `{node}`, expected a VM node"
                    )));
                }
                return Err(usage_error(format!(
                    "{flag} names unknown VM node `{node}`"
                )));
            }
        }
    }

    for io_node in assets.block_artifacts.keys() {
        if !block_io_node_ids.contains(io_node) {
            if vm_node_ids.contains(io_node) {
                return Err(usage_error(format!(
                    "--block-artifact targets VM node `{io_node}`, expected a `kind = \"block\"` I/O node"
                )));
            }
            if let Some(kind) = other_io_node_kinds.get(io_node) {
                return Err(usage_error(format!(
                    "--block-artifact targets I/O node `{io_node}` of kind `{kind}`, expected `kind = \"block\"`"
                )));
            }
            return Err(usage_error(format!(
                "--block-artifact names unknown block I/O node `{io_node}`"
            )));
        }
    }

    // Deduplicate file hashing across shared paths.
    let mut vm_asset_digests: BTreeMap<PathBuf, String> = BTreeMap::new();
    for path in [
        assets.kernel.as_ref(),
        assets.root_image.as_ref(),
        assets.initrd.as_ref(),
    ]
    .into_iter()
    .flatten()
    .chain(assets.node_kernels.values())
    .chain(assets.node_root_images.values())
    .chain(assets.node_initrds.values())
    {
        if !vm_asset_digests.contains_key(path) {
            let (hash, _length) = hash_regular_file(path)?;
            vm_asset_digests.insert(path.clone(), format!("blake3:{}", hash.to_hex()));
        }
    }

    let mut block_asset_metadata: BTreeMap<PathBuf, (String, i64)> = BTreeMap::new();
    for path in assets.block_artifacts.values() {
        if !block_asset_metadata.contains_key(path) {
            let (hash, byte_len) = match store_root {
                Some(root) => put_blob_into_store(path, root)?,
                None => hash_regular_file(path)?,
            };
            let length_i64 = i64::try_from(byte_len).map_err(|_| {
                CliError::InvalidScenario(format!(
                    "block artifact `{}` length {byte_len} exceeds TOML integer range",
                    path.display()
                ))
            })?;
            block_asset_metadata.insert(
                path.clone(),
                (format!("blake3:{}", hash.to_hex()), length_i64),
            );
        }
    }

    for node in nodes.iter_mut() {
        let Some(table) = node.as_table_mut() else {
            continue;
        };
        let Some(id) = table
            .get("id")
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };

        match table.get("kind").and_then(toml::Value::as_str) {
            None => {
                for (field, path) in [
                    (
                        "kernel",
                        assets.node_kernels.get(&id).or(assets.kernel.as_ref()),
                    ),
                    (
                        "root_image",
                        assets
                            .node_root_images
                            .get(&id)
                            .or(assets.root_image.as_ref()),
                    ),
                    (
                        "initrd",
                        assets.node_initrds.get(&id).or(assets.initrd.as_ref()),
                    ),
                ] {
                    if let Some(path) = path {
                        let digest = vm_asset_digests.get(path).ok_or_else(|| {
                            backend_error(format!("missing BLAKE3 digest for `{}`", path.display()))
                        })?;
                        table.insert(field.to_owned(), toml::Value::String(digest.clone()));
                    }
                }
            }
            Some("block") => {
                if let Some(path) = assets.block_artifacts.get(&id) {
                    let (digest, length_i64) = block_asset_metadata.get(path).ok_or_else(|| {
                        backend_error(format!(
                            "missing block artifact metadata for `{}`",
                            path.display()
                        ))
                    })?;
                    table.insert(
                        String::from("artifact"),
                        toml::Value::String(digest.clone()),
                    );
                    table.insert(
                        String::from("artifact_length"),
                        toml::Value::Integer(*length_i64),
                    );
                }
            }
            Some(_) => {}
        }
    }

    toml::to_string(&doc).map_err(|error| {
        CliError::InvalidScenario(format!("serialize patched scenario TOML: {error}"))
    })
}

fn execute_scenario_seal(
    args: &ScenarioSealArgs,
    store_root: Option<&Path>,
    stdin: &mut impl Read,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    execute_scenario_seal_with_env(
        args,
        store_root,
        |name| std::env::var_os(name),
        stdin,
        stdout,
    )
}

fn execute_scenario_seal_with_env(
    args: &ScenarioSealArgs,
    store_root: Option<&Path>,
    env_lookup: impl Fn(&str) -> Option<OsString>,
    stdin: &mut impl Read,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    if args.in_place && is_stdin_path(&args.input) {
        return Err(usage_error(
            "--in-place cannot be used when reading from stdin (`-`)",
        ));
    }

    let assets = resolve_seal_assets(args, env_lookup)?;
    let raw = read_scenario_input(&args.input, stdin)?;
    let toml_input = if assets.has_any() {
        patch_scenario_toml_assets(&raw, &assets, store_root)?
    } else {
        raw
    };

    let form = crucible_engine::ScenarioDefForm::from_unsealed_toml(&toml_input)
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
                ..ScenarioSealArgs::default()
            },
            None,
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
                ..ScenarioSealArgs::default()
            },
            None,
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
                ..ScenarioSealArgs::default()
            },
            None,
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
                in_place: true,
                ..ScenarioSealArgs::default()
            },
            None,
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
                in_place: true,
                ..ScenarioSealArgs::default()
            },
            None,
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
                in_place: true,
                ..ScenarioSealArgs::default()
            },
            None,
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
                ..ScenarioSealArgs::default()
            },
            None,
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

    fn sample_unsealed_toml_with_omitted_assets_and_block() -> String {
        let seed = format!("0x{}", "00".repeat(31) + "2a");
        let ninep_hash = format!(
            "blake3:{}",
            crucible_engine::ContentHash::from_bytes(b"sample-9p-tree").to_hex()
        );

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
kernel = "blake3:placeholder"
root_image = ""
white_box = "disabled"

[world.node.ready_point]
kind = "console_marker"
marker = "READY"

[[world.node]]
kind = "block"
id = "data-disk"
owner = "node-a"
read_base_ns = 1000
write_base_ns = 1000
flush_ns = 2000
get_length_ns = 100
per_byte_ns = 1

[[world.node]]
kind = "nine_p"
id = "stage-9p"
owner = "node-b"
artifact = "{ninep_hash}"
control_ns = 0
data_ns = 0
per_byte_ns = 0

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
    fn scenario_seal_hashes_vm_assets_node_overrides_and_block_artifacts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store_root = dir.path().join("store");
        let input_path = dir.path().join("unsealed.toml");
        let out_path = dir.path().join("sealed.toml");

        let kernel_path = dir.path().join("vmlinuz");
        let root_a_path = dir.path().join("root-default.ext4");
        let root_b_path = dir.path().join("root-node-b.ext4");
        let initrd_path = dir.path().join("initrd.img");
        let disk_path = dir.path().join("data-disk.ext4");

        let kernel_bytes = b"synthetic linux kernel image";
        let root_a_bytes = b"synthetic default root filesystem";
        let root_b_bytes = b"synthetic node-b root filesystem";
        let initrd_bytes = b"synthetic initrd archive";
        let disk_bytes = vec![0x5a_u8; 4096];

        fs::write(&kernel_path, kernel_bytes).expect("write kernel");
        fs::write(&root_a_path, root_a_bytes).expect("write root-a");
        fs::write(&root_b_path, root_b_bytes).expect("write root-b");
        fs::write(&initrd_path, initrd_bytes).expect("write initrd");
        fs::write(&disk_path, &disk_bytes).expect("write block disk");
        fs::write(
            &input_path,
            sample_unsealed_toml_with_omitted_assets_and_block(),
        )
        .expect("write unsealed");

        let mut stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: input_path,
                out: Some(out_path.clone()),
                kernel: Some(kernel_path),
                root_image: Some(root_a_path),
                initrd: Some(initrd_path),
                node_root_image: vec![format!("node-b={}", root_b_path.display())],
                block_artifact: vec![format!("data-disk={}", disk_path.display())],
                ..ScenarioSealArgs::default()
            },
            Some(&store_root),
            &mut io::empty(),
            &mut stdout,
        )
        .expect("seal with asset flags should succeed");
        assert!(stdout.is_empty());

        let sealed_text = fs::read_to_string(&out_path).expect("read sealed");
        let form = crucible_engine::ScenarioDefForm::from_canonical_toml(&sealed_text)
            .expect("sealed output must pass strict from_canonical_toml");

        let expected_kernel = crucible_engine::ContentHash::from_bytes(kernel_bytes);
        let expected_root_a = crucible_engine::ContentHash::from_bytes(root_a_bytes);
        let expected_root_b = crucible_engine::ContentHash::from_bytes(root_b_bytes);
        let expected_initrd = crucible_engine::ContentHash::from_bytes(initrd_bytes);
        let expected_disk = crucible_engine::ContentHash::from_bytes(&disk_bytes);

        let node_a = form
            .world()
            .vm_nodes()
            .iter()
            .find(|vm| vm.id.name == "node-a")
            .expect("node-a present");
        assert_eq!(node_a.kernel.map(|r| r.hash()), Some(expected_kernel));
        assert_eq!(node_a.root_image.map(|r| r.hash()), Some(expected_root_a));
        assert_eq!(node_a.initrd.map(|r| r.hash()), Some(expected_initrd));

        let node_b = form
            .world()
            .vm_nodes()
            .iter()
            .find(|vm| vm.id.name == "node-b")
            .expect("node-b present");
        assert_eq!(node_b.kernel.map(|r| r.hash()), Some(expected_kernel));
        assert_eq!(node_b.root_image.map(|r| r.hash()), Some(expected_root_b));
        assert_eq!(node_b.initrd.map(|r| r.hash()), Some(expected_initrd));

        let data_disk = form
            .world()
            .io_nodes()
            .find(|io| io.id.name == "data-disk")
            .expect("data-disk present");
        let crucible_engine::WorldIoNodeKind::Block {
            base_image,
            base_length,
            ..
        } = &data_disk.kind
        else {
            panic!("expected block I/O node");
        };
        assert_eq!(base_image.hash(), expected_disk);
        assert_eq!(*base_length, disk_bytes.len() as u64);

        // When --store is provided, the block image bytes are persisted into the DAG store.
        let store = crucible_engine::LocalDagStore::new(store_root);
        let stored_disk = store.get(&expected_disk).expect("disk blob stored");
        assert_eq!(stored_disk, disk_bytes);
    }

    #[test]
    fn scenario_seal_block_artifact_without_store_hashes_without_writing_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input_path = dir.path().join("unsealed.toml");
        let kernel_path = dir.path().join("vmlinuz");
        let root_path = dir.path().join("root.ext4");
        let disk_path = dir.path().join("disk.ext4");

        let disk_bytes = vec![0xa5_u8; 8192];
        fs::write(&kernel_path, b"k").expect("write kernel");
        fs::write(&root_path, b"r").expect("write root");
        fs::write(&disk_path, &disk_bytes).expect("write disk");
        fs::write(
            &input_path,
            sample_unsealed_toml_with_omitted_assets_and_block(),
        )
        .expect("write unsealed");

        let mut stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: input_path,
                kernel: Some(kernel_path),
                root_image: Some(root_path),
                block_artifact: vec![format!("data-disk={}", disk_path.display())],
                ..ScenarioSealArgs::default()
            },
            None,
            &mut io::empty(),
            &mut stdout,
        )
        .expect("seal without --store should hash block artifact");

        let sealed_text = String::from_utf8(stdout).expect("utf8");
        let form = crucible_engine::ScenarioDefForm::from_canonical_toml(&sealed_text)
            .expect("valid canonical TOML");
        let data_disk = form
            .world()
            .io_nodes()
            .find(|io| io.id.name == "data-disk")
            .expect("data-disk present");
        let crucible_engine::WorldIoNodeKind::Block {
            base_image,
            base_length,
            ..
        } = &data_disk.kind
        else {
            panic!("expected block I/O node");
        };
        assert_eq!(
            base_image.hash(),
            crucible_engine::ContentHash::from_bytes(&disk_bytes)
        );
        assert_eq!(*base_length, disk_bytes.len() as u64);
    }

    #[test]
    fn scenario_seal_use_env_assets_fills_unset_flags_and_respects_cli_precedence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input_path = dir.path().join("unsealed.toml");
        let env_kernel = dir.path().join("env-kernel");
        let cli_kernel = dir.path().join("cli-kernel");
        let env_root = dir.path().join("env-root");
        let env_initrd = dir.path().join("env-initrd");

        fs::write(&env_kernel, b"env-kernel").expect("write env kernel");
        fs::write(&cli_kernel, b"cli-kernel").expect("write cli kernel");
        fs::write(&env_root, b"env-root").expect("write env root");
        fs::write(&env_initrd, b"env-initrd").expect("write env initrd");
        fs::write(&input_path, sample_unsealed_toml()).expect("write unsealed");

        let mut stdout = Vec::new();
        execute_scenario_seal_with_env(
            &ScenarioSealArgs {
                input: input_path,
                kernel: Some(cli_kernel.clone()),
                use_env_assets: true,
                ..ScenarioSealArgs::default()
            },
            None,
            |name| match name {
                "CRUCIBLE_KERNEL" => Some(env_kernel.as_os_str().to_os_string()),
                "CRUCIBLE_ROOT_IMAGE" => Some(env_root.as_os_str().to_os_string()),
                "CRUCIBLE_INITRD" => Some(env_initrd.as_os_str().to_os_string()),
                _ => None,
            },
            &mut io::empty(),
            &mut stdout,
        )
        .expect("seal with --use-env-assets should succeed");

        let sealed = String::from_utf8(stdout).expect("utf8");
        let form = crucible_engine::ScenarioDefForm::from_canonical_toml(&sealed)
            .expect("valid canonical TOML");
        for vm in form.world().vm_nodes() {
            assert_eq!(
                vm.kernel.map(|r| r.hash()),
                Some(crucible_engine::ContentHash::from_bytes(b"cli-kernel"))
            );
            assert_eq!(
                vm.root_image.map(|r| r.hash()),
                Some(crucible_engine::ContentHash::from_bytes(b"env-root"))
            );
            assert_eq!(
                vm.initrd.map(|r| r.hash()),
                Some(crucible_engine::ContentHash::from_bytes(b"env-initrd"))
            );
        }
    }

    #[test]
    fn scenario_seal_asset_flags_fail_closed_on_unknown_nodes_and_missing_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input_path = dir.path().join("unsealed.toml");
        let valid_file = dir.path().join("asset.bin");
        fs::write(&valid_file, b"bytes").expect("write asset");
        fs::write(
            &input_path,
            sample_unsealed_toml_with_omitted_assets_and_block(),
        )
        .expect("write unsealed");

        let cases = [
            (
                "unknown VM node",
                ScenarioSealArgs {
                    input: input_path.clone(),
                    node_kernel: vec![format!("ghost={}", valid_file.display())],
                    ..ScenarioSealArgs::default()
                },
                "unknown VM node `ghost`",
            ),
            (
                "VM override targeting block I/O node",
                ScenarioSealArgs {
                    input: input_path.clone(),
                    node_root_image: vec![format!("data-disk={}", valid_file.display())],
                    ..ScenarioSealArgs::default()
                },
                "targets I/O node `data-disk`",
            ),
            (
                "block artifact targeting unknown I/O node",
                ScenarioSealArgs {
                    input: input_path.clone(),
                    block_artifact: vec![format!("missing-disk={}", valid_file.display())],
                    ..ScenarioSealArgs::default()
                },
                "unknown block I/O node `missing-disk`",
            ),
            (
                "block artifact targeting VM node",
                ScenarioSealArgs {
                    input: input_path.clone(),
                    block_artifact: vec![format!("node-a={}", valid_file.display())],
                    ..ScenarioSealArgs::default()
                },
                "targets VM node `node-a`",
            ),
            (
                "block artifact targeting nine_p I/O node",
                ScenarioSealArgs {
                    input: input_path.clone(),
                    block_artifact: vec![format!("stage-9p={}", valid_file.display())],
                    ..ScenarioSealArgs::default()
                },
                "of kind `nine_p`",
            ),
        ];

        for (label, args, expected_needle) in cases {
            let err = execute_scenario_seal(&args, None, &mut io::empty(), &mut Vec::new())
                .expect_err(label);
            assert_eq!(err.exit_code(), 64, "{label} should be a usage error");
            assert!(
                err.to_string().contains(expected_needle),
                "{label}: expected `{expected_needle}` in `{err}`"
            );
        }

        // Missing file fails closed.
        let missing_err = execute_scenario_seal(
            &ScenarioSealArgs {
                input: input_path,
                kernel: Some(dir.path().join("does-not-exist")),
                ..ScenarioSealArgs::default()
            },
            None,
            &mut io::empty(),
            &mut Vec::new(),
        )
        .expect_err("non-existent kernel path must fail");
        assert!(missing_err.to_string().contains("does-not-exist"));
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
            "-o",
            "sealed.toml",
            "-i",
        ]);
        assert!(short_conflict.is_err(), "-o and -i must conflict in clap");

        let asset_cli = Cli::try_parse_from([
            "crucible",
            "--store",
            ".crucible/store",
            "scenario",
            "seal",
            "--kernel",
            "/tmp/k",
            "--root-image",
            "/tmp/r",
            "--initrd",
            "/tmp/i",
            "--node-kernel",
            "a=/tmp/ka",
            "--node-root-image",
            "b=/tmp/rb",
            "--node-initrd",
            "b=/tmp/ib",
            "--use-env-assets",
            "--block-artifact",
            "data-disk=/tmp/disk.ext4",
            "draft.toml",
            "-o",
            "sealed.toml",
        ])
        .expect("asset flags must parse on scenario seal");
        let Commands::Scenario(ScenarioArgs {
            command: ScenarioCommand::Seal(seal_args),
        }) = asset_cli.command
        else {
            panic!("expected scenario seal");
        };
        assert_eq!(seal_args.out, Some(PathBuf::from("sealed.toml")));
        assert_eq!(seal_args.kernel, Some(PathBuf::from("/tmp/k")));
        assert_eq!(seal_args.root_image, Some(PathBuf::from("/tmp/r")));
        assert_eq!(seal_args.initrd, Some(PathBuf::from("/tmp/i")));
        assert_eq!(seal_args.node_kernel, vec![String::from("a=/tmp/ka")]);
        assert_eq!(seal_args.node_root_image, vec![String::from("b=/tmp/rb")]);
        assert_eq!(seal_args.node_initrd, vec![String::from("b=/tmp/ib")]);
        assert!(seal_args.use_env_assets);
        assert_eq!(
            seal_args.block_artifact,
            vec![String::from("data-disk=/tmp/disk.ext4")]
        );
    }

    #[test]
    fn scenario_seal_and_validate_round_trips_human_readable_selectables() {
        let mut unsealed =
            sample_unsealed_toml().replace("white_box = \"disabled\"", "white_box = \"enabled\"");
        unsealed.push_str(
            r#"
[[selectable]]
node = "node-a"
name = "app.fast_path"
kind = "bool"
default = false

[[selectable]]
node = "node-a"
name = "app.retry_limit"
kind = "u64"
required = true
min = 1
max = 5
default = 2
unit = "attempts"

[[selectable]]
node = "node-b"
name = "app.skew_ms"
kind = "i64"
min = -10
max = 10
step = 5
default = 0
unit = "ms"

[[selectable]]
node = "node-b"
name = "app.mode"
kind = "discrete"
alternatives = ["fast", "safe"]
default = "safe"
"#,
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let draft_path = dir.path().join("draft-selectables.toml");
        let sealed_path = dir.path().join("sealed-selectables.toml");
        fs::write(&draft_path, &unsealed).expect("write draft");

        let mut stdout = Vec::new();
        execute_scenario_seal(
            &ScenarioSealArgs {
                input: draft_path,
                out: Some(sealed_path.clone()),
                ..ScenarioSealArgs::default()
            },
            None,
            &mut io::empty(),
            &mut stdout,
        )
        .expect("crucible scenario seal must compile human-readable selectables");

        let sealed_text = fs::read_to_string(&sealed_path).expect("read sealed output");
        assert!(
            sealed_text.contains("canonical_hex"),
            "sealed scenario TOML must emit canonical_hex selectables"
        );
        assert!(
            !sealed_text.contains("kind = \"discrete\""),
            "sealed scenario TOML must not retain unsealed selectable authoring fields"
        );

        let report = execute_scenario_validate(
            &ScenarioValidateArgs { input: sealed_path },
            OutputFormat::Json,
            &mut io::empty(),
        )
        .expect("crucible scenario validate must accept sealed human-readable selectables");
        let parsed: serde_json::Value =
            serde_json::from_str(&report).expect("validate report JSON");
        assert_eq!(parsed["valid"], serde_json::Value::Bool(true));

        let form = crucible_engine::ScenarioDefForm::from_canonical_toml(&sealed_text)
            .expect("sealed scenario parses canonically");
        assert_eq!(form.selectables().declarations().len(), 4);
        assert!(form.selectables().declaration("app.fast_path").is_some());
        assert!(form.selectables().declaration("app.retry_limit").is_some());
        assert!(form.selectables().declaration("app.skew_ms").is_some());
        assert!(form.selectables().declaration("app.mode").is_some());
    }
}
