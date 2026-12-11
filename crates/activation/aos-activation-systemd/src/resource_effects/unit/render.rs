//! Renders checked systemd unit definitions for slices, swaps, mounts, and timers.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_activation::activation::Invocation;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::resource_effects::{key, normalized_path};

pub(super) const UNIT_ROOT: &str = "/etc/systemd/system";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Definition {
    pub(super) unit: String,
    pub(super) text: String,
    pub(super) target: String,
    pub(super) enabled: bool,
    pub(super) revision: String,
    pub(super) swap_source: Option<String>,
    pub(super) trigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) optional_mount_source: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Swap {
    name: String,
    source: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    priority: Option<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    name: String,
    #[serde(default)]
    optional: bool,
    source: String,
    destination: String,
    #[serde(default)]
    filesystem: Option<String>,
    #[serde(default)]
    options: Vec<String>,
    #[serde(default)]
    timeout_millis: Option<u64>,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Timer {
    name: String,
    target: String,
    schedule: Schedule,
    #[serde(default)]
    persistent: bool,
    #[serde(default = "accuracy")]
    accuracy_millis: u64,
    #[serde(default)]
    randomized_delay_millis: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResourceGroup {
    pub(super) name: String,
    #[serde(default = "resource_group_description")]
    pub(super) description: String,
    #[serde(default)]
    pub(super) bootstrap: bool,
    // The checked graph resolves this provider-owned ordering input before
    // invocation. It does not alter the rendered group's manager definition.
    #[serde(default, rename = "bootstrapResource")]
    _bootstrap_resource: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Schedule {
    Calendar {
        expression: String,
    },
    Interval {
        initial_delay_millis: u64,
        interval_millis: u64,
    },
}

fn resource_group_description() -> String {
    "Package service resource group".into()
}

fn yes() -> bool {
    true
}

fn accuracy() -> u64 {
    60_000
}

pub(super) fn resource_group_name(name: &str) -> Result<()> {
    let suffix = name
        .strip_prefix("aos-pkg-")
        .context("resource group must use the package namespace")?;
    ensure!(
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
        "resource group name is not canonical"
    );
    ensure!(
        name.len() + ".slice".len() <= 255,
        "resource group exceeds systemd unit name limit"
    );
    Ok(())
}

fn checked_group(invocation: &Invocation) -> Result<()> {
    let identity = &invocation.effect.identity;
    ensure!(
        identity.len() >= 4,
        "resource group has no package owner identity"
    );
    let owner = &identity[identity.len() - 4];
    ensure!(
        owner == &invocation.effect.owner
            && identity[identity.len() - 3] == "serviceManagement"
            && identity[identity.len() - 2] == "resourceGroup",
        "resource group owner differs from its authenticated effect identity"
    );
    let input: ResourceGroup = serde_json::from_value(invocation.input.clone())?;
    resource_group_name(&input.name)?;
    let namespace = format!("aos-pkg-{owner}");
    ensure!(
        input.name == namespace || input.name.starts_with(&format!("{namespace}-")),
        "resource group belongs to another package namespace"
    );
    Ok(())
}

pub(super) fn scalar(value: &str) -> Result<String> {
    ensure!(
        !value.chars().any(char::is_control),
        "unit value contains a control character"
    );
    ensure!(
        value == value.trim() && !value.ends_with('\\'),
        "unit scalar cannot require whitespace or continuation escaping"
    );

    // These directives consume the whole value, without Exec*= unquoting.
    // Preserve literal path characters and escape only manager specifiers.
    Ok(value.replace('%', "%%"))
}

pub(super) fn path_unit(path: &str, suffix: &str) -> Result<String> {
    normalized_path(path)?;
    let mut name = String::new();
    for (index, byte) in path.trim_start_matches('/').bytes().enumerate() {
        match byte {
            b'/' => name.push('-'),
            b'.' if index == 0 => name.push_str("\\x2e"),
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b':' => {
                name.push(char::from(byte))
            }
            _ => name.push_str(&format!("\\x{byte:02x}")),
        }
    }
    ensure!(!name.is_empty(), "root is not an ancillary unit resource");
    let unit = format!("{name}.{suffix}");
    ensure!(unit.len() <= 255, "unit name exceeds systemd limit");
    Ok(unit)
}

pub(super) fn revision_uri(unit: &str, revision: &str) -> String {
    let encoded: String = unit
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    format!(
        "file:/etc/aos/ability-revisions/{encoded}/sha256/{}",
        revision.trim_start_matches("sha256:")
    )
}

pub(super) fn definition(invocation: &Invocation, ability: &str) -> Result<Definition> {
    if ability == "resourceGroup" {
        checked_group(invocation)?;
    }
    definition_for(
        &invocation.id,
        &invocation.revision,
        ability,
        &invocation.input,
    )
}

pub(super) fn definition_for(
    id: &str,
    revision: &str,
    ability: &str,
    input: &Value,
) -> Result<Definition> {
    let mut optional_mount_source = None;
    let (unit, title, body, target, enabled, swap_source, trigger) = match ability {
        "resourceGroup" => {
            let input: ResourceGroup = serde_json::from_value(input.clone())?;
            resource_group_name(&input.name)?;
            (
                format!("{}.slice", input.name),
                input.description,
                "[Slice]\n".into(),
                "slices.target",
                true,
                None,
                None,
            )
        }
        "swap" => {
            let input: Swap = serde_json::from_value(input.clone())?;
            let unit = path_unit(&input.source, "swap")?;
            let mut body = format!("[Swap]\nWhat={}\n", scalar(&input.source)?);
            if let Some(priority) = input.priority {
                body.push_str(&format!("Priority={priority}\n"));
            }
            (
                unit,
                input.name,
                body,
                "swap.target",
                input.enabled,
                Some(input.source),
                None,
            )
        }
        "mount" => {
            let input: Mount = serde_json::from_value(input.clone())?;
            normalized_path(&input.source)?;
            let unit = path_unit(&input.destination, "mount")?;
            if input.optional {
                optional_mount_source = Some(input.source.clone());
            }
            let mut body = if input.optional {
                format!("ConditionPathExists={}\n\n", scalar(&input.source)?)
            } else {
                String::new()
            };
            body.push_str(&format!(
                "[Mount]\nWhat={}\nWhere={}\n",
                scalar(&input.source)?,
                scalar(&input.destination)?
            ));
            if let Some(filesystem) = input.filesystem {
                ensure!(!filesystem.is_empty(), "empty filesystem type");
                body.push_str(&format!("Type={}\n", scalar(&filesystem)?));
            }
            let mut options = input.options;
            if input.optional && !options.iter().any(|option| option == "nofail") {
                options.push("nofail".into());
            }
            if !options.is_empty() {
                ensure!(
                    options
                        .iter()
                        .all(|option| !option.is_empty() && !option.contains(',')),
                    "ambiguous mount options"
                );
                body.push_str(&format!("Options={}\n", scalar(&options.join(","))?));
            }
            if let Some(timeout) = input.timeout_millis {
                body.push_str(&format!("TimeoutSec={timeout}ms\n"));
            }
            (
                unit,
                input.name,
                body,
                "local-fs.target",
                input.enabled,
                None,
                None,
            )
        }
        "scheduledActivation" => {
            let input: Timer = serde_json::from_value(input.clone())?;
            ensure!(
                input.target.ends_with(".service")
                    && !input.target.contains(['/', '\0', '\n'])
                    && input.target.len() <= 255,
                "timer target must be a canonical service unit"
            );
            let unit = format!("aos-{}.timer", &key(id)[..40]);
            let mut body = format!("[Timer]\nUnit={}\n", scalar(&input.target)?);
            match input.schedule {
                Schedule::Calendar { expression } => {
                    ensure!(!expression.is_empty(), "calendar expression is empty");
                    body.push_str(&format!("OnCalendar={}\n", scalar(&expression)?));
                }
                Schedule::Interval {
                    initial_delay_millis,
                    interval_millis,
                } => {
                    ensure!(interval_millis > 0, "timer interval must be positive");
                    body.push_str(&format!(
                        "OnBootSec={initial_delay_millis}ms\nOnUnitActiveSec={interval_millis}ms\n"
                    ));
                }
            }
            body.push_str(&format!(
                "Persistent={}\nAccuracySec={}ms\nRandomizedDelaySec={}ms\n",
                if input.persistent { "yes" } else { "no" },
                input.accuracy_millis,
                input.randomized_delay_millis
            ));
            (
                unit,
                input.name,
                body,
                "timers.target",
                true,
                None,
                Some(input.target),
            )
        }
        _ => bail!("unsupported unit resource"),
    };
    let text = format!(
        "[Unit]\nDescription={}\nDocumentation={}\n\n{body}",
        scalar(&title)?,
        scalar(&revision_uri(&unit, &format!("sha256:{revision}")))?
    );
    Ok(Definition {
        unit,
        text,
        target: target.into(),
        enabled,
        revision: format!("sha256:{revision}"),
        swap_source,
        trigger,
        optional_mount_source,
    })
}

pub(super) fn unit_path(definition: &Definition) -> PathBuf {
    Path::new(UNIT_ROOT).join(&definition.unit)
}

pub(super) fn link_path(definition: &Definition) -> PathBuf {
    Path::new(UNIT_ROOT)
        .join(format!("{}.wants", definition.target))
        .join(&definition.unit)
}

pub(super) fn resource_outputs(
    desired: &Definition,
    active: &aos_systemd_client::UnitActiveState,
) -> Value {
    let mut outputs = json!({"resource": desired.unit});
    if let Some(name) = desired.unit.strip_suffix(".slice") {
        outputs["name"] = json!(name);
    }
    if desired.unit.ends_with(".mount") {
        outputs["state"] = json!(if !desired.enabled {
            "disabled"
        } else if active.is_active() {
            "mounted"
        } else {
            "unavailable"
        });
    }
    outputs
}
