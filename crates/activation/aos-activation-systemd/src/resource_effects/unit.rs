//! Realizes mount, swap, timer, and package slice units with pinned manager jobs.
//!
//! Private JSON ownership records retain both sides of interrupted transitions:
//!
//! ```json
//! {"owner":"effect-id","desired":{"unit":"dev-swap.swap","text":"...",
//! "target":"swap.target","enabled":true,"revision":"sha256:...",
//! "swap_source":"/dev/swap","trigger":null},"retiring":null,"complete":true}
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_activation::activation::Invocation;
use aos_systemd_client::PinnedSystemdManager;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{atomic_write, key, normalized_path, private_directory, read_regular, state_path};

#[cfg(all(test, feature = "systemd-parser-tests"))]
mod parser_tests;
mod resource_group;

pub use resource_group::render_resource_groups;

const UNIT_ROOT: &str = "/etc/systemd/system";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    unit: String,
    text: String,
    target: String,
    enabled: bool,
    revision: String,
    swap_source: Option<String>,
    trigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    optional_mount_source: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedState {
    owner: String,
    desired: Definition,
    retiring: Option<Definition>,
    complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image: Option<resource_group::AdoptedImageAlias>,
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
struct ResourceGroup {
    name: String,
    #[serde(default = "resource_group_description")]
    description: String,
    #[serde(default)]
    bootstrap: bool,
    // The checked graph resolves this provider-owned ordering input before
    // invocation. It does not alter the rendered group's manager definition.
    #[serde(default, rename = "bootstrapResource")]
    _bootstrap_resource: Option<String>,
}

fn resource_group_description() -> String {
    "Package service resource group".into()
}

fn resource_group_name(name: &str) -> Result<()> {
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

fn yes() -> bool {
    true
}
fn accuracy() -> u64 {
    60_000
}

fn scalar(value: &str) -> Result<String> {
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

fn path_unit(path: &str, suffix: &str) -> Result<String> {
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

fn revision_uri(unit: &str, revision: &str) -> String {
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

fn definition(invocation: &Invocation, ability: &str) -> Result<Definition> {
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

fn definition_for(id: &str, revision: &str, ability: &str, input: &Value) -> Result<Definition> {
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

fn unit_path(definition: &Definition) -> PathBuf {
    Path::new(UNIT_ROOT).join(&definition.unit)
}
fn link_path(definition: &Definition) -> PathBuf {
    Path::new(UNIT_ROOT)
        .join(format!("{}.wants", definition.target))
        .join(&definition.unit)
}

fn owned_file(definition: &Definition) -> Result<bool> {
    owned_file_at(&unit_path(definition), definition)
}

fn owned_file_at(path: &Path, definition: &Definition) -> Result<bool> {
    match read_regular(path, 262_144)? {
        Some(bytes) => {
            ensure!(
                bytes == definition.text.as_bytes(),
                "installed unit differs from ownership record"
            );
            Ok(true)
        }
        None => Ok(false),
    }
}

fn check_link(definition: &Definition) -> Result<bool> {
    match fs::symlink_metadata(link_path(definition)) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_symlink()
                    && fs::read_link(link_path(definition))? == unit_path(definition),
                "enablement link is foreign"
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

async fn owned_identity(manager: &PinnedSystemdManager, definition: &Definition) -> Result<String> {
    let identity = manager
        .unit_identity_at_revision(&definition.unit, &definition.revision)
        .await?;
    let (fragment, dropins) = manager
        .unit_definition_paths_exact(&definition.unit, &identity)
        .await?;
    ensure!(
        Path::new(&fragment) == unit_path(definition) && dropins.is_empty(),
        "manager unit definition is foreign or extended"
    );
    Ok(identity)
}

async fn manager_absent(manager: &PinnedSystemdManager, definition: &Definition) -> Result<bool> {
    match manager.unit_identity(&definition.unit).await {
        Err(error) if error.is_no_such_unit() => Ok(true),
        Ok(identity) => {
            let (fragment, dropins) = manager
                .unit_definition_paths_exact(&definition.unit, &identity)
                .await?;
            let active = manager
                .active_state_exact(&definition.unit, &identity)
                .await?;
            Ok(fragment.is_empty()
                && dropins.is_empty()
                && active == aos_systemd_client::UnitActiveState::Inactive)
        }
        Err(error) => Err(error.into()),
    }
}

async fn image_manager_owned(
    manager: &PinnedSystemdManager,
    desired: &Definition,
) -> Result<String> {
    let identity = manager.unit_identity(&desired.unit).await?;
    let (fragment, dropins) = manager
        .unit_definition_paths_exact(&desired.unit, &identity)
        .await?;
    ensure!(
        Path::new(&fragment) == unit_path(desired) && dropins.is_empty(),
        "image group manager definition is foreign or extended"
    );
    Ok(identity)
}

async fn retire(manager: &PinnedSystemdManager, definition: &Definition) -> Result<()> {
    if !owned_file(definition)? {
        ensure!(
            !check_link(definition)?,
            "owned unit disappeared while enablement remains"
        );
        if manager_absent(manager, definition).await? {
            return Ok(());
        }
        match manager.unit_identity(&definition.unit).await {
            Err(error) if error.is_no_such_unit() => return Ok(()),
            Ok(identity) => {
                let exact = owned_identity(manager, definition).await?;
                ensure!(
                    identity == exact
                        && manager
                            .active_state_exact_revision(
                                &definition.unit,
                                &identity,
                                &definition.revision
                            )
                            .await?
                            == aos_systemd_client::UnitActiveState::Inactive,
                    "missing unit remains active or differs from ownership record"
                );
                manager.daemon_reload().await?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
    if !manager_absent(manager, definition).await? {
        let identity = owned_identity(manager, definition).await?;
        let job = manager
            .stop_unit_exact_revision(&definition.unit, &identity, &definition.revision)
            .await?;
        ensure!(
            job.result.is_done(),
            "owned unit stop failed: {}",
            job.result.label()
        );
    }
    if check_link(definition)? {
        fs::remove_file(link_path(definition))?;
    }
    fs::remove_file(unit_path(definition))?;
    manager.daemon_reload().await?;
    Ok(())
}

/// Converges or observes one exact owned unit through a pinned manager.
///
/// # Errors
/// Returns an error for malformed inputs, foreign resource state, lost manager
/// identity, or unsuccessful unit jobs.
pub(super) async fn execute(invocation: &Invocation, action: &str, ability: &str) -> Result<Value> {
    let desired = definition(invocation, ability)?;
    let path = state_path(invocation, "unit");
    let previous: Option<OwnedState> = read_regular(&path, 1_048_576)?
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose()?;
    if let Some(owned_state) = &previous {
        ensure!(
            owned_state.owner == invocation.id,
            "unit ownership record owner differs"
        );
    }

    let manager = PinnedSystemdManager::connect().await?;
    let group = if ability == "resourceGroup" {
        Some(serde_json::from_value::<ResourceGroup>(
            invocation.input.clone(),
        )?)
    } else {
        None
    };
    let seed = group.as_ref().map(resource_group::seed_text).transpose()?;
    let initial_image = verify_image_alias_context(
        &manager,
        invocation,
        action,
        &desired,
        previous.as_ref(),
        group.as_ref(),
        seed.as_deref(),
    )
    .await?;

    if action == "observe" {
        if initial_image.is_some()
            || previous
                .as_ref()
                .is_some_and(|owned_state| owned_state.image.is_some())
        {
            return Ok(json!({"status":"retry-safe"}));
        }
        return Ok(
            match observe(&manager, invocation, &desired, previous.as_ref()).await {
                Ok(value) => value,
                Err(_) => json!({"status":"indeterminate"}),
            },
        );
    }
    if action == "remove" {
        return execute_remove(&manager, &path, &desired, previous, seed.as_deref()).await;
    }

    if let Some(trigger) = &desired.trigger {
        // A deferred service result is canonical; aliases must not redirect a timer.
        manager.unit_identity(trigger).await?;
    }
    let parent = path.parent().context("ownership record has no parent")?;
    private_directory(parent)?;

    let mut owned_state =
        prepare_owned_state(&manager, invocation, &desired, previous, initial_image).await?;
    converge_unit(&manager, &path, &desired, &mut owned_state, seed.as_deref()).await
}

async fn verify_image_alias_context(
    manager: &PinnedSystemdManager,
    invocation: &Invocation,
    action: &str,
    desired: &Definition,
    previous: Option<&OwnedState>,
    group: Option<&ResourceGroup>,
    seed: Option<&str>,
) -> Result<Option<resource_group::AdoptedImageAlias>> {
    if let Some(owned_state) = previous
        && let Some(image) = &owned_state.image
    {
        ensure!(
            !owned_state.complete
                && owned_state.retiring.is_none()
                && owned_state.desired == *desired
                && group.is_some_and(|input| input.bootstrap),
            "finish pending image group conversion before changing policy"
        );
        resource_group::alias_at(
            &unit_path(desired),
            image,
            seed.context("adopted image alias is not a group")?,
            &desired.text,
            resource_group::read_member,
        )?;
    }

    let initial_image = if previous.is_none()
        && action != "remove"
        && invocation.action == aos_activation::activation::Action::Apply
    {
        group
            .map(|input| {
                resource_group::initial_at(&unit_path(desired), input, resource_group::read_member)
            })
            .transpose()?
            .flatten()
    } else {
        None
    };

    if initial_image.is_some()
        || previous.is_some_and(|owned_state| owned_state.image.is_some())
    {
        image_manager_owned(manager, desired).await?;
    }

    Ok(initial_image)
}

async fn execute_remove(
    manager: &PinnedSystemdManager,
    path: &Path,
    desired: &Definition,
    previous: Option<OwnedState>,
    seed: Option<&str>,
) -> Result<Value> {
    let Some(owned_state) = previous else {
        ensure!(
            read_regular(&unit_path(desired), 262_144)?.is_none() && !check_link(desired)?,
            "resource exists without ownership record"
        );
        ensure!(
            manager_absent(manager, desired).await?,
            "manager resource exists without ownership record"
        );
        return Ok(json!({}));
    };

    if let Some(image) = &owned_state.image {
        let enabled = check_link(desired)?;
        let identity = image_manager_owned(manager, desired).await?;
        let job = manager.stop_unit_exact(&desired.unit, &identity).await?;
        ensure!(job.result.is_done(), "image group stop failed");
        if resource_group::alias_at(
            &unit_path(desired),
            image,
            seed.context("missing group seed")?,
            &desired.text,
            resource_group::read_member,
        )? || owned_file(desired)?
        {
            fs::remove_file(unit_path(desired))?;
        }
        if enabled {
            fs::remove_file(link_path(desired))?;
        }
        fs::File::open(UNIT_ROOT)?.sync_all()?;
        manager.daemon_reload().await?;
        fs::remove_file(path)?;
        return Ok(json!({}));
    }

    if let Some(retiring) = &owned_state.retiring {
        retire(manager, retiring).await?;
    }
    retire(manager, &owned_state.desired).await?;
    fs::remove_file(path)?;
    Ok(json!({}))
}

async fn prepare_owned_state(
    manager: &PinnedSystemdManager,
    invocation: &Invocation,
    desired: &Definition,
    previous: Option<OwnedState>,
    initial_image: Option<resource_group::AdoptedImageAlias>,
) -> Result<OwnedState> {
    match previous {
        Some(owned_state) if owned_state.desired == *desired => Ok(owned_state),
        Some(owned_state) => {
            ensure!(
                owned_state.retiring.is_none(),
                "finish interrupted prior transition before changing desired state"
            );
            Ok(OwnedState {
                owner: invocation.id.clone(),
                desired: desired.clone(),
                retiring: Some(owned_state.desired),
                complete: false,
                image: None,
            })
        }
        None => {
            if initial_image.is_none() {
                ensure!(
                    read_regular(&unit_path(desired), 262_144)?.is_none()
                        && !check_link(desired)?,
                    "resource name is already owned"
                );
                ensure!(
                    manager_absent(manager, desired).await?,
                    "manager resource is already owned"
                );
            } else {
                ensure!(!check_link(desired)?, "image group has unowned enablement");
            }
            Ok(OwnedState {
                owner: invocation.id.clone(),
                desired: desired.clone(),
                retiring: None,
                complete: false,
                image: initial_image,
            })
        }
    }
}

async fn converge_unit(
    manager: &PinnedSystemdManager,
    path: &Path,
    desired: &Definition,
    owned_state: &mut OwnedState,
    seed: Option<&str>,
) -> Result<Value> {
    atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    if let Some(image) = &owned_state.image
        && resource_group::alias_at(
            &unit_path(desired),
            image,
            seed.context("missing group seed")?,
            &desired.text,
            resource_group::read_member,
        )?
    {
        // The adopted alias is recorded durably before the alias disappears. A crash
        // in this gap is recoverable; installing uses no-clobber below.
        fs::remove_file(unit_path(desired))?;
        fs::File::open(UNIT_ROOT)?.sync_all()?;
    }
    if let Some(retiring) = &owned_state.retiring {
        retire(manager, retiring).await?;
        owned_state.retiring = None;
        atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    }

    if !owned_file(desired)? {
        let mut temporary = tempfile::NamedTempFile::new_in(UNIT_ROOT)?;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
        temporary.write_all(desired.text.as_bytes())?;
        temporary.as_file().sync_all()?;
        temporary
            .persist_noclobber(unit_path(desired))
            .map_err(|error| error.error)?;
    }

    let enabled = check_link(desired)?;
    if desired.enabled && !enabled {
        fs::create_dir_all(
            link_path(desired)
                .parent()
                .context("link parent missing")?,
        )?;
        std::os::unix::fs::symlink(unit_path(desired), link_path(desired))?;
    } else if !desired.enabled && enabled {
        fs::remove_file(link_path(desired))?;
    }

    manager.daemon_reload().await?;
    manager.load_unit(&desired.unit).await?;
    let identity = owned_identity(manager, desired).await?;
    if owned_state.image.take().is_some() {
        fs::File::open(UNIT_ROOT)?.sync_all()?;
        atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    }

    let source_missing = optional_mount_source_missing(desired)?;
    let job = if desired.enabled && !source_missing {
        Some(
            manager
                .start_unit_exact_revision(&desired.unit, &identity, &desired.revision)
                .await?,
        )
    } else if !desired.enabled {
        Some(
            manager
                .stop_unit_exact_revision(&desired.unit, &identity, &desired.revision)
                .await?,
        )
    } else {
        None
    };
    if let Some(job) = job {
        ensure!(
            job.result.is_done(),
            "owned unit convergence failed: {}",
            job.result.label()
        );
    }

    let active = manager
        .active_state_exact_revision(&desired.unit, &identity, &desired.revision)
        .await?;
    ensure!(
        resource_converged(desired, &active, source_missing),
        "owned resource did not reach its requested availability"
    );
    owned_state.complete = true;
    atomic_write(path, &serde_json::to_vec(owned_state)?, 0o600)?;
    Ok(resource_outputs(desired, &active))
}

/// Distinguishes an absent optional source from inaccessible or invalid paths.
fn optional_mount_source_missing(desired: &Definition) -> Result<bool> {
    let Some(source) = &desired.optional_mount_source else {
        return Ok(false);
    };
    match fs::metadata(source) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn resource_converged(
    desired: &Definition,
    active: &aos_systemd_client::UnitActiveState,
    source_missing: bool,
) -> bool {
    if !desired.enabled {
        *active == aos_systemd_client::UnitActiveState::Inactive
    } else {
        active.is_active()
            || (desired.optional_mount_source.is_some()
                && source_missing
                && *active == aos_systemd_client::UnitActiveState::Inactive)
    }
}

fn resource_outputs(desired: &Definition, active: &aos_systemd_client::UnitActiveState) -> Value {
    let mut outputs = json!({"resource":desired.unit});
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

async fn observe(
    manager: &PinnedSystemdManager,
    invocation: &Invocation,
    desired: &Definition,
    owned_state: Option<&OwnedState>,
) -> Result<Value> {
    let Some(owned_state) = owned_state else {
        ensure!(
            read_regular(&unit_path(desired), 262_144)?.is_none() && !check_link(desired)?,
            "unowned unit exists"
        );
        ensure!(
            manager_absent(manager, desired).await?,
            "unowned manager unit exists"
        );
        return Ok(
            json!({"status": if invocation.action == aos_activation::activation::Action::Remove { "absent" } else { "retry-safe" }}),
        );
    };
    let mut needs_reload = false;
    let same_unit_transition = owned_state
        .retiring
        .as_ref()
        .is_some_and(|old| old.unit == owned_state.desired.unit);
    for definition in owned_state
        .retiring
        .iter()
        .chain((!same_unit_transition).then_some(&owned_state.desired))
    {
        if owned_file(definition)? {
            if manager_absent(manager, definition).await? {
                needs_reload = true;
            } else {
                owned_identity(manager, definition).await?;
            }
        } else {
            ensure!(!check_link(definition)?, "orphan enablement link");
            if manager_absent(manager, definition).await? {
                // Unit files live in the volatile /etc upper. A retained ownership record
                // can outlive them across boot; proven manager absence permits
                // recreating the exact definition rather than claiming current.
                needs_reload = true;
                continue;
            }
            match manager.unit_identity(&definition.unit).await {
                Err(error) if error.is_no_such_unit() => {}
                Ok(identity) => {
                    let exact = owned_identity(manager, definition).await?;
                    ensure!(
                        identity == exact
                            && manager
                                .active_state_exact_revision(
                                    &definition.unit,
                                    &identity,
                                    &definition.revision
                                )
                                .await?
                                == aos_systemd_client::UnitActiveState::Inactive,
                        "orphan manager resource is active or foreign"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    if invocation.action == aos_activation::activation::Action::Remove
        || owned_state.retiring.is_some()
        || owned_state.desired != *desired
        || !owned_state.complete
        || needs_reload
    {
        return Ok(json!({"status":"retry-safe"}));
    }
    ensure!(
        owned_file(desired)? && check_link(desired)? == desired.enabled,
        "owned resource is incomplete"
    );
    if let Some(trigger) = &desired.trigger {
        manager.unit_identity(trigger).await?;
    }
    let identity = owned_identity(manager, desired).await?;
    let active = manager
        .active_state_exact_revision(&desired.unit, &identity, &desired.revision)
        .await?;
    let converged = resource_converged(desired, &active, optional_mount_source_missing(desired)?);
    if !converged {
        return Ok(json!({"status":"retry-safe"}));
    }
    if let Some(source) = &desired.swap_source {
        let swaps = fs::read_to_string("/proc/swaps")?;
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let expected = fs::metadata(source)?;
        let matches = swaps
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().next())
            .any(|path| {
                if path == source {
                    return true;
                }
                fs::metadata(path).is_ok_and(|actual| {
                    if expected.file_type().is_block_device() {
                        actual.file_type().is_block_device() && actual.rdev() == expected.rdev()
                    } else {
                        actual.is_file()
                            && actual.dev() == expected.dev()
                            && actual.ino() == expected.ino()
                    }
                })
            });
        ensure!(
            matches == desired.enabled,
            "owned swap kernel state differs from desired activation"
        );
    }
    Ok(json!({"status":"current","outputs":resource_outputs(desired, &active)}))
}

#[cfg(test)]
mod tests;
