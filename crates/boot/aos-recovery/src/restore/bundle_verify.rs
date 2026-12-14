//! Offline recovery bundle signature, manifest, PE-identity, and verity checks.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use aos_boot_identity::{BootSlot, parse_normal, parse_recovery, pe::read_uki_text};
use aos_boot_media::{MediaError, Tools};

use crate::trust;
use crate::{HELPER_TIMEOUT, VERITY_TIMEOUT, run_bounded_helper};

use super::{BUNDLE_DIR, Component, RestoreError, bounded_regular, stderr_reason};

const MANIFEST: &str = "/run/aos-recovery/media/aos/recovery/recovery-bundle.json";
const SIGNATURE: &str = "/run/aos-recovery/media/aos/recovery/recovery-bundle.json.sig";
const MAX_COMPONENTS: usize = 10;
const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;
const MAX_SMALL_COMPONENT_BYTES: u64 = 4096;

const MANIFEST_FILTER: &str = r#"
  def exact_keys($expected_keys): (keys | sort) == ($expected_keys | sort);
  def digest: type == "string" and test("^[0-9a-f]{64}$");
  def positive_integer: type == "number" and floor == . and . > 0;
  def expected: {
    "root-image": "root.img", "root-verity": "root.verity",
    "root-hash": "root.roothash", "normal-uki-a": "uki-a.efi",
    "normal-uki-b": "uki-b.efi", "recovery-uki-a": "recovery-a.efi",
    "recovery-uki-b": "recovery-b.efi", "recovery-entry-a": "recovery-a.conf",
    "recovery-entry-b": "recovery-b.conf", "image-metadata": "image-info.json"
  };
  if (. | exact_keys(["schema", "release", "architecture", "platform",
                       "recovery_abi", "components"]))
     and .schema == "aos.recovery-bundle/v1"
     and (.release | type == "string" and test("^[A-Za-z0-9._+-]+$") and length <= 128)
     and (.architecture | type == "string" and test("^[A-Za-z0-9_-]+$") and length <= 64)
     and (.platform | type == "string" and test("^[A-Za-z0-9._-]+$") and length <= 128)
     and (.recovery_abi | positive_integer)
     and (.components | type == "array" and length == 10)
     and ([.components[].id] | unique | length) == 10
     and all(.components[];
       exact_keys(["id", "path", "byte_size", "sha256"])
       and (expected[.id] // "") == .path
       and (.byte_size | positive_integer)
       and (.sha256 | digest))
     and ([.components[].id] | sort) == (expected | keys | sort)
  then ([.release, .architecture, .platform, (.recovery_abi | tostring)] | @tsv),
       (.components[] | [.id, .path, (.byte_size | tostring), .sha256] | @tsv)
  else error("invalid recovery bundle manifest")
  end
"#;

pub(super) fn verify_manifest_signature() -> Result<(), RestoreError> {
    bounded_regular(Path::new(MANIFEST), 256 * 1024)?;
    bounded_regular(Path::new(SIGNATURE), 16 * 1024)?;
    trust::verify_detached_signature(Path::new(MANIFEST), Path::new(SIGNATURE))
        .map_err(RestoreError::Manifest)
}

pub(super) fn parse_manifest() -> Result<(String, BTreeMap<String, Component>), RestoreError> {
    let text = project_manifest(Path::new("/bin/jq"), Path::new(MANIFEST))?;
    let os_release_bytes =
        aos_boot_media::read_bounded_file(Path::new("/etc/os-release"), MAX_OS_RELEASE_BYTES)?;
    let os_release = String::from_utf8(os_release_bytes)
        .map_err(|error| RestoreError::Manifest(error.to_string()))?;
    parse_manifest_projection(&text, &os_release, std::env::consts::ARCH)
}

pub(super) fn project_manifest(jq: &Path, manifest: &Path) -> Result<String, RestoreError> {
    let mut command = Command::new(jq);
    command.args(["-er", MANIFEST_FILTER]).arg(manifest);
    let output = run_bounded_helper(&mut command, HELPER_TIMEOUT)?;
    if !output.status.success() {
        return Err(RestoreError::Manifest(stderr_reason(&output)));
    }
    String::from_utf8(output.stdout).map_err(|error| RestoreError::Manifest(error.to_string()))
}

pub(super) fn parse_manifest_projection(
    text: &str,
    os_release: &str,
    architecture: &str,
) -> Result<(String, BTreeMap<String, Component>), RestoreError> {
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or_else(|| RestoreError::Manifest("manifest projection is empty".into()))?;
    let header = header.split('\t').collect::<Vec<_>>();
    if header.len() != 4 {
        return Err(RestoreError::Manifest(
            "manifest identity projection is malformed".into(),
        ));
    }
    let platform = unique_os_release(os_release, "AOS_PLATFORM")?;
    let recovery_abi = unique_os_release(os_release, "AOS_RECOVERY_ABI")?;
    if header[1] != architecture || header[2] != platform || header[3] != recovery_abi {
        return Err(RestoreError::Manifest(
            "bundle architecture, platform, or recovery ABI is incompatible".into(),
        ));
    }
    let release = header[0].to_string();
    let mut components = BTreeMap::new();
    for line in lines {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 4 {
            return Err(RestoreError::Manifest(
                "component projection is malformed".into(),
            ));
        }
        let size = fields[2]
            .parse::<u64>()
            .map_err(|error| RestoreError::Manifest(error.to_string()))?;
        let path = Path::new(BUNDLE_DIR).join(fields[1]);
        components.insert(
            fields[0].to_string(),
            Component {
                path,
                byte_size: size,
                sha256: fields[3].to_string(),
            },
        );
    }
    if components.len() != MAX_COMPONENTS {
        return Err(RestoreError::Manifest(
            "manifest component count changed after projection".into(),
        ));
    }
    Ok((release, components))
}

fn unique_os_release<'a>(os_release: &'a str, key: &str) -> Result<&'a str, RestoreError> {
    let values = os_release
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter_map(|(found, value)| (found == key).then_some(value.trim_matches('"')))
        .collect::<Vec<_>>();
    match values.as_slice() {
        [value] if !value.is_empty() => Ok(value),
        _ => Err(RestoreError::Manifest(format!(
            "signed UKI os-release has no unique {key}"
        ))),
    }
}

pub(super) fn verify_exact_directory(
    components: &BTreeMap<String, Component>,
) -> Result<(), RestoreError> {
    let mut expected = components
        .values()
        .filter_map(|component| component.path.file_name().map(OsStr::to_owned))
        .collect::<BTreeSet<_>>();
    expected.insert(OsStr::new("recovery-bundle.json").to_owned());
    expected.insert(OsStr::new("recovery-bundle.json.sig").to_owned());
    aos_boot_media::directory::verify_exact_directory(Path::new(BUNDLE_DIR), &expected, false)
        .map_err(|error| match error {
            aos_boot_media::MediaError::Io(io_err) => RestoreError::Io(io_err),
            other => RestoreError::Manifest(other.to_string()),
        })
}

pub(super) fn verify_component(id: &str, component: &Component) -> Result<(), RestoreError> {
    let maximum = match id {
        "root-image" | "root-verity" => 64 * 1024 * 1024 * 1024_u64,
        "normal-uki-a" | "normal-uki-b" | "recovery-uki-a" | "recovery-uki-b" => 512 * 1024 * 1024,
        "image-metadata" => 1024 * 1024,
        "root-hash" | "recovery-entry-a" | "recovery-entry-b" => 4096,
        _ => return Err(RestoreError::Manifest(format!("unknown component {id}"))),
    };
    if component.byte_size == 0 {
        return Err(RestoreError::Component(format!("{id} is empty")));
    }
    if component.byte_size > maximum {
        return Err(RestoreError::Component(format!(
            "{id} exceeds its {maximum}-byte bound"
        )));
    }
    let tools = Tools::initrd();
    aos_boot_media::digest::verify_file(
        &tools,
        &component.path,
        component.byte_size,
        &component.sha256,
    )
    .map_err(|error| match error {
        MediaError::Io(io_err) => RestoreError::Io(io_err),
        MediaError::Helper(reason) => RestoreError::Helper(reason),
        other => RestoreError::Component(format!("{id}: {other}")),
    })
}

pub(super) fn canonical_bundle_root_hash(
    components: &BTreeMap<String, Component>,
) -> Result<String, RestoreError> {
    let component = components
        .get("root-hash")
        .ok_or_else(|| RestoreError::Manifest("bundle has no root-hash component".into()))?;
    let bytes = aos_boot_media::read_bounded_file(&component.path, MAX_SMALL_COMPONENT_BYTES)?;
    let text =
        String::from_utf8(bytes).map_err(|error| RestoreError::Component(error.to_string()))?;
    let root_hash = text.trim();
    if !aos_boot_media::digest::is_canonical(root_hash) {
        return Err(RestoreError::Component(
            "root-hash is not canonical lowercase SHA-256".into(),
        ));
    }
    Ok(root_hash.to_string())
}

pub(super) fn verify_bundle_uki_identity(
    id: &str,
    component: &Component,
    release: &str,
    root_hash: &str,
) -> Result<(), RestoreError> {
    if trust::verify_uki(&component.path).is_err() {
        return Err(RestoreError::Component(format!(
            "{id} is not authorized by Secure Boot db"
        )));
    }

    let cmdline = extract_uki_section(&component.path, "cmdline", id)?;
    match id {
        "normal-uki-a" | "normal-uki-b" => {
            let identity = parse_normal(&cmdline)
                .map_err(|error| RestoreError::Component(format!("{id}: {error}")))?;
            let expected = if id.ends_with("-a") {
                BootSlot::A
            } else {
                BootSlot::B
            };
            if identity.slot != expected {
                return Err(RestoreError::Component(format!(
                    "{id} signed command line selects the wrong slot"
                )));
            }
            if identity.root_hash != root_hash {
                return Err(RestoreError::Component(format!(
                    "{id} signed root hash disagrees with root.roothash"
                )));
            }
            let os_release = extract_uki_section(&component.path, "osrel", id)?;
            if unique_os_release(&os_release, "AOS_RELEASE_ID")? != release {
                return Err(RestoreError::Component(format!(
                    "{id} signed release disagrees with the bundle"
                )));
            }
        }
        "recovery-uki-a" | "recovery-uki-b" => {
            parse_recovery(&cmdline)
                .map_err(|error| RestoreError::Component(format!("{id}: {error}")))?;
            let os_release = extract_uki_section(&component.path, "osrel", id)?;
            let expected_copy = if id.ends_with("-a") { "A" } else { "B" };
            if unique_os_release(&os_release, "VERSION_ID")? != release
                || unique_os_release(&os_release, "AOS_RECOVERY_COPY")? != expected_copy
                || unique_os_release(&os_release, "AOS_RECOVERY_ABI")? != "1"
            {
                return Err(RestoreError::Component(format!(
                    "{id} signed release, copy, or ABI disagrees with the bundle"
                )));
            }
        }
        _ => {
            return Err(RestoreError::Component(format!(
                "unexpected UKI component {id}"
            )));
        }
    }
    Ok(())
}

pub(super) fn verify_bundle_verity(
    components: &BTreeMap<String, Component>,
    root_hash: &str,
) -> Result<(), RestoreError> {
    let root = components
        .get("root-image")
        .ok_or_else(|| RestoreError::Manifest("bundle has no root-image component".into()))?;
    let hash = components
        .get("root-verity")
        .ok_or_else(|| RestoreError::Manifest("bundle has no root-verity component".into()))?;
    let mut command = Command::new("/bin/veritysetup");
    command
        .arg("verify")
        .arg(&root.path)
        .arg(&hash.path)
        .arg(root_hash);
    let output = run_bounded_helper(&mut command, VERITY_TIMEOUT)?;
    if !output.status.success() {
        return Err(RestoreError::Component(format!(
            "root image and verity tree are incoherent: {}",
            stderr_reason(&output)
        )));
    }
    Ok(())
}

pub(super) fn verify_recovery_entries(
    components: &BTreeMap<String, Component>,
    release: &str,
) -> Result<(), RestoreError> {
    for (suffix, copy) in [("a", "A"), ("b", "B")] {
        let component = components
            .get(&format!("recovery-entry-{suffix}"))
            .ok_or_else(|| {
                RestoreError::Manifest(format!("bundle has no recovery-entry-{suffix} component"))
            })?;
        let expected =
            format!("title AOS Recovery {copy} ({release})\nefi /EFI/AOS/recovery-{suffix}.efi\n");
        if aos_boot_media::read_bounded_file(&component.path, MAX_SMALL_COMPONENT_BYTES)?
            != expected.as_bytes()
        {
            return Err(RestoreError::Component(format!(
                "recovery-entry-{suffix} is not canonical for the bundle"
            )));
        }
    }
    Ok(())
}

pub(super) fn extract_uki_section(
    uki: &Path,
    section: &str,
    id: &str,
) -> Result<String, RestoreError> {
    read_uki_text(uki, section).map_err(|error| {
        RestoreError::Component(format!("cannot inspect .{section} in {id}: {error}"))
    })
}
