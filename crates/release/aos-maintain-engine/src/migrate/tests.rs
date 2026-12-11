//! Unit tests for `aos maintain migrate`.

use std::fs;

use anyhow::Result;
use aos_package_maintenance::presentation::CommandDisposition;

use crate::options::MaintainMigrateRisk;

use super::execute::execute_migration;
use super::rewrite::inspect_and_migrate;
use super::target::resolve_target;
use super::{FileStatus, HelperKind, InspectionOutcome, MigrateMode, MigrateOptions, SeriesSpec};

fn default_options(mode: MigrateMode) -> MigrateOptions {
    MigrateOptions {
        mode,
        risk: None,
        series: None,
        repology: None,
    }
}

fn create_temp_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("pkgs/tools")).expect("pkgs/tools");
    fs::create_dir_all(dir.path().join("pkgs/security")).expect("pkgs/security");
    fs::write(dir.path().join("flake.nix"), "{ }\n").expect("flake.nix");
    dir
}

#[test]
fn migrates_github_release_url_to_mk_github_upstream() -> Result<()> {
    let recipe = r#"##! demo — Demo CLI tool
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "1.8.2";
in
  mkDerivation {
    pname = "demo";
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/example/demo/releases/download/demo-${version}/demo-${version}.tar.gz"
      ];
      hash = "sha256-cbjW6PX+gfbG0NEQ44kiUfbOdu0JWr0xXibm4Rk6868=";
    };

    buildDeps = [gnumake];
  }
"#;
    let outcome = inspect_and_migrate(
        "pkgs/tools/demo.nix",
        recipe,
        &MigrateOptions {
            mode: MigrateMode::Preview,
            risk: Some(MaintainMigrateRisk::High),
            series: None,
            repology: Some("demo-tool".to_string()),
        },
    )?;

    let InspectionOutcome::Migrated(planned) = outcome else {
        panic!("expected successful migration, got {outcome:?}");
    };
    assert_eq!(planned.helper, HelperKind::MkGithubUpstream);
    assert_eq!(planned.provider, "github-releases");
    assert_eq!(planned.unit_id, "demo-1");
    assert_eq!(planned.version, "1.8.2");
    assert_eq!(planned.repository.as_deref(), Some("example/demo"));
    assert!(planned.warnings.is_empty());

    let out = &planned.formatted_source;
    assert!(out.contains("mkGithubUpstream,"));
    assert!(!out.contains("fetchurl"));
    assert!(out.contains("upstream = mkGithubUpstream {"));
    assert!(out.contains("upstreamId = \"demo-1.8.2\";"));
    assert!(out.contains("tagPrefix = \"demo-\";"));
    assert!(out.contains("repology = \"demo-tool\";"));
    assert!(out.contains("riskFloor = \"high\";"));
    assert!(out.contains("version = \"=${version}\";"));
    assert!(out.contains("src = upstream.components.main.sources.source;"));
    assert!(out.contains("update = upstream.update;"));
    assert!(planned.patch.contains("--- a/pkgs/tools/demo.nix"));
    assert!(planned.patch.contains("+++ b/pkgs/tools/demo.nix"));
    Ok(())
}

#[test]
fn migrates_github_tag_archive_url_to_mk_github_upstream() -> Result<()> {
    let recipe = r#"##! audit — Linux audit userspace
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "4.2.1";
in
  mkDerivation {
    pname = "audit";
    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/linux-audit/audit-userspace/archive/refs/tags/v${version}.tar.gz"
      ];
      hash = "sha256-QodtGV7i3tGeX3LXZkCW7uMUkoqjatNGcZulslgY/IQ=";
    };

    buildDeps = [gnumake];
  }
"#;
    let outcome = inspect_and_migrate(
        "pkgs/security/audit.nix",
        recipe,
        &default_options(MigrateMode::Preview),
    )?;

    let InspectionOutcome::Migrated(planned) = outcome else {
        panic!("expected successful migration, got {outcome:?}");
    };
    assert_eq!(planned.helper, HelperKind::MkGithubUpstream);
    assert_eq!(planned.provider, "github-tags");
    assert_eq!(
        planned.repository.as_deref(),
        Some("linux-audit/audit-userspace")
    );
    assert!(
        planned
            .formatted_source
            .contains("provider = \"github-tags\";")
    );
    assert!(planned.formatted_source.contains("tagPrefix = \"v\";"));
    assert!(
        planned
            .formatted_source
            .contains("upstreamId = \"v4.2.1\";")
    );
    assert!(planned.formatted_source.contains("riskFloor = \"high\";"));
    assert!(planned.formatted_source.contains("\"archive\""));
    assert!(planned.formatted_source.contains("\"refs\""));
    assert!(planned.formatted_source.contains("\"tags\""));
    Ok(())
}

#[test]
fn migrates_generic_https_tarball_to_mk_upstream() -> Result<()> {
    let openssl_recipe = r#"##! OpenSSL — TLS and cryptography library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "4.0.3";
in
  mkDerivation {
    pname = "openssl";
    inherit version;

    src = fetchurl {
      urls = [
        "https://www.openssl.org/source/openssl-${version}.tar.gz"
      ];
      hash = "sha256-MltcgGFnwTtAsf/q3+AkgZfADszEzxI+weKNLS/SFtk=";
    };

    buildDeps = [gnumake];
  }
"#;
    let outcome = inspect_and_migrate(
        "pkgs/security/openssl.nix",
        openssl_recipe,
        &default_options(MigrateMode::Preview),
    )?;

    let InspectionOutcome::Migrated(planned) = outcome else {
        panic!("expected successful migration, got {outcome:?}");
    };
    assert_eq!(planned.helper, HelperKind::MkUpstream);
    assert_eq!(planned.provider, "github-releases");
    assert_eq!(planned.unit_id, "openssl-4");
    assert_eq!(planned.repository.as_deref(), Some("openssl/openssl"));
    assert!(planned.warnings.is_empty());

    let out = &planned.formatted_source;
    assert!(out.contains("mkUpstream,"));
    assert!(out.contains("schema = \"aos.package-update/v1\";"));
    assert!(out.contains("currentVersion = \"4.0.3\";"));
    assert!(out.contains("upstreamId = \"openssl-4.0.3\";"));
    assert!(out.contains("repository = \"openssl/openssl\";"));
    assert!(out.contains("advisors.repology.project = \"openssl\";"));
    assert!(out.contains("authority = \"www.openssl.org\";"));
    assert!(out.contains("riskFloor = \"critical\";"));
    assert!(out.contains("update = upstream.forPackage {member = \"openssl\";};"));

    // Unknown non-GitHub tarball emits structured placeholder + warning.
    let unknown_recipe = r#"{
  mkDerivation,
  fetchurl,
}:
mkDerivation {
  pname = "widget";
  version = "2.4.0";
  src = fetchurl {
    urls = ["https://downloads.example.org/releases/widget-${version}.tar.xz"];
    hash = "sha256-16BlR4Ok2lKdG7eTt62cMxgCCvd2Z7yuNfldDkKnkvM=";
  };
}
"#;
    let unknown = inspect_and_migrate(
        "pkgs/tools/widget.nix",
        unknown_recipe,
        &MigrateOptions {
            mode: MigrateMode::Preview,
            risk: None,
            series: Some(SeriesSpec::parse("2.4")?),
            repology: Some("widget-pkg".to_string()),
        },
    )?;
    let InspectionOutcome::Migrated(unknown_plan) = unknown else {
        panic!("expected migration with warning, got {unknown:?}");
    };
    assert_eq!(unknown_plan.helper, HelperKind::MkUpstream);
    assert_eq!(unknown_plan.unit_id, "widget-2.4");
    assert!(!unknown_plan.warnings.is_empty());
    assert!(
        unknown_plan
            .formatted_source
            .contains("advisors.repology.project = \"widget-pkg\";")
    );
    assert!(unknown_plan.formatted_source.contains("minor = 4;"));
    assert!(unknown_plan.formatted_source.contains("inherit version;"));
    Ok(())
}

#[test]
fn reports_already_migrated_for_mk_upstream_and_mk_github_upstream() -> Result<()> {
    let gh_recipe = r#"{ mkDerivation, mkGithubUpstream }: let
  upstream = mkGithubUpstream { unitId = "demo-1"; };
in mkDerivation { pname = "demo"; version = upstream.version; }
"#;
    let full_recipe = r#"{ mkDerivation, mkUpstream }: let
  upstream = mkUpstream { unitId = "demo-1"; };
in mkDerivation { pname = "demo"; version = upstream.version; }
"#;
    assert!(matches!(
        inspect_and_migrate(
            "pkgs/tools/demo.nix",
            gh_recipe,
            &default_options(MigrateMode::Preview)
        )?,
        InspectionOutcome::AlreadyMigrated {
            helper: HelperKind::MkGithubUpstream
        }
    ));
    assert!(matches!(
        inspect_and_migrate(
            "pkgs/tools/demo.nix",
            full_recipe,
            &default_options(MigrateMode::Preview)
        )?,
        InspectionOutcome::AlreadyMigrated {
            helper: HelperKind::MkUpstream
        }
    ));
    Ok(())
}

#[test]
fn refuses_unsupported_recipes_fail_closed() -> Result<()> {
    let multi_source = r#"{ mkDerivation, fetchurl }: let
  version = "1.0.0";
  extra = fetchurl { urls = ["https://example.org/a.tar.gz"]; hash = "sha256-AAA="; };
in mkDerivation {
  pname = "multi";
  inherit version;
  src = fetchurl { urls = ["https://example.org/b-${version}.tar.gz"]; hash = "sha256-BBB="; };
}
"#;
    assert!(matches!(
        inspect_and_migrate("pkgs/tools/multi.nix", multi_source, &default_options(MigrateMode::Preview))?,
        InspectionOutcome::Unsupported(msg) if msg.contains("2 `fetchurl` calls")
    ));

    let fetchgit_recipe = r#"{ mkDerivation, fetchgit }: let
  version = "1.0.0";
in mkDerivation {
  pname = "gitpkg";
  inherit version;
  src = fetchgit { url = "https://github.com/org/repo"; rev = "v${version}"; hash = "sha256-AAA="; };
}
"#;
    assert!(matches!(
        inspect_and_migrate("pkgs/tools/gitpkg.nix", fetchgit_recipe, &default_options(MigrateMode::Preview))?,
        InspectionOutcome::Unsupported(msg) if msg.contains("fetchgit")
    ));

    let custom_interp = r#"{ mkDerivation, fetchurl }: let
  version = "3.53.4";
  srcVersion = "3530400";
in mkDerivation {
  pname = "sqlite";
  inherit version;
  src = fetchurl { urls = ["https://www.sqlite.org/2026/sqlite-autoconf-${srcVersion}.tar.gz"]; hash = "sha256-AAA="; };
}
"#;
    assert!(matches!(
        inspect_and_migrate("pkgs/db/sqlite.nix", custom_interp, &default_options(MigrateMode::Preview))?,
        InspectionOutcome::Unsupported(msg) if msg.contains("unsupported Nix interpolation")
    ));

    let http_recipe = r#"{ mkDerivation, fetchurl }: let
  version = "1.0.0";
in mkDerivation {
  pname = "insecure";
  inherit version;
  src = fetchurl { urls = ["http://example.org/insecure-${version}.tar.gz"]; hash = "sha256-AAA="; };
}
"#;
    assert!(matches!(
        inspect_and_migrate("pkgs/tools/insecure.nix", http_recipe, &default_options(MigrateMode::Preview))?,
        InspectionOutcome::Unsupported(msg) if msg.contains("non-HTTPS")
    ));
    Ok(())
}

#[test]
fn check_write_and_json_envelope_end_to_end() -> Result<()> {
    let repo = create_temp_repo();
    let recipe_path = repo.path().join("pkgs/tools/sample.nix");
    fs::write(
        &recipe_path,
        r#"##! sample — Test package
{
  lib,
  mkDerivation,
  fetchurl,
}: let
  version = "1.2.3";
in
  mkDerivation {
    pname = "sample";
    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/andyl-technologies/sample/releases/download/v${version}/sample-${version}.tar.xz"
      ];
      hash = "sha256-16BlR4Ok2lKdG7eTt62cMxgCCvd2Z7yuNfldDkKnkvM=";
    };
  }
"#,
    )?;

    // 1. `--check` fails before migration.
    let (check_report, check_disp, _, _) = execute_migration(
        repo.path(),
        &["sample".to_string()],
        &default_options(MigrateMode::Check),
    )?;
    assert_eq!(check_disp, CommandDisposition::ActionRequired);
    assert_eq!(check_report.status, "needs-migration");
    assert_eq!(check_report.files.len(), 1);
    assert_eq!(check_report.files[0].status, FileStatus::NeedsMigration);

    // 2. Preview JSON envelope carries status, files, patch, provider, warnings.
    let (preview_report, preview_disp, _, _) = execute_migration(
        repo.path(),
        &["sample".to_string()],
        &default_options(MigrateMode::Preview),
    )?;
    assert_eq!(preview_disp, CommandDisposition::Success);
    let json = serde_json::to_value(&preview_report)?;
    assert_eq!(json["status"], "preview");
    assert_eq!(json["provider"], "github-releases");
    assert!(json["files"].is_array());
    assert_eq!(json["files"][0]["path"], "pkgs/tools/sample.nix");
    assert!(
        json["patch"]
            .as_str()
            .is_some_and(|patch| patch.contains("mkGithubUpstream"))
    );
    assert!(json["warnings"].is_array());
    // Preview must not modify disk.
    assert!(fs::read_to_string(&recipe_path)?.contains("fetchurl"));

    // 3. `--write` atomically rewrites the file.
    let (write_report, write_disp, _, _) = execute_migration(
        repo.path(),
        &["pkgs/tools/sample.nix".to_string()],
        &default_options(MigrateMode::Write),
    )?;
    assert_eq!(write_disp, CommandDisposition::Success);
    assert_eq!(write_report.status, "migrated");
    assert_eq!(write_report.files[0].status, FileStatus::Migrated);
    let written = fs::read_to_string(&recipe_path)?;
    assert!(written.contains("mkGithubUpstream"));
    assert!(written.contains("update = upstream.update;"));

    // 4. Subsequent `--check` succeeds with `already-migrated`.
    let (recheck_report, recheck_disp, _, _) = execute_migration(
        repo.path(),
        &["sample".to_string()],
        &default_options(MigrateMode::Check),
    )?;
    assert_eq!(recheck_disp, CommandDisposition::Success);
    assert_eq!(recheck_report.status, "already-migrated");
    assert_eq!(recheck_report.files[0].status, FileStatus::AlreadyMigrated);
    Ok(())
}

#[test]
fn preserves_multi_url_mirrors_and_rejects_manual_or_traversal_targets() -> Result<()> {
    let multi_mirror = r#"##! libarchive — Multi-format archive library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "3.8.9";
in
  mkDerivation {
    pname = "libarchive";
    version = "=${version}";
    src = fetchurl {
      urls = [
        "https://www.libarchive.org/downloads/libarchive-${version}.tar.xz"
        "https://github.com/libarchive/libarchive/releases/download/v${version}/libarchive-${version}.tar.xz"
      ];
      hash = "sha256-iIyTT52VZI7LkWPcjiOrgKR27LgajxFUcEoie1tnbd4=";
    };
    buildDeps = [gnumake];
  }
"#;
    let outcome = inspect_and_migrate(
        "pkgs/libs/libarchive.nix",
        multi_mirror,
        &default_options(MigrateMode::Preview),
    )?;
    let InspectionOutcome::Migrated(planned) = outcome else {
        panic!("expected multi-mirror migration, got {outcome:?}");
    };
    assert_eq!(planned.helper, HelperKind::MkUpstream);
    assert_eq!(planned.provider, "github-releases");
    assert!(
        planned
            .formatted_source
            .contains("authority = \"www.libarchive.org\";")
    );
    assert!(
        planned
            .formatted_source
            .contains("authority = \"github.com\";")
    );
    assert!(planned.formatted_source.contains("\"codeload.github.com\""));
    assert!(planned.formatted_source.contains("\"www.libarchive.org\""));

    let manual = r#"{ mkDerivation, mkManualUpstream }: let
  upstream = mkManualUpstream { unitId = "linux-6"; };
in mkDerivation { pname = "linux"; version = upstream.version; }
"#;
    assert!(matches!(
        inspect_and_migrate("pkgs/kernel/linux.nix", manual, &default_options(MigrateMode::Preview))?,
        InspectionOutcome::Unsupported(msg) if msg.contains("mkManualUpstream")
    ));

    let repo = create_temp_repo();
    assert!(resolve_target(repo.path(), "../outside.nix").is_err());
    assert!(resolve_target(repo.path(), "nonexistent-pkg").is_err());
    assert!(SeriesSpec::parse("1.2.3").is_err());
    assert!(SeriesSpec::parse("").is_err());
    Ok(())
}

#[test]
fn write_mode_is_atomic_when_batch_contains_unsupported_recipe() -> Result<()> {
    let repo = create_temp_repo();
    let good_path = repo.path().join("pkgs/tools/good.nix");
    let bad_path = repo.path().join("pkgs/tools/bad.nix");
    let good_src = r#"{ mkDerivation, fetchurl }: let
  version = "1.0.0";
in mkDerivation {
  pname = "good";
  inherit version;
  src = fetchurl {
    urls = ["https://github.com/org/good/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-16BlR4Ok2lKdG7eTt62cMxgCCvd2Z7yuNfldDkKnkvM=";
  };
}
"#;
    fs::write(&good_path, good_src)?;
    fs::write(
        &bad_path,
        r#"{ mkDerivation, fetchgit }: mkDerivation { pname = "bad"; version = "1.0.0"; src = fetchgit { url = "https://github.com/org/bad"; rev = "v1.0.0"; hash = "sha256-AAA="; }; }"#,
    )?;

    let (report, disp, _, _) = execute_migration(
        repo.path(),
        &["good".to_string(), "bad".to_string()],
        &default_options(MigrateMode::Write),
    )?;
    assert_eq!(disp, CommandDisposition::OperationFailed);
    assert_eq!(report.status, "failed");
    // Good file must remain untouched when another target in the batch failed.
    assert_eq!(fs::read_to_string(&good_path)?, good_src);
    Ok(())
}
