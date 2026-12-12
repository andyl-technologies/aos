//! Cross-store dynamic receipt handoff acceptance verification.

use std::path::PathBuf;

use anyhow::{Context as _, Result, ensure};
use aos_activation::adapter::CancellationToken;
use serde::Deserialize;

use crate::boot_configuration::{handoff, reader};

use super::{Fixture, command};

#[derive(Deserialize)]
struct DynamicFixture {
    #[serde(flatten)]
    fixture: Fixture,
    #[serde(rename = "sourceAuthorization")]
    authorization: PathBuf,
    #[serde(rename = "sourcePlan")]
    plan: PathBuf,
}

pub(super) async fn run_dynamic_receipt_handoff() -> Result<()> {
    let path = std::env::var_os("AOS_BOOT_HANDOFF_FIXTURE")
        .context("dynamic preparation fixture is required")?;
    let fixture: DynamicFixture = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    let executable =
        PathBuf::from(std::env::var_os("AOS_NIX_STORE").context("source-built store is required")?);
    ensure!(
        std::env::var("AOS_NIX_EVAL_STORE")?.starts_with("local?root="),
        "dynamic handoff requires a private selected source store"
    );
    let cancellation = CancellationToken::default();
    let scratch = tempfile::tempdir()?;
    let target = scratch.path().join("target");
    tokio::fs::create_dir(&target).await?;
    let initrd = command(
        &fixture.fixture.initrd,
        &scratch.path().join("initrd"),
        None,
        &executable,
    )?;

    ensure!(
        handoff::handoff_in(&initrd, &fixture.fixture.binding, &target, &cancellation).is_err()
            && tokio::fs::read_dir(&target)
                .await?
                .next_entry()
                .await?
                .is_none(),
        "uncommitted preparation mutated the target store"
    );
    aos_package_manager::native_deployment::apply(&initrd, &cancellation)?;
    let committed = reader::read_committed_preparation(&initrd, &fixture.fixture.binding)?;
    let roots = [
        committed.result.authorized_input.clone(),
        committed.result.committed_plan.clone(),
    ];
    ensure!(
        roots[0] != fixture.authorization && roots[1] != fixture.plan,
        "preparation reused prebuilt roots instead of creating dynamic receipts"
    );
    let mut source_bytes = Vec::new();
    for (root, original) in roots.iter().zip([&fixture.authorization, &fixture.plan]) {
        let bytes = reader::read_immutable_bounded(root, &executable, 2 * 1024 * 1024)?;
        ensure!(
            bytes == reader::read_immutable_bounded(original, &executable, 2 * 1024 * 1024)?
                && !tokio::fs::try_exists(target.join(root.strip_prefix("/")?)).await?,
            "dynamic receipt bytes changed or were already present in the target"
        );
        let mut dump = aos_nix::identity::store_nar_command(
            &executable,
            root.to_str().context("receipt UTF-8")?,
        )?;
        let nar = tokio::task::spawn_blocking(move || dump.output())
            .await
            .context("joining source receipt NAR dump task")??;
        ensure!(nar.status.success(), "source receipt NAR read failed");
        source_bytes.push((bytes, nar.stdout));
    }
    drop(committed);

    let mut unrelated: serde_json::Value =
        serde_json::from_slice(&tokio::fs::read(&fixture.fixture.binding).await?)?;
    unrelated["effect"] = serde_json::Value::String("0".repeat(64));
    let unrelated_binding = scratch.path().join("unrelated-binding.json");
    tokio::fs::write(&unrelated_binding, serde_json::to_vec(&unrelated)?).await?;
    ensure!(
        handoff::handoff_in(&initrd, &unrelated_binding, &target, &cancellation).is_err()
            && tokio::fs::read_dir(&target)
                .await?
                .next_entry()
                .await?
                .is_none(),
        "unrelated image binding mutated the target store"
    );

    let target_uri = format!("local?root={}", target.display());
    ensure!(
        run_target_command(&executable, &target_uri, &["--init"])
            .await?
            .status
            .success(),
        "target initialization failed"
    );
    for root in &roots {
        ensure!(
            !run_target_command(
                &executable,
                &target_uri,
                &["--check-validity", root.to_str().context("receipt UTF-8")?],
            )
            .await?
            .status
            .success(),
            "dynamic receipt was registered before handoff"
        );
    }

    handoff::handoff_in(&initrd, &fixture.fixture.binding, &target, &cancellation)?;
    let journal_before =
        tokio::fs::read(initrd.state_directory.join("generations.journal")).await?;
    handoff::handoff_in(&initrd, &fixture.fixture.binding, &target, &cancellation)?;
    ensure!(
        tokio::fs::read(initrd.state_directory.join("generations.journal")).await?
            == journal_before,
        "receipt retry changed the authoritative journal"
    );
    ensure!(
        run_target_command(&executable, &target_uri, &["--gc"])
            .await?
            .status
            .success(),
        "target GC failed"
    );
    let modern = aos_nix::identity::store_command(&executable)?;
    for (root, (bytes, nar)) in roots.iter().zip(source_bytes) {
        let root_text = root.to_str().context("receipt UTF-8")?;
        let references = run_target_command(
            &executable,
            &target_uri,
            &["--query", "--references", root_text],
        )
        .await?;
        let modern_program = modern.get_program().to_os_string();
        let target_uri_owned = target_uri.clone();
        let root_text_owned = root_text.to_owned();
        let target_nar = tokio::task::spawn_blocking(move || {
            std::process::Command::new(modern_program)
                .args([
                    "--store",
                    &target_uri_owned,
                    "--extra-experimental-features",
                    "nix-command",
                    "store",
                    "dump-path",
                    &root_text_owned,
                ])
                .output()
        })
        .await
        .context("joining target receipt NAR dump task")??;
        ensure!(
            run_target_command(&executable, &target_uri, &["--check-validity", root_text])
                .await?
                .status
                .success()
                && references.status.success()
                && references.stdout.iter().all(u8::is_ascii_whitespace)
                && tokio::fs::read(target.join(root.strip_prefix("/")?)).await? == bytes
                && target_nar.status.success()
                && target_nar.stdout == nar,
            "handoff lost a retained receipt's registration, flat identity or bytes"
        );
    }
    for original in [&fixture.authorization, &fixture.plan] {
        ensure!(
            !run_target_command(
                &executable,
                &target_uri,
                &[
                    "--check-validity",
                    original.to_str().context("source UTF-8")?,
                ],
            )
            .await?
            .status
            .success(),
            "handoff imported an unselected source root"
        );
    }
    Ok(())
}

async fn run_target_command(
    executable: &std::path::Path,
    target_uri: &str,
    arguments: &[&str],
) -> Result<std::process::Output> {
    let executable = executable.to_path_buf();
    let target_uri = target_uri.to_owned();
    let args: Vec<String> = arguments.iter().map(|arg| (*arg).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(&executable)
            .args(["--store", &target_uri, "--option", "build-users-group", ""])
            .args(&args)
            .output()
    })
    .await
    .context("joining target nix-store command task")?
    .map_err(Into::into)
}
