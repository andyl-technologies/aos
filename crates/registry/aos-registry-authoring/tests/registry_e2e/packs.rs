//! Full pack, thin delta pack, and corrupt-pack fallback E2E tests.

use std::fs;

use anyhow::Result;
use aos_registry_authoring::registry::objectstore;
use aos_registry_client::registry::fetch;

use crate::common::{RegistryFixture, StaticHttpServer};
use crate::helpers::{
    assert_git_object_exists, init_consumer_repo, publish_delta_pack, publish_full_pack,
    publish_release, v,
};

#[tokio::test]
async fn pack_delta_e2e_fetches_full_pack_and_compressed_thin_delta() -> Result<()> {
    let fixture = RegistryFixture::new("aos-core")?;
    fixture.write_registry_toml_with_caches(&[("https://cache.example/nar", 100)])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    let (_, base_commit, _) = publish_release(&fixture, "1.1.0", "stable")?;
    let (_, target_commit, _) = publish_release(&fixture, "1.1.1", "stable")?;
    let full_pack = publish_full_pack(&fixture, "1.1.0").await?;
    let delta_pack = publish_delta_pack(
        &fixture,
        "1.1.1",
        "1.1.0",
        &base_commit,
        &target_commit,
        true,
    )
    .await?;

    assert!(full_pack.starts_with("pack-"));
    assert_eq!(delta_pack, "delta-1.1.0.pack.zst");

    let server = StaticHttpServer::spawn(fixture.origin_path().to_path_buf()).await?;
    let tmp = tempfile::TempDir::new()?;
    let repo = init_consumer_repo(tmp.path())?;
    let printer = aos_cli_ui::output::Printer::new(1, false, false);
    let full_plan =
        fetch::resolve_objects(&repo, &server.base_url(), &v("1.1.0"), &[], &printer).await?;
    assert_eq!(
        full_plan.steps,
        vec![fetch::FetchStep::Full {
            version: v("1.1.0"),
            pack: full_pack,
        }],
    );
    assert_git_object_exists(&repo, &base_commit);

    let delta_plan = fetch::resolve_objects(
        &repo,
        &server.base_url(),
        &v("1.1.1"),
        &[v("1.1.0")],
        &printer,
    )
    .await?;
    assert_eq!(
        delta_plan.steps,
        vec![fetch::FetchStep::Delta {
            target: v("1.1.1"),
            base: v("1.1.0"),
            compressed: true,
        }],
    );
    assert_git_object_exists(&repo, &target_commit);
    Ok(())
}

#[tokio::test]
async fn pack_delta_e2e_falls_back_from_corrupt_artifacts() -> Result<()> {
    let fixture = RegistryFixture::new("aos-core")?;
    fixture.write_registry_toml_with_caches(&[("https://cache.example/nar", 100)])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    let (_, base_commit, _) = publish_release(&fixture, "1.3.0", "stable")?;
    let (_, target_commit, _) = publish_release(&fixture, "1.3.1", "stable")?;
    let full_pack = publish_full_pack(&fixture, "1.3.0").await?;
    let corrupt_delta_dir = fixture
        .origin_path()
        .join("releases")
        .join(objectstore::release_object_dir(&v("1.3.1")))
        .join("pack");
    fs::create_dir_all(&corrupt_delta_dir)?;
    fs::write(
        corrupt_delta_dir.join("delta-1.3.0.pack"),
        b"not a git pack",
    )?;

    let server = StaticHttpServer::spawn(fixture.origin_path().to_path_buf()).await?;
    let tmp = tempfile::TempDir::new()?;
    let repo = init_consumer_repo(tmp.path())?;
    let printer = aos_cli_ui::output::Printer::new(1, false, false);
    let plan = fetch::resolve_objects(
        &repo,
        &server.base_url(),
        &v("1.3.1"),
        &[v("1.3.0")],
        &printer,
    )
    .await?;
    assert_eq!(
        plan.steps,
        vec![
            fetch::FetchStep::Full {
                version: v("1.3.0"),
                pack: full_pack.clone(),
            },
            fetch::FetchStep::GitFetchFallback {
                refspec: "refs/tags/1.3.1:refs/tags/1.3.1".into(),
            },
        ],
    );
    assert_git_object_exists(&repo, &base_commit);
    assert_git_object_exists(&repo, &target_commit);

    let corrupt_full = fixture
        .origin_path()
        .join("releases")
        .join(objectstore::release_object_dir(&v("1.3.0")));
    let corrupt_full_pack = corrupt_full.join("pack").join(&full_pack);
    fs::remove_file(&corrupt_full_pack)?;
    fs::write(corrupt_full_pack, b"not a git pack")?;
    let tmp = tempfile::TempDir::new()?;
    let repo = init_consumer_repo(tmp.path())?;
    let plan =
        fetch::resolve_objects(&repo, &server.base_url(), &v("1.3.0"), &[], &printer).await?;
    assert_eq!(
        plan.steps,
        vec![fetch::FetchStep::GitFetchFallback {
            refspec: "refs/tags/1.3.0:refs/tags/1.3.0".into(),
        }],
    );
    assert_git_object_exists(&repo, &base_commit);
    Ok(())
}

#[tokio::test]
async fn multi_pack_anchor_e2e_fetches_every_pack_and_reconstructs_release() -> Result<()> {
    let fixture = RegistryFixture::new("aos-core")?;
    fixture.write_registry_toml_with_caches(&[("https://cache.example/nar", 100)])?;
    fixture.write_gitattributes()?;
    fixture.write_keys_toml()?;
    let (_, release_commit, _) = publish_release(&fixture, "1.4.0", "stable")?;

    // Partition all reachable objects from the release commit across two
    // disjoint, self-contained SHA-256 packs and list both in `info/packs`.
    let source_repo = git2::Repository::open(fixture.source_path())?;
    let commit_oid = source_repo.revparse_single(&release_commit)?.id();
    let mut revwalk = source_repo.revwalk()?;
    revwalk.push(commit_oid)?;
    let mut reachable = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for cid in revwalk {
        let cid = cid?;
        if seen.insert(cid) {
            reachable.push(cid);
        }
        let commit = source_repo.find_commit(cid)?;
        let mut stack = vec![commit.tree_id()];
        while let Some(tree_id) = stack.pop() {
            if !seen.insert(tree_id) {
                continue;
            }
            reachable.push(tree_id);
            let tree = source_repo.find_tree(tree_id)?;
            for entry in tree.iter() {
                match entry.kind() {
                    Some(git2::ObjectType::Tree) => stack.push(entry.id()),
                    Some(git2::ObjectType::Blob) => {
                        if seen.insert(entry.id()) {
                            reachable.push(entry.id());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(
        reachable.len() >= 4,
        "expected at least 4 reachable objects"
    );
    let mid = reachable.len() / 2;

    let objects_dir = fixture
        .origin_path()
        .join("releases")
        .join(objectstore::release_object_dir(&v("1.4.0")));
    let pack_dir = objects_dir.join("pack");
    let info_dir = objects_dir.join("info");
    fs::create_dir_all(&pack_dir)?;
    fs::create_dir_all(&info_dir)?;

    let mut pack_names = Vec::new();
    for slice in [&reachable[..mid], &reachable[mid..]] {
        let mut builder = source_repo.packbuilder()?;
        for &oid in slice {
            builder.insert_object(oid, None)?;
        }
        builder.write(&pack_dir, 0)?;
        let hash = builder
            .name()?
            .expect("packbuilder reported pack hash")
            .to_string();
        pack_names.push(format!("pack-{hash}.pack"));
    }
    pack_names.sort();
    let listing = pack_names
        .iter()
        .map(|name| format!("P {name}\n"))
        .collect::<String>();
    fs::write(info_dir.join("packs"), listing)?;

    let server = StaticHttpServer::spawn(fixture.origin_path().to_path_buf()).await?;
    let tmp = tempfile::TempDir::new()?;
    let repo = init_consumer_repo(tmp.path())?;
    let printer = aos_cli_ui::output::Printer::new(1, false, false);
    let plan =
        fetch::resolve_objects(&repo, &server.base_url(), &v("1.4.0"), &[], &printer).await?;

    let expected_steps: Vec<fetch::FetchStep> = pack_names
        .iter()
        .map(|pack| fetch::FetchStep::Full {
            version: v("1.4.0"),
            pack: pack.clone(),
        })
        .collect();
    assert_eq!(plan.steps, expected_steps);
    assert_git_object_exists(&repo, &release_commit);
    let consumer_repo = git2::Repository::open(&repo)?;
    let consumer_odb = consumer_repo.odb()?;
    for oid in &reachable {
        assert!(
            consumer_odb.exists(*oid),
            "expected reachable object {oid} to exist after fetching multi-pack anchor"
        );
    }
    Ok(())
}
