//! Test harness bundling an OCI layout fixture, mock registry, client, and temp workspace.

use std::path::PathBuf;

use aos_oci::{PlatformSelector, PullOptions, PushOptions, RegistryClient};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::registry_mock::{SeedImage, TestRegistry};
use crate::support::{self, Fixture};

/// Converts an OCI test [`Fixture`] into a [`SeedImage`] for [`TestRegistry`].
pub(crate) fn fixture_seed(fixture: &Fixture) -> SeedImage<'_> {
    SeedImage {
        index: &fixture.index,
        manifest: &fixture.manifest,
        manifest_digest: fixture.manifest_descriptor.digest,
        blobs: &fixture.blobs,
    }
}

/// Bundled fixture, mock registry, client, and owned workspace directory.
///
/// Holding `workspace: TempDir` on the harness prevents premature directory cleanup or
/// leaked temporary directories across pull/push integration tests.
pub(crate) struct TestHarness {
    pub fixture: Fixture,
    pub registry: TestRegistry,
    pub client: RegistryClient,
    pub workspace: TempDir,
}

impl TestHarness {
    /// Creates a harness seeded for pull tests.
    pub async fn for_pull(seed: Option<&str>) -> Self {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(Some(fixture_seed(&fixture))).await;
        let client = registry.client(seed);
        let workspace = tempfile::tempdir().expect("harness workspace");
        Self {
            fixture,
            registry,
            client,
            workspace,
        }
    }

    /// Creates a harness with an empty registry for push tests.
    pub async fn for_push(seed: Option<&str>) -> Self {
        let fixture = support::fixture();
        let registry = TestRegistry::spawn(None).await;
        let client = registry.client(seed);
        let workspace = tempfile::tempdir().expect("harness workspace");
        Self {
            fixture,
            registry,
            client,
            workspace,
        }
    }

    pub fn pull_dir(&self, name: &str) -> PathBuf {
        self.workspace.path().join(name)
    }

    pub fn upload_state(&self) -> PathBuf {
        self.workspace.path().join("uploads")
    }

    pub fn pull_options(&self, name: &str) -> PullOptions {
        PullOptions::native(self.pull_dir(name))
    }

    pub fn pull_options_with(
        &self,
        name: &str,
        cancellation: CancellationToken,
        events: Option<mpsc::UnboundedSender<aos_oci::TransferEvent>>,
    ) -> PullOptions {
        PullOptions {
            destination: self.pull_dir(name),
            platform: PlatformSelector::parse("linux/amd64").expect("platform"),
            cancellation,
            events,
        }
    }

    pub fn push_options(&self, chunk_bytes: usize) -> PushOptions {
        self.push_options_with(chunk_bytes, CancellationToken::new())
    }

    pub fn push_options_with(
        &self,
        chunk_bytes: usize,
        cancellation: CancellationToken,
    ) -> PushOptions {
        PushOptions {
            source: self.fixture.root().to_path_buf(),
            platform: PlatformSelector::parse("linux/amd64").expect("platform"),
            state_directory: self.upload_state(),
            chunk_bytes,
            cancellation,
            events: None,
        }
    }
}
