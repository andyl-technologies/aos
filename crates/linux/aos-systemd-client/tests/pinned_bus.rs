//! Real-broker tests for manager incarnation pinning.
//!
//! Manager identity uses `GetId`, `GetNameOwner`, and signal sender filtering
//! across well-known-name replacement. The hermetic Nix check starts the
//! AOS-built D-Bus broker and supplies its address through
//! `AOS_TEST_DBUS_ADDRESS`.

#![allow(clippy::disallowed_types)]

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_systemd_client::{Error, JobResult, PinnedSystemdManager};
use zbus::object_server::SignalEmitter;
use zbus::zvariant::OwnedObjectPath;

const SYSTEMD_NAME: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const UNIT_PATH: &str = "/org/freedesktop/systemd1/unit/example_2eservice";

#[derive(Clone)]
struct FakeState {
    calls: Arc<Mutex<Vec<String>>>,
    subscribed: Arc<AtomicBool>,
    suppress_emit: Arc<AtomicBool>,
    job_counter: Arc<AtomicU32>,
}

impl FakeState {
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            subscribed: Arc::new(AtomicBool::new(false)),
            suppress_emit: Arc::new(AtomicBool::new(false)),
            job_counter: Arc::new(AtomicU32::new(0)),
        }
    }
}

struct FakeSystemd {
    state: FakeState,
}

fn fake_systemd() -> (FakeSystemd, FakeState) {
    let state = FakeState::new();
    (
        FakeSystemd {
            state: state.clone(),
        },
        state,
    )
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl FakeSystemd {
    async fn get_unit(&self, _name: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(UNIT_PATH).expect("synthetic unit path is valid")
    }

    async fn subscribe(&self) {
        self.record("subscribe");
        self.state.subscribed.store(true, Ordering::SeqCst);
    }

    async fn restart_unit(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        name: &str,
        _mode: &str,
    ) -> OwnedObjectPath {
        self.record("restart_unit");
        self.submit(&emitter, name).await
    }

    #[zbus(signal)]
    async fn job_removed(
        emitter: &SignalEmitter<'_>,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;
}

impl FakeSystemd {
    fn record(&self, name: &str) {
        self.state
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(name.to_string());
    }

    async fn submit(&self, emitter: &SignalEmitter<'_>, unit: &str) -> OwnedObjectPath {
        let id = self.state.job_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let path = OwnedObjectPath::try_from(format!("/org/freedesktop/systemd1/job/{id}"))
            .expect("synthetic job path is valid");
        if self.state.subscribed.load(Ordering::SeqCst)
            && !self.state.suppress_emit.load(Ordering::SeqCst)
        {
            let _ = Self::job_removed(
                emitter,
                id,
                path.clone(),
                unit.to_string(),
                "done".to_string(),
            )
            .await;
        }
        path
    }
}

struct FakeUnit {
    needs_reload: Arc<std::sync::atomic::AtomicBool>,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl FakeUnit {
    #[zbus(property)]
    fn id(&self) -> &str {
        "example.service"
    }

    #[zbus(property)]
    fn need_daemon_reload(&self) -> bool {
        self.needs_reload.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the hermetic AOS D-Bus broker"]
async fn replacement_owner_cannot_complete_reused_job_path()
-> Result<(), Box<dyn std::error::Error>> {
    let address = std::env::var("AOS_TEST_DBUS_ADDRESS")?;
    let (first_fake, first_state) = fake_systemd();
    first_state
        .suppress_emit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first_manager = zbus::connection::Builder::address(address.as_str())?
        .serve_at(MANAGER_PATH, first_fake)?
        .build()
        .await?;
    first_manager.request_name(SYSTEMD_NAME).await?;

    let client_connection = zbus::connection::Builder::address(address.as_str())?
        .build()
        .await?;
    let pinned = Arc::new(PinnedSystemdManager::from_connection(client_connection).await?);
    let first_incarnation = pinned.incarnation().clone();

    let old_call = {
        let pinned = Arc::clone(&pinned);
        tokio::spawn(async move { pinned.restart_unit("example.service").await })
    };
    wait_for_call(&first_state, "restart_unit").await;

    assert!(first_manager.release_name(SYSTEMD_NAME).await?);
    let (second_fake, second_state) = fake_systemd();
    let second_manager = zbus::connection::Builder::address(address.as_str())?
        .serve_at(MANAGER_PATH, second_fake)?
        .build()
        .await?;
    second_manager.request_name(SYSTEMD_NAME).await?;

    let second_client_connection = zbus::connection::Builder::address(address.as_str())?
        .build()
        .await?;
    let second_client = PinnedSystemdManager::from_connection(second_client_connection).await?;
    let reused = second_client.restart_unit("example.service").await?;
    assert_eq!(reused.job_path.as_str(), "/org/freedesktop/systemd1/job/1");
    assert_eq!(reused.result, JobResult::Done);
    wait_for_call(&second_state, "restart_unit").await;

    let mut old_call = old_call;
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut old_call)
            .await
            .is_err(),
        "the replacement owner's reused path completed the old pinned call"
    );
    old_call.abort();

    let changed = pinned.is_active("example.service").await;
    assert!(matches!(changed, Err(Error::ManagerIncarnationChanged)));
    let second_incarnation = second_client.incarnation();
    assert_eq!(first_incarnation.bus_id(), second_incarnation.bus_id());
    assert_ne!(first_incarnation.owner(), second_incarnation.owner());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the hermetic AOS D-Bus broker"]
async fn stale_loaded_unit_is_rejected_before_start() -> Result<(), Box<dyn std::error::Error>> {
    let address = std::env::var("AOS_TEST_DBUS_ADDRESS")?;
    let (fake, _) = fake_systemd();
    let needs_reload = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let manager = zbus::connection::Builder::address(address.as_str())?
        .serve_at(MANAGER_PATH, fake)?
        .serve_at(
            UNIT_PATH,
            FakeUnit {
                needs_reload: Arc::clone(&needs_reload),
            },
        )?
        .build()
        .await?;
    manager.request_name(SYSTEMD_NAME).await?;

    let client_connection = zbus::connection::Builder::address(address.as_str())?
        .build()
        .await?;
    let pinned = PinnedSystemdManager::from_connection(client_connection).await?;
    let identity = pinned.unit_identity("example.service").await?;

    assert!(
        pinned
            .needs_daemon_reload_exact("example.service", &identity)
            .await?
    );
    assert!(matches!(
        pinned
            .start_unit_exact_current("example.service", &identity)
            .await,
        Err(Error::UnitNeedsDaemonReload { .. })
    ));

    needs_reload.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        !pinned
            .needs_daemon_reload_exact("example.service", &identity)
            .await?
    );
    Ok(())
}

async fn wait_for_call(state: &FakeState, expected: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if state
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|call| call == expected)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("manager never received {expected}");
}
