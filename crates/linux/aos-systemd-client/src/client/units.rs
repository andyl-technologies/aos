//! Unit state inspection, revision verification, and manager connection helpers.

use super::*;

impl PinnedSystemdManager {
    /// Reports whether a unit is active according to the pinned owner.
    ///
    /// An unloaded unit is inactive.
    ///
    /// # Errors
    ///
    /// Returns an error if the manager incarnation changed or the D-Bus
    /// inspection fails for a reason other than `NoSuchUnit`.
    pub async fn is_active(&self, name: &str) -> Result<bool> {
        self.ensure_current().await?;
        match self.manager.get_unit(name).await {
            Ok(path) => {
                let unit = UnitProxy::builder(&self.conn)
                    .destination(self.incarnation.owner.clone())?
                    .path(path)?
                    .cache_properties(CacheProperties::No)
                    .build()
                    .await?;
                Ok(unit.active_state().await? == "active")
            }
            Err(error) if is_no_such_unit(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Reports activity only after rechecking a canonical qualified unit identity.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`], plus failures
    /// while reading the unit's active state.
    pub async fn is_active_exact(&self, name: &str, expected_identity: &str) -> Result<bool> {
        Ok(self
            .active_state_exact(name, expected_identity)
            .await?
            .is_active())
    }

    /// Returns a unit's exact active state after rechecking its qualified identity.
    ///
    /// Unknown future systemd labels remain available through
    /// [`UnitActiveState::Unknown`] instead of being collapsed into inactivity.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`], plus failures
    /// while reading the unit's active state.
    pub async fn active_state_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<UnitActiveState> {
        let unit = self.exact_unit(name, expected_identity).await?;
        Ok(UnitActiveState::from_systemd(&unit.active_state().await?))
    }

    /// Returns the cgroup of an exact loaded service unit.
    ///
    /// # Errors
    ///
    /// Returns an error when the manager or unit identity changed, the unit is
    /// not a service, or its cgroup property cannot be read.
    pub async fn service_control_group_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<String> {
        self.exact_unit(name, expected_identity).await?;
        let service = ServiceProxy::builder(&self.conn)
            .destination(self.incarnation.owner.clone())?
            .path(expected_identity)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let control_group = service.control_group().await?;
        self.exact_unit(name, expected_identity).await?;
        Ok(control_group)
    }

    /// Reports whether one exact loaded unit needs a manager reload.
    ///
    /// The property is read without a proxy cache from the canonical unit
    /// object selected during admission.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`], plus failures
    /// while reading systemd's `NeedDaemonReload` property.
    pub async fn needs_daemon_reload_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<bool> {
        let unit = self.exact_unit(name, expected_identity).await?;
        Ok(unit.need_daemon_reload().await?)
    }

    /// Returns the fragment and drop-ins loaded for one exact unit object.
    ///
    /// The values come from the pinned manager without a proxy cache, so a
    /// caller can compare its loaded definition with the image's unit tree.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`], plus failures
    /// while reading the unit's definition paths.
    pub async fn unit_definition_paths_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<(String, Vec<String>)> {
        let unit = self.exact_unit(name, expected_identity).await?;
        Ok((unit.fragment_path().await?, unit.drop_in_paths().await?))
    }

    /// Returns a unit's active state after checking its object and loaded revision.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact_revision`], plus
    /// failures while reading the unit's active state.
    pub async fn active_state_exact_revision(
        &self,
        name: &str,
        expected_identity: &str,
        expected_revision: &str,
    ) -> Result<UnitActiveState> {
        let unit = self
            .exact_unit_revision(name, expected_identity, expected_revision)
            .await?;
        Ok(UnitActiveState::from_systemd(&unit.active_state().await?))
    }

    /// Resolves a configured unit name to systemd's canonical object identity.
    ///
    /// The resolved object's canonical `Id` must equal `name`, so aliases are
    /// rejected before they can become durable resource bindings.
    ///
    /// # Errors
    ///
    /// Returns an error when the manager incarnation changed or the unit cannot
    /// be resolved by the pinned owner.
    pub async fn unit_identity(&self, name: &str) -> Result<String> {
        let (identity, canonical_name) = self.resolve_unit_identity(name).await?;
        if canonical_name != name {
            return Err(Error::UnitAlias {
                requested: name.to_string(),
                canonical: canonical_name,
            });
        }
        Ok(identity)
    }

    /// Resolves a canonical unit and verifies the revision parsed by systemd.
    ///
    /// This reads the uncached `Documentation` property from the loaded unit
    /// object. Exactly one entry must equal the canonical AOS `file:` receipt
    /// URI for this unit and revision; missing, duplicate, or conflicting AOS
    /// receipt markers fail closed.
    ///
    /// # Errors
    ///
    /// Returns an error when the manager changed, the name is an alias, the
    /// unit is not loaded, or its loaded AOS revision is absent or differs.
    pub async fn unit_identity_at_revision(
        &self,
        name: &str,
        expected_revision: &str,
    ) -> Result<String> {
        let (identity, unit) = self.resolve_unit(name).await?;
        require_unit_revision(name, &unit.documentation().await?, expected_revision)?;
        Ok(identity)
    }

    pub(super) async fn exact_unit<'a>(
        &'a self,
        name: &str,
        expected_identity: &str,
    ) -> Result<UnitProxy<'a>> {
        self.ensure_current().await?;
        let path = self.manager.get_unit(name).await?;
        let actual = path.as_str().to_string();
        let unit = UnitProxy::builder(&self.conn)
            .destination(self.incarnation.owner.clone())?
            .path(path)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let canonical_name = unit.id().await?;
        if canonical_name != name {
            return Err(Error::UnitAlias {
                requested: name.to_string(),
                canonical: canonical_name,
            });
        }
        if actual != expected_identity {
            return Err(Error::UnitIdentityChanged {
                unit: name.to_string(),
                expected: expected_identity.to_string(),
                actual,
            });
        }
        Ok(unit)
    }

    pub(super) async fn exact_unit_revision<'a>(
        &'a self,
        name: &str,
        expected_identity: &str,
        expected_revision: &str,
    ) -> Result<UnitProxy<'a>> {
        let unit = self.exact_unit(name, expected_identity).await?;
        require_unit_revision(name, &unit.documentation().await?, expected_revision)?;
        Ok(unit)
    }

    pub(super) async fn resolve_unit_identity(&self, name: &str) -> Result<(String, String)> {
        let (identity, unit) = self.resolve_unit(name).await?;
        let canonical_name = unit.id().await?;
        Ok((identity, canonical_name))
    }

    pub(super) async fn resolve_unit<'a>(&'a self, name: &str) -> Result<(String, UnitProxy<'a>)> {
        self.ensure_current().await?;
        let path = self.manager.get_unit(name).await?;
        let identity = path.as_str().to_string();
        let unit = UnitProxy::builder(&self.conn)
            .destination(self.incarnation.owner.clone())?
            .path(path)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let canonical_name = unit.id().await?;
        if canonical_name != name {
            return Err(Error::UnitAlias {
                requested: name.to_string(),
                canonical: canonical_name,
            });
        }
        Ok((identity, unit))
    }

    pub(super) async fn ensure_current(&self) -> Result<()> {
        if read_manager_incarnation(&self.conn).await? == self.incarnation {
            Ok(())
        } else {
            Err(Error::ManagerIncarnationChanged)
        }
    }

    pub(super) fn begin_submission(&self) -> Result<PinnedSubmission> {
        PinnedSubmission::begin(&self.jobs)
    }

    pub(super) async fn await_submission(
        &self,
        mut submission: PinnedSubmission,
        path: OwnedObjectPath,
    ) -> Result<JobOutcome> {
        let path_key = path.as_str().to_owned();
        let receiver = match submission.register(&path_key)? {
            PinnedRegistration::Completed(result) => {
                return Ok(JobOutcome {
                    job_path: path,
                    result,
                });
            }
            PinnedRegistration::Pending(receiver) => receiver,
        };
        let result = match receiver.await {
            Ok(result) => result,
            Err(_) if lock_pinned_registry(&self.jobs).overflowed => {
                return Err(Error::JobCompletionOverflow);
            }
            Err(_) => return Err(Error::JobSenderDropped(path.as_str().to_string())),
        };
        submission.finish();
        Ok(JobOutcome {
            job_path: path,
            result,
        })
    }
}

const UNIT_REVISION_RECEIPT_PREFIX: &str = "file:/etc/aos/ability-revisions/";

pub(super) fn require_unit_revision(
    unit: &str,
    documentation: &[String],
    expected_revision: &str,
) -> Result<()> {
    let mut revisions = documentation
        .iter()
        .filter(|entry| entry.starts_with(UNIT_REVISION_RECEIPT_PREFIX));
    let Some(actual) = revisions.next() else {
        return Err(Error::UnitRevisionUnknown {
            unit: unit.to_string(),
        });
    };
    if revisions.next().is_some() {
        return Err(Error::UnitRevisionUnknown {
            unit: unit.to_string(),
        });
    }
    let expected = unit_revision_receipt_uri(unit, expected_revision).ok_or_else(|| {
        Error::UnitRevisionUnknown {
            unit: unit.to_string(),
        }
    })?;
    if actual != &expected {
        return Err(Error::UnitRevisionChanged {
            unit: unit.to_string(),
            expected,
            actual: (*actual).clone(),
        });
    }
    Ok(())
}

pub(super) fn unit_revision_receipt_uri(unit: &str, revision: &str) -> Option<String> {
    let digest = revision.strip_prefix("sha256:")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return None;
    }
    Some(format!(
        "{UNIT_REVISION_RECEIPT_PREFIX}{}/sha256/{digest}",
        encode_uri_path_segment(unit)
    ))
}

pub(super) fn encode_uri_path_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

impl SystemdManagerConnection {
    /// Opens an explicit host system-bus capability without starting listeners.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SystemdUnavailable`] when the host system bus cannot be
    /// reached.
    pub async fn system() -> Result<Self> {
        let conn = zbus::Connection::system()
            .await
            .map_err(Error::SystemdUnavailable)?;
        Ok(Self { conn })
    }

    /// Wraps a caller-selected bus connection without changing its scope.
    #[must_use]
    pub const fn from_connection(conn: zbus::Connection) -> Self {
        Self { conn }
    }

    /// Pins the current manager on this exact connection.
    ///
    /// # Errors
    ///
    /// Returns an error if the manager cannot be identified, subscribed, or
    /// rechecked on the retained connection.
    pub async fn pin(&self) -> Result<PinnedSystemdManager> {
        PinnedSystemdManager::from_connection(self.conn.clone()).await
    }
}

impl Drop for PinnedSystemdManager {
    fn drop(&mut self) {
        self.job_task.abort();
    }
}

pub(super) async fn read_manager_incarnation(conn: &zbus::Connection) -> Result<ManagerIncarnation> {
    let proxy = zbus::fdo::DBusProxy::new(conn).await?;
    let service =
        zbus::names::BusName::try_from("org.freedesktop.systemd1").map_err(zbus::Error::from)?;
    let bus = proxy.get_id().await?;
    let owner = proxy.get_name_owner(service).await?;
    Ok(ManagerIncarnation {
        bus_id: bus.to_string(),
        owner: owner.to_string(),
    })
}

pub(super) fn is_already_subscribed(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::MethodError(name, _, _) if name.as_str() == SYSTEMD_ALREADY_SUBSCRIBED)
}

pub(super) fn lock_pinned_registry(
    registry: &Mutex<PinnedJobRegistry>,
) -> std::sync::MutexGuard<'_, PinnedJobRegistry> {
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn route_pinned_completion(jobs: &Mutex<PinnedJobRegistry>, path_key: String, result: JobResult) {
    let mut registry = lock_pinned_registry(jobs);
    let waiters = registry.waiters.remove(&path_key).unwrap_or_default();
    for sender in waiters.into_values() {
        let _ = sender.send(result.clone());
    }

    if registry.active_submissions == 0 {
        return;
    }
    if registry.completed.contains_key(&path_key)
        || registry.completed.len() < PINNED_COMPLETION_LIMIT
    {
        registry.completed.insert(path_key, result);
        return;
    }

    registry.overflowed = true;
    registry.completed.clear();
    registry.waiters.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_SHA: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn encode_uri_path_segment_preserves_safe_chars_and_encodes_specials() {
        assert_eq!(encode_uri_path_segment("foo-bar_1.service"), "foo-bar_1.service");
        assert_eq!(encode_uri_path_segment("app@prod/1"), "app%40prod%2F1");
        assert_eq!(encode_uri_path_segment("a b%c"), "a%20b%25c");
    }

    #[test]
    fn unit_revision_receipt_uri_validates_prefix_length_and_hex_case() {
        let uri = unit_revision_receipt_uri("demo@1.service", VALID_SHA).expect("valid sha256");
        assert!(uri.starts_with(UNIT_REVISION_RECEIPT_PREFIX));
        assert!(uri.contains("demo%401.service/sha256/"));

        assert!(unit_revision_receipt_uri("demo.service", "md5:1234").is_none());
        assert!(unit_revision_receipt_uri("demo.service", "sha256:deadbeef").is_none());
        assert!(
            unit_revision_receipt_uri("demo.service", &format!("sha256:{}", "A".repeat(64)))
                .is_none()
        );
    }

    #[test]
    fn require_unit_revision_enforces_single_exact_receipt_marker() {
        let expected_uri =
            unit_revision_receipt_uri("demo.service", VALID_SHA).expect("expected uri");
        let other_uri = unit_revision_receipt_uri(
            "demo.service",
            &format!("sha256:{}", "f".repeat(64)),
        )
        .expect("other uri");

        // Exact single AOS receipt alongside unrelated documentation passes.
        require_unit_revision(
            "demo.service",
            &["https://example.invalid/docs".to_string(), expected_uri.clone()],
            VALID_SHA,
        )
        .expect("exact match must pass");

        // Missing AOS receipt fails with UnitRevisionUnknown.
        assert!(matches!(
            require_unit_revision("demo.service", &["man:demo(8)".to_string()], VALID_SHA),
            Err(Error::UnitRevisionUnknown { .. })
        ));

        // Duplicate AOS receipts fail closed with UnitRevisionUnknown.
        assert!(matches!(
            require_unit_revision(
                "demo.service",
                &[expected_uri.clone(), expected_uri.clone()],
                VALID_SHA,
            ),
            Err(Error::UnitRevisionUnknown { .. })
        ));

        // Mismatched revision fails with UnitRevisionChanged.
        assert!(matches!(
            require_unit_revision("demo.service", &[other_uri], VALID_SHA),
            Err(Error::UnitRevisionChanged { .. })
        ));

        // Invalid expected revision string fails closed.
        assert!(matches!(
            require_unit_revision("demo.service", &[expected_uri], "not-a-sha"),
            Err(Error::UnitRevisionUnknown { .. })
        ));
    }

    #[test]
    fn route_pinned_completion_delivers_waiters_and_detects_overflow() {
        let jobs = Mutex::new(PinnedJobRegistry::default());
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        {
            let mut reg = lock_pinned_registry(&jobs);
            reg.active_submissions = 1;
            reg.waiters
                .entry("/org/freedesktop/systemd1/job/1".to_string())
                .or_default()
                .insert(1, tx);
        }

        route_pinned_completion(
            &jobs,
            "/org/freedesktop/systemd1/job/1".to_string(),
            JobResult::Done,
        );
        assert_eq!(rx.try_recv().expect("delivered"), JobResult::Done);
        assert!(!lock_pinned_registry(&jobs).overflowed);

        // Filling past PINNED_COMPLETION_LIMIT triggers overflow and clears maps.
        for i in 0..PINNED_COMPLETION_LIMIT {
            route_pinned_completion(
                &jobs,
                format!("/org/freedesktop/systemd1/job/extra/{i}"),
                JobResult::Done,
            );
        }
        let reg = lock_pinned_registry(&jobs);
        assert!(reg.overflowed);
        assert!(reg.completed.is_empty());
        assert!(reg.waiters.is_empty());
    }
}

