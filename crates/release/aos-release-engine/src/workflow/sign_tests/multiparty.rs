//! Multi-party workspace harness for threshold-signing workflow tests.

use super::*;

pub(super) struct MultipartyFixture {
    pub(super) temp: tempfile::TempDir,
    pub(super) work_path: PathBuf,
    pub(super) work: WorkDir,
    pub(super) cfg_path: PathBuf,
    pub(super) _cfg_dir: tempfile::TempDir,
    pub(super) plan: ReleasePlan,
    pub(super) plan_digest: Sha256Digest,
    pub(super) printer: Printer,
    pub(super) ev1: TestKey,
    pub(super) ev2: TestKey,
    pub(super) ev3: TestKey,
    pub(super) rogue: TestKey,
    pub(super) root1: TestKey,
    pub(super) root2: TestKey,
    pub(super) tgt1: TestKey,
    pub(super) tgt2: TestKey,
    pub(super) tgt3: TestKey,
    pub(super) edge1: TestKey,
    pub(super) edge2: TestKey,
    pub(super) edge3: TestKey,
    pub(super) stable1: TestKey,
    pub(super) cand1: TestKey,
    pub(super) snap1: TestKey,
    pub(super) snap2: TestKey,
    pub(super) snap3: TestKey,
    pub(super) ts1: TestKey,
    pub(super) ts2: TestKey,
    pub(super) ts3: TestKey,
}

impl MultipartyFixture {
    pub(super) fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root_dir = temp.path();
        let keys_dir = root_dir.join("keys");
        fs::create_dir_all(&keys_dir)?;

        let ev1 = TestKey::create(&keys_dir, "evidence-1", 1)?;
        let ev2 = TestKey::create(&keys_dir, "evidence-2", 2)?;
        let ev3 = TestKey::create(&keys_dir, "evidence-3", 3)?;
        let rogue = TestKey::create(&keys_dir, "rogue-9", 99)?;

        let root1 = TestKey::create(&keys_dir, "root-1", 10)?;
        let root2 = TestKey::create(&keys_dir, "root-2", 11)?;
        let tgt1 = TestKey::create(&keys_dir, "targets-1", 20)?;
        let tgt2 = TestKey::create(&keys_dir, "targets-2", 21)?;
        let tgt3 = TestKey::create(&keys_dir, "targets-3", 22)?;
        let edge1 = TestKey::create(&keys_dir, "edge-1", 30)?;
        let edge2 = TestKey::create(&keys_dir, "edge-2", 31)?;
        let edge3 = TestKey::create(&keys_dir, "edge-3", 32)?;
        let stable1 = TestKey::create(&keys_dir, "stable-1", 40)?;
        let cand1 = TestKey::create(&keys_dir, "cand-1", 45)?;
        let snap1 = TestKey::create(&keys_dir, "snapshot-1", 50)?;
        let snap2 = TestKey::create(&keys_dir, "snapshot-2", 51)?;
        let snap3 = TestKey::create(&keys_dir, "snapshot-3", 52)?;
        let ts1 = TestKey::create(&keys_dir, "timestamp-1", 60)?;
        let ts2 = TestKey::create(&keys_dir, "timestamp-2", 61)?;
        let ts3 = TestKey::create(&keys_dir, "timestamp-3", 62)?;

        let tuf_role_map = BTreeMap::from([
            (
                TufRole::Root,
                (2, vec!["root-1".to_owned(), "root-2".to_owned()]),
            ),
            (
                TufRole::Targets,
                (
                    2,
                    vec![
                        "targets-1".to_owned(),
                        "targets-2".to_owned(),
                        "targets-3".to_owned(),
                    ],
                ),
            ),
            (
                TufRole::Edge,
                (
                    2,
                    vec![
                        "edge-1".to_owned(),
                        "edge-2".to_owned(),
                        "edge-3".to_owned(),
                    ],
                ),
            ),
            (
                TufRole::Snapshot,
                (
                    2,
                    vec![
                        "snapshot-1".to_owned(),
                        "snapshot-2".to_owned(),
                        "snapshot-3".to_owned(),
                    ],
                ),
            ),
            (
                TufRole::Timestamp,
                (
                    2,
                    vec![
                        "timestamp-1".to_owned(),
                        "timestamp-2".to_owned(),
                        "timestamp-3".to_owned(),
                    ],
                ),
            ),
        ]);

        let work_path = root_dir.join("work");
        let payload_dir = work_path.join("assembled/payload");
        fs::create_dir_all(&payload_dir)?;
        fs::create_dir_all(work_path.join("build"))?;

        let (plan, plan_bytes, _manifest, manifest_bytes, journal_bytes) = build_plan_and_manifest(
            &["evidence-1", "evidence-2", "evidence-3"],
            &tuf_role_map,
            &payload_dir,
        )?;
        let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

        let cfg_fixture = testing::config_fixture()?;
        let config_text = fs::read_to_string(&cfg_fixture.path)?
            .replace(
                "protected_branch = \"master\"",
                "protected_branch = \"master\"\nsigning_mode = \"multiparty\"",
            )
            .replace(
                &format!(
                    "trusted_keys = [\"evidence-1={r}/keys/evidence-1.pub\", \"evidence-2={r}/keys/evidence-2.pub\"]",
                    r = cfg_fixture.directory.path().display()
                ),
                &format!(
                    "trusted_keys = [\"{}\", \"{}\", \"{}\"]",
                    ev1.spec(),
                    ev2.spec(),
                    ev3.spec(),
                ),
            )
            .replace(
                &format!(
                    "keys = [\n  {{ key_id = \"evidence-1\", public_key = \"{r}/keys/evidence-1.pub\", verification_identity = \"slot-1\" }},\n  {{ key_id = \"evidence-2\", public_key = \"{r}/keys/evidence-2.pub\", verification_identity = \"slot-2\" }},\n]",
                    r = cfg_fixture.directory.path().display()
                ),
                &format!(
                    "keys = [\n  {{ key_id = \"evidence-1\", public_key = \"{}\", verification_identity = \"slot-evidence-1\" }},\n  {{ key_id = \"evidence-2\", public_key = \"{}\", verification_identity = \"slot-evidence-2\" }},\n  {{ key_id = \"evidence-3\", public_key = \"{}\", verification_identity = \"slot-evidence-3\" }},\n]",
                    ev1.public_path.display(),
                    ev2.public_path.display(),
                    ev3.public_path.display(),
                ),
            );
        fs::write(&cfg_fixture.path, &config_text)?;

        let work = WorkDir::new(&work_path)?;
        work.create_index(&ReleaseIndex {
            schema_version: WORK_INDEX.to_owned(),
            registry: plan.registry.clone(),
            version: plan.version.clone(),
            release_id: plan.release_id.clone(),
            config_digest: digest_string(config_text.as_bytes()),
            created_at: "2026-09-29T10:00:00Z".to_owned(),
            latest_journal: None,
        })?;
        fs::write(work.plan(), &plan_bytes)?;
        fs::write(
            work.request(),
            canonical::to_vec(&serde_json::json!({
                "schema_version": aos_release_format::plan::PLAN_REQUEST,
                "release_id": plan.release_id,
                "version": plan.version,
                "release_class": plan.release_class,
                "registry": plan.registry,
                "registry_base_commit": plan.registry_base_commit,
                "registry_base_generation": plan.registry_base_generation,
                "first_release": false,
                "source": {
                    "protected_branch": plan.source.protected_branch,
                    "source_tag": plan.source.source_tag,
                    "contributor_authorization_digest": plan.source.contributor_authorization_digest,
                },
                "images": plan.images,
                "signers": plan.signers,
                "surfaces": plan.surfaces,
                "destinations": [],
                "retention": plan.retention,
                "public_evidence_policy_digest": plan.public_evidence_policy_digest,
                "restricted_operator_policy_digest": plan.restricted_operator_policy_digest,
            }))?,
        )?;
        fs::write(
            work.assembled().join("release-manifest-payload.json"),
            &manifest_bytes,
        )?;
        fs::write(work.build_journal(), &journal_bytes)?;

        Ok(Self {
            temp,
            work_path,
            work,
            cfg_path: cfg_fixture.path,
            _cfg_dir: cfg_fixture.directory,
            plan,
            plan_digest,
            printer: Printer::new(0, true, false),
            ev1,
            ev2,
            ev3,
            rogue,
            root1,
            root2,
            tgt1,
            tgt2,
            tgt3,
            edge1,
            edge2,
            edge3,
            stable1,
            cand1,
            snap1,
            snap2,
            snap3,
            ts1,
            ts2,
            ts3,
        })
    }

    pub(super) fn all_evidence_keys(&self) -> Vec<String> {
        vec![self.ev1.spec(), self.ev2.spec(), self.ev3.spec()]
    }

    pub(super) fn all_evidence_identities(&self) -> Vec<String> {
        vec![
            self.ev1.identity_spec(),
            self.ev2.identity_spec(),
            self.ev3.identity_spec(),
        ]
    }

    pub(super) async fn prepare_manifest_request(&self) -> Result<SigningRequestV1> {
        let req_path = self.work.finalized_signing_request();
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: self.work.plan(),
                payload: self.work.assembled().join("payload"),
                manifest_payload: self.work.assembled().join("release-manifest-payload.json"),
                journal: self.work.build_journal(),
                signing_keys: Vec::new(),
                verification_identities: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T12:00:00Z".to_owned(),
                output: req_path.clone(),
            },
            &self.printer,
        )
        .await?;
        sign_share::read_canonical_request(&req_path)
    }

    pub(super) async fn finalize_bundle_with_quorum(&self) -> Result<()> {
        let manifest_req = self.prepare_manifest_request().await?;
        let shares_staging = self.temp.path().join("quorum-shares");
        fs::create_dir_all(&shares_staging)?;
        let s1 = shares_staging.join("share-evidence-1.json");
        let s3 = shares_staging.join("share-evidence-3.json");
        sign_share::write_new_canonical(
            &s1,
            &self.ev1.sign_threshold_request(&manifest_req, 0x11)?,
            "share ev1",
        )?;
        sign_share::write_new_canonical(
            &s3,
            &self.ev3.sign_threshold_request(&manifest_req, 0x33)?,
            "share ev3",
        )?;
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: self.work.plan(),
                payload: self.work.assembled().join("payload"),
                manifest_payload: self.work.assembled().join("release-manifest-payload.json"),
                journal: self.work.build_journal(),
                signing_keys: self.all_evidence_keys(),
                verification_identities: self.all_evidence_identities(),
                prepare_only: false,
                signature_shares: vec![s3, s1],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T13:30:00Z".to_owned(),
                output: self.work.finalized(),
            },
            &self.printer,
        )
        .await
    }

    pub(super) fn write_signed_root(&self, now: SystemTime) -> Result<PathBuf> {
        let root_exp =
            humantime::format_rfc3339_seconds(now + Duration::from_secs(90 * 86_400)).to_string();
        let mut root_keys = vec![
            self.root1.tuf_key(),
            self.root2.tuf_key(),
            self.tgt1.tuf_key(),
            self.tgt2.tuf_key(),
            self.tgt3.tuf_key(),
            self.edge1.tuf_key(),
            self.edge2.tuf_key(),
            self.edge3.tuf_key(),
            self.stable1.tuf_key(),
            self.cand1.tuf_key(),
            self.snap1.tuf_key(),
            self.snap2.tuf_key(),
            self.snap3.tuf_key(),
            self.ts1.tuf_key(),
            self.ts2.tuf_key(),
            self.ts3.tuf_key(),
        ];
        root_keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let root_meta = RootMetadataV1 {
            schema_version: TUF_ROOT_V1.to_owned(),
            spec_version: TUF_SPEC_VERSION.to_owned(),
            registry: self.plan.registry.clone(),
            version: 1,
            expires: root_exp,
            consistent_snapshot: true,
            keys: root_keys,
            roles: vec![
                TufRolePolicyV1 {
                    role: TufRole::Root,
                    key_ids: vec!["root-1".to_owned(), "root-2".to_owned()],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Targets,
                    key_ids: vec![
                        "targets-1".to_owned(),
                        "targets-2".to_owned(),
                        "targets-3".to_owned(),
                    ],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Stable,
                    key_ids: vec!["stable-1".to_owned()],
                    threshold: 1,
                },
                TufRolePolicyV1 {
                    role: TufRole::Candidate,
                    key_ids: vec!["cand-1".to_owned()],
                    threshold: 1,
                },
                TufRolePolicyV1 {
                    role: TufRole::Edge,
                    key_ids: vec![
                        "edge-1".to_owned(),
                        "edge-2".to_owned(),
                        "edge-3".to_owned(),
                    ],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Snapshot,
                    key_ids: vec![
                        "snapshot-1".to_owned(),
                        "snapshot-2".to_owned(),
                        "snapshot-3".to_owned(),
                    ],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Timestamp,
                    key_ids: vec![
                        "timestamp-1".to_owned(),
                        "timestamp-2".to_owned(),
                        "timestamp-3".to_owned(),
                    ],
                    threshold: 2,
                },
            ],
        };
        let signed_root = sign_root_envelope(
            root_meta,
            self.plan_digest,
            self.plan.restricted_operator_policy_digest,
            &[&self.root1, &self.root2],
        )?;
        let root_path = self.temp.path().join("1.root.json");
        sign_share::write_new_canonical(&root_path, &signed_root, "TUF root")?;
        Ok(root_path)
    }

    pub(super) async fn assemble_tuf_set(
        &self,
        now: SystemTime,
    ) -> Result<(PathBuf, ImmutableTufSetV1)> {
        let root_path = self.write_signed_root(now)?;
        let now_str = humantime::format_rfc3339_seconds(now).to_string();
        let targets_exp =
            humantime::format_rfc3339_seconds(now + Duration::from_secs(30 * 86_400)).to_string();
        let snapshot_exp =
            humantime::format_rfc3339_seconds(now + Duration::from_secs(15 * 86_400)).to_string();

        let tuf_signing_dir = self.temp.path().join("tuf-signing");
        tuf::run(
            &ReleaseTufArgs {
                to: Some("staging/edge".to_owned()),
                release_record: None,
                plan: self.work.plan(),
                bundle: self.work.bundle(),
                manifest_keys: self.all_evidence_keys(),
                root: root_path.clone(),
                previous_root: None,
                trusted_root_keys: vec![self.root1.spec(), self.root2.spec()],
                trusted_root_threshold: 2,
                targets_keys: Vec::new(),
                delegated_keys: Vec::new(),
                snapshot_keys: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                targets_version: 1,
                delegated_version: 1,
                snapshot_version: 1,
                targets_expires: targets_exp.clone(),
                delegated_expires: targets_exp.clone(),
                snapshot_expires: snapshot_exp.clone(),
                now: now_str.clone(),
                output: tuf_signing_dir.clone(),
            },
            &self.printer,
        )
        .await?;

        let tgt_req = sign_share::read_canonical_request(
            &tuf_signing_dir.join(ThresholdArtifactKind::TufTargets.request_filename()),
        )?;
        let del_req = sign_share::read_canonical_request(
            &tuf_signing_dir.join(ThresholdArtifactKind::TufDelegated.request_filename()),
        )?;

        let tgt_s1 = tuf_signing_dir.join("targets-share-targets-1.json");
        let tgt_s3 = tuf_signing_dir.join("targets-share-targets-3.json");
        sign_share::write_new_canonical(
            &tgt_s1,
            &self.tgt1.sign_threshold_request(&tgt_req, 0x51)?,
            "targets share 1",
        )?;
        sign_share::write_new_canonical(
            &tgt_s3,
            &self.tgt3.sign_threshold_request(&tgt_req, 0x53)?,
            "targets share 3",
        )?;

        let del_s2 = tuf_signing_dir.join("delegated-share-edge-2.json");
        let del_s3 = tuf_signing_dir.join("delegated-share-edge-3.json");
        sign_share::write_new_canonical(
            &del_s2,
            &self.edge2.sign_threshold_request(&del_req, 0x62)?,
            "delegated share 2",
        )?;
        sign_share::write_new_canonical(
            &del_s3,
            &self.edge3.sign_threshold_request(&del_req, 0x63)?,
            "delegated share 3",
        )?;

        // Round 2: prepare snapshot signing request from verified targets + delegated shares.
        tuf::run(
            &ReleaseTufArgs {
                to: Some("staging/edge".to_owned()),
                release_record: None,
                plan: self.work.plan(),
                bundle: self.work.bundle(),
                manifest_keys: self.all_evidence_keys(),
                root: root_path.clone(),
                previous_root: None,
                trusted_root_keys: vec![self.root1.spec(), self.root2.spec()],
                trusted_root_threshold: 2,
                targets_keys: vec![self.tgt1.spec(), self.tgt2.spec(), self.tgt3.spec()],
                delegated_keys: vec![self.edge1.spec(), self.edge2.spec(), self.edge3.spec()],
                snapshot_keys: Vec::new(),
                prepare_only: true,
                signature_shares: vec![
                    tgt_s1.clone(),
                    tgt_s3.clone(),
                    del_s2.clone(),
                    del_s3.clone(),
                ],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                targets_version: 1,
                delegated_version: 1,
                snapshot_version: 1,
                targets_expires: targets_exp.clone(),
                delegated_expires: targets_exp.clone(),
                snapshot_expires: snapshot_exp.clone(),
                now: now_str.clone(),
                output: tuf_signing_dir.clone(),
            },
            &self.printer,
        )
        .await?;

        let snap_req = sign_share::read_canonical_request(
            &tuf_signing_dir.join(ThresholdArtifactKind::TufSnapshot.request_filename()),
        )?;
        let snap_s1 = tuf_signing_dir.join("snapshot-share-snapshot-1.json");
        let snap_s2 = tuf_signing_dir.join("snapshot-share-snapshot-2.json");
        sign_share::write_new_canonical(
            &snap_s1,
            &self.snap1.sign_threshold_request(&snap_req, 0x71)?,
            "snapshot share 1",
        )?;
        sign_share::write_new_canonical(
            &snap_s2,
            &self.snap2.sign_threshold_request(&snap_req, 0x72)?,
            "snapshot share 2",
        )?;

        let tuf_output = self.temp.path().join("tuf-metadata");
        // Final TUF assembly (passing shares in reversed order to verify order-independence).
        tuf::run(
            &ReleaseTufArgs {
                to: Some("staging/edge".to_owned()),
                release_record: None,
                plan: self.work.plan(),
                bundle: self.work.bundle(),
                manifest_keys: self.all_evidence_keys(),
                root: root_path,
                previous_root: None,
                trusted_root_keys: vec![self.root1.spec(), self.root2.spec()],
                trusted_root_threshold: 2,
                targets_keys: vec![self.tgt1.spec(), self.tgt2.spec(), self.tgt3.spec()],
                delegated_keys: vec![self.edge1.spec(), self.edge2.spec(), self.edge3.spec()],
                snapshot_keys: vec![self.snap1.spec(), self.snap2.spec(), self.snap3.spec()],
                prepare_only: false,
                signature_shares: vec![snap_s2, snap_s1, del_s3, del_s2, tgt_s3, tgt_s1],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                targets_version: 1,
                delegated_version: 1,
                snapshot_version: 1,
                targets_expires: targets_exp.clone(),
                delegated_expires: targets_exp,
                snapshot_expires: snapshot_exp,
                now: now_str,
                output: tuf_output.clone(),
            },
            &self.printer,
        )
        .await?;

        let set = ImmutableTufSetV1 {
            root: canonical::from_slice(&fs::read(tuf_output.join("1.root.json"))?, "root")?,
            targets: canonical::from_slice::<TufEnvelopeV1<TargetsMetadataV1>>(
                &fs::read(tuf_output.join("1.targets.json"))?,
                "targets",
            )?,
            delegated: canonical::from_slice::<TufEnvelopeV1<DelegatedTargetsMetadataV1>>(
                &fs::read(tuf_output.join("1.edge.json"))?,
                "delegated",
            )?,
            snapshot: canonical::from_slice::<TufEnvelopeV1<SnapshotMetadataV1>>(
                &fs::read(tuf_output.join("1.snapshot.json"))?,
                "snapshot",
            )?,
        };
        Ok((tuf_output, set))
    }
}
