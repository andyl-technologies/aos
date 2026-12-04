//! Store query, derivation realization, instantiation, GC, and subprocess execution.

use super::*;

impl NixRunner {
    /// Queries the Nix store about a store path, running
    /// `nix-store <args>... <path>` and returning raw stdout.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-store` exits non-zero, or
    /// another error if it cannot be spawned.
    pub fn store_query(&self, path: &Path, args: &[&str]) -> Result<String> {
        let mut full_args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        full_args.push(path.to_string_lossy().to_string());

        let output = self.run_nix("nix-store", &full_args)?;
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Realizes exact derivation paths, or repeat-builds them with `check`.
    ///
    /// Without `check`, derivations are passed to as few
    /// `nix-store --realise --keep-going` invocations as the command-line
    /// budget allows, so a typical release of a few thousand derivations runs
    /// as one invocation and Nix schedules builds against its own job limit
    /// and the dependency graph. Fixed-count batches would add a barrier at
    /// every boundary, leaving the machine idle behind the slowest derivation
    /// of each batch.
    ///
    /// With `check`, Nix rebuilds already-realized derivations and fails when
    /// any output is not byte-for-byte reproducible. Each derivation is
    /// checked in its own `nix-store --realise --keep-going --check` process,
    /// with a bounded number (currently 32) running at a time. Separate
    /// processes are required for parallelism: within one invocation Nix
    /// reuses a check goal as the input goal of any dependent target, so
    /// checks serialize along dependency chains. The inputs were realized by
    /// a preceding normal pass, so independent check processes never wait for
    /// one another.
    ///
    /// Both modes keep going after a failure so that one failing or
    /// nondeterministic derivation does not hide the others.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or non-store derivation path before any
    /// command runs. Without `check`, returns the first failing batch's
    /// [`NixError::NixBuild`] after every batch has run, with context naming
    /// the number of failed batches when there is more than one. With
    /// `check`, returns [`NixError::NixBuild`] after every derivation has been
    /// checked, naming each derivation whose check failed together with its
    /// exit status and the tail of its captured stderr. Nix's check-mode
    /// nondeterminism exit status is preserved as a build failure.
    pub fn realise_derivations(&self, derivations: &[PathBuf], check: bool) -> Result<()> {
        if check {
            return self
                .check_derivations(derivations)?
                .require_all_reproduced();
        }

        require_exact_derivation_paths(derivations)?;
        self.realise_derivation_batches(derivations)
    }

    /// Repeat-builds every derivation with Nix `--check` and reports each
    /// failed check instead of failing on the first.
    ///
    /// This is the per-derivation form of
    /// [`realise_derivations`](Self::realise_derivations) with `check`: the
    /// same bounded pool of independent `nix-store --realise --keep-going
    /// --check` processes runs to completion, and the returned
    /// [`CheckReport`] names every derivation whose repeat build differed or
    /// failed. Callers decide whether a failed check is fatal; use
    /// [`CheckReport::require_all_reproduced`] to fail closed.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or non-store derivation path before any
    /// command runs. After every check has run, returns
    /// [`NixError::NixBuild`] naming every failure when any `nix-store`
    /// process could not be spawned or awaited: such a check never ran, so it
    /// is evidence of a broken environment rather than of an unreproducible
    /// derivation.
    pub fn check_derivations(&self, derivations: &[PathBuf]) -> Result<CheckReport> {
        require_exact_derivation_paths(derivations)?;

        let report = self.check_derivations_independently(derivations);
        if report
            .failures()
            .iter()
            .any(|failure| failure.exit_code.is_none())
        {
            return Err(NixError::NixBuild {
                exit_code: -1,
                stderr: report.to_string(),
            }
            .into());
        }

        Ok(report)
    }

    /// Realizes derivations in command-line-bounded `nix-store` batches.
    pub(super) fn realise_derivation_batches(&self, derivations: &[PathBuf]) -> Result<()> {
        let batches = batches_by_argument_bytes(derivations, REALISE_ARGUMENT_BYTE_BUDGET);
        let batch_count = batches.len();

        // Run every batch even after a failure so that all failing
        // derivations are reported in one pass.
        let mut failures = Vec::new();
        for batch in batches {
            let mut arguments = vec!["--realise".to_string(), "--keep-going".to_string()];
            arguments.extend(batch.iter().map(|path| path.to_string_lossy().into_owned()));

            if let Err(error) = self.run_nix("nix-store", &arguments) {
                failures.push(error);
            }
        }

        let failure_count = failures.len();
        match failures.into_iter().next() {
            None => Ok(()),
            Some(first) if batch_count == 1 => Err(first),
            Some(first) => Err(first.context(format!(
                "nix-store --realise failed in {failure_count} of {batch_count} batches"
            ))),
        }
    }

    /// Repeat-builds each derivation in its own `nix-store --check` process.
    ///
    /// Outside quiet mode `run_nix` replays each failing process's stderr as
    /// it finishes, so defects are visible during a long pass; the returned
    /// report repeats them together once every check has run.
    pub(super) fn check_derivations_independently(&self, derivations: &[PathBuf]) -> CheckReport {
        let failures = run_with_bounded_workers(derivations, CHECK_WORKERS, |derivation| {
            let arguments = vec![
                "--realise".to_string(),
                "--keep-going".to_string(),
                "--check".to_string(),
                derivation.to_string_lossy().into_owned(),
            ];
            self.run_nix("nix-store", &arguments)
                .map(drop)
                .map_err(|error| CheckFailure::from_error(derivation, &error))
        });

        CheckReport::new(
            derivations.len(),
            failures.into_iter().map(|(_, failure)| failure).collect(),
        )
    }

    /// Returns Nix JSON path information for exact realized store paths.
    ///
    /// The result is one object keyed by store path and includes NAR hash,
    /// NAR size, recursive closure size, deriver, and direct references.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-store path, a failed `nix path-info` batch,
    /// invalid JSON, a non-object response, or a duplicate response key.
    pub fn path_info_json(&self, paths: &[PathBuf]) -> Result<serde_json::Value> {
        let mut combined = serde_json::Map::new();
        for path in paths {
            if !path.to_string_lossy().starts_with("/nix/store/") {
                anyhow::bail!("invalid exact Nix store path: {}", path.display());
            }
        }
        // Package aliases and configuration companions share store paths.
        // Query each path once so shared inputs cannot cross batch boundaries.
        let unique_paths: Vec<_> = paths.iter().collect::<BTreeSet<_>>().into_iter().collect();

        for batch in unique_paths.chunks(128) {
            // The packaged Nix 2.24 emits v1 object JSON by default and does not
            // recognize the --json-format flag introduced in later releases.
            let mut arguments = vec![
                "path-info".to_string(),
                "--json".to_string(),
                "--closure-size".to_string(),
            ];
            arguments.extend(batch.iter().map(|path| path.to_string_lossy().into_owned()));
            let output = self.run_nix("nix", &arguments)?;
            let value: serde_json::Value =
                serde_json::from_slice(&output.stdout).context("parsing Nix path-info JSON")?;
            let object = value
                .as_object()
                .context("Nix path-info JSON is not an object")?;
            for (path, info) in object {
                if combined.insert(path.clone(), info.clone()).is_some() {
                    anyhow::bail!("Nix path-info repeated store path {path}");
                }
            }
        }
        Ok(serde_json::Value::Object(combined))
    }

    /// Returns every output of a store derivation and the store path it
    /// produces, keyed by Nix output name.
    ///
    /// The map is read with `nix derivation show`, which describes the
    /// derivation itself. Unlike `nix-store --query --binding outputs`, this
    /// also works for derivations built with structured attributes, which
    /// have no `outputs` environment binding. Both the older document keyed
    /// by derivation path and the newer versioned document are accepted.
    ///
    /// # Errors
    ///
    /// Returns an error for a path that is not an exact `/nix/store/*.drv`
    /// path, when `nix derivation show` fails, or when its JSON omits the
    /// derivation, lists no outputs, or names an output without a static
    /// store path.
    pub fn derivation_outputs(&self, derivation: &Path) -> Result<BTreeMap<String, String>> {
        require_exact_derivation_paths(&[derivation.to_path_buf()])?;

        let arguments = [
            "derivation".to_string(),
            "show".to_string(),
            derivation.to_string_lossy().into_owned(),
        ];
        let output = self.run_nix("nix", &arguments)?;
        derivation_outputs::parse(derivation, &output.stdout)
    }

    /// Instantiates (but does not build) a derivation from `default.nix`,
    /// returning the `.drv` path.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if instantiation fails, or
    /// another error if `nix-instantiate` cannot be spawned or prints
    /// no output.
    pub fn instantiate(&self, attr: &str) -> Result<PathBuf> {
        self.instantiate_inner(attr, None)
    }

    /// Instantiates a derivation for a cross-compilation target.
    ///
    /// The target is passed as the top-level `crossSystem` string argument.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if instantiation fails, or another
    /// error if `nix-instantiate` cannot be spawned or prints no output.
    pub fn instantiate_for_target(&self, attr: &str, target: &str) -> Result<PathBuf> {
        self.instantiate_inner(attr, Some(target))
    }

    /// Instantiates every derivation returned by a derivation list.
    ///
    /// This registers the derivations in the local Nix store without realizing
    /// their outputs. An empty list is valid and returns no paths. `target`
    /// is passed as the top-level `crossSystem` string argument; `None`
    /// evaluates the repository's ordinary native package set, which differs
    /// from passing the native platform as a cross target.
    ///
    /// # Errors
    ///
    /// Returns an error if `target` is not a safe Nix system name,
    /// [`NixError::NixBuild`] if instantiation fails, or another error if
    /// `nix-instantiate` cannot be spawned.
    pub fn instantiate_all_for_target(
        &self,
        attr: &str,
        target: Option<&str>,
        release_platforms: &[&str],
    ) -> Result<Vec<PathBuf>> {
        if let Some(target) = target
            && !target_platform_name_is_safe(target)
        {
            anyhow::bail!("invalid target platform '{target}'");
        }
        let release_platforms = release_platforms_expression(release_platforms)?;

        let mut args = vec![
            self.default_nix().to_string_lossy().to_string(),
            "-A".to_string(),
            attr.to_string(),
        ];
        add_cross_system_arg(&mut args, target);
        args.extend([
            "--arg".to_string(),
            "releasePlatforms".to_string(),
            release_platforms,
        ]);

        let output = self.run_nix("nix-instantiate", &args)?;
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| PathBuf::from(strip_nix_output_selector(line.trim())))
            .collect())
    }

    pub(super) fn instantiate_inner(&self, attr: &str, cross_system: Option<&str>) -> Result<PathBuf> {
        let mut args: Vec<String> = vec![
            self.default_nix().to_string_lossy().to_string(),
            "-A".to_string(),
            attr.to_string(),
        ];
        add_cross_system_arg(&mut args, cross_system);

        let output = self.run_nix("nix-instantiate", &args)?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let path = stdout
            .lines()
            .last()
            .map(|l| PathBuf::from(l.trim()))
            .context("nix-instantiate produced no output")?;

        Ok(path)
    }

    /// Runs garbage collection via `nix-collect-garbage`, optionally
    /// deleting only generations older than a given duration (e.g. `"7d"`).
    /// When `older_than` is `None`, `-d` is passed to delete all old
    /// generations.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-collect-garbage` exits
    /// non-zero, or another error if it cannot be spawned.
    pub fn collect_garbage(&self, older_than: Option<&str>) -> Result<()> {
        let mut args: Vec<String> = Vec::new();
        if let Some(age) = older_than {
            args.push("--delete-older-than".to_string());
            args.push(age.to_string());
        } else {
            args.push("-d".to_string());
        }

        self.run_nix("nix-collect-garbage", &args)?;
        Ok(())
    }

    /// Lists system generations via `nix-env --list-generations` against
    /// the `/nix/var/nix/profiles/system` profile, returning raw stdout.
    ///
    /// # Errors
    ///
    /// Returns [`NixError::NixBuild`] if `nix-env` exits non-zero, or
    /// another error if it cannot be spawned.
    pub fn list_generations(&self) -> Result<String> {
        let args: Vec<String> = vec![
            "--list-generations".to_string(),
            "--profile".to_string(),
            "/nix/var/nix/profiles/system".to_string(),
        ];

        let output = self.run_nix("nix-env", &args)?;
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Runs an interactive `nix repl` session loading the given Nix file,
    /// blocking until the user exits the repl.
    ///
    /// Unlike the other operations, the child inherits the terminal
    /// directly (no output capture).
    ///
    /// # Errors
    ///
    /// Returns an error if `nix` cannot be started or the repl exits
    /// with a non-zero status.
    pub fn repl(&self, nix_file: &Path) -> Result<()> {
        let status = Command::new("nix")
            .args(["repl", "--file"])
            .arg(nix_file)
            .current_dir(&self.root)
            .status()
            .context("failed to start nix repl")?;

        if !status.success() {
            anyhow::bail!("nix repl exited with status {status}");
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    /// Return the path to `default.nix` within the project root.
    pub(super) fn default_nix(&self) -> PathBuf {
        self.root.join("default.nix")
    }

    /// Locate the project root by:
    ///   1. Checking `AOS_REPO_ROOT`, then falling back to `AOS_ROOT`.
    ///   2. Walking upward from the current directory looking for `default.nix`.
    ///   3. Checking relative to the binary's own location.
    pub(super) fn find_root() -> Result<PathBuf> {
        // 1. Environment variables (`AOS_REPO_ROOT` takes precedence over `AOS_ROOT`).
        let repo_root = env::var("AOS_REPO_ROOT").ok();
        let legacy_root = env::var("AOS_ROOT").ok();
        if let Some(root) = find_root_from_env(repo_root.as_deref(), legacy_root.as_deref()) {
            return Ok(root);
        }

        // 2. Walk upward from CWD.
        if let Ok(cwd) = env::current_dir() {
            let mut dir = cwd.as_path();
            loop {
                if dir.join("default.nix").is_file() {
                    return Ok(dir.to_path_buf());
                }
                match dir.parent() {
                    Some(parent) => dir = parent,
                    None => break,
                }
            }
        }

        // 3. Relative to the binary itself.
        if let Ok(exe) = env::current_exe()
            && let Some(bin_dir) = exe.parent()
        {
            // Try alongside the binary.
            if bin_dir.join("default.nix").is_file() {
                return Ok(bin_dir.to_path_buf());
            }
            // Try one level up (e.g. bin/ -> project root).
            if let Some(parent) = bin_dir.parent()
                && parent.join("default.nix").is_file()
            {
                return Ok(parent.to_path_buf());
            }
        }

        Err(NixError::RootNotFound.into())
    }

    /// Core runner: spawn a Nix subprocess and capture its output.  When
    /// `verbose >= 2` the child's stderr is streamed to the terminal in
    /// real-time; otherwise it is captured and only shown on failure.
    pub(super) fn run_nix(&self, cmd: &str, args: &[String]) -> Result<Output> {
        self.run_nix_inner(cmd, args, None)
    }

    pub(super) fn run_nix_with_timeout(&self, cmd: &str, args: &[String], limit: Duration) -> Result<Output> {
        self.run_nix_inner(cmd, args, Some(limit))
    }

    pub(super) fn run_nix_inner(&self, cmd: &str, args: &[String], limit: Option<Duration>) -> Result<Output> {
        if self.verbose >= 3 {
            eprintln!("+ {} {}", cmd, args.join(" "));
        }

        let stderr_behavior = if self.verbose >= 2 {
            Stdio::inherit()
        } else {
            Stdio::piped()
        };

        let mut command = Command::new(cmd);
        command
            .args(args)
            .current_dir(&self.root)
            .envs(
                self.command_environment
                    .iter()
                    .map(|(key, value)| (key, value)),
            )
            .stdout(Stdio::piped())
            .stderr(stderr_behavior);
        if limit.is_some() {
            // A Nix evaluator may spawn children. Give this invocation its own
            // process group so the deadline stops the whole evaluation.
            command.process_group(0);
        }
        let child = command
            .spawn()
            .with_context(|| format!("failed to spawn {cmd}"))?;

        let deadline = if let Some(limit) = limit {
            let group = i32::try_from(child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw)
                .context("Nix evaluator has no process group")?;
            let (completed, receiver) = mpsc::channel();
            let watcher = thread::spawn(move || {
                if receiver.recv_timeout(limit).is_ok() {
                    return false;
                }
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
                if receiver.recv_timeout(Duration::from_secs(5)).is_err() {
                    let _ =
                        rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                }
                true
            });
            Some((completed, watcher, limit))
        } else {
            None
        };

        let output = child.wait_with_output();
        if let Some((completed, watcher, limit)) = deadline {
            let _ = completed.send(());
            let expired = watcher
                .join()
                .map_err(|_| anyhow::anyhow!("Nix evaluation deadline watcher panicked"))?;
            if expired {
                anyhow::bail!("{cmd} exceeded the {limit:?} evaluation limit");
            }
        }

        let output = output.with_context(|| format!("{cmd} failed"))?;
        if !output.status.success() {
            let stderr = if self.verbose >= 2 {
                String::new()
            } else {
                String::from_utf8_lossy(&output.stderr).to_string()
            };
            if !self.quiet && self.verbose < 2 {
                eprint!("{stderr}");
            }
            return Err(NixError::NixBuild {
                exit_code: output.status.code().unwrap_or(-1),
                stderr,
            }
            .into());
        }

        Ok(output)
    }
}
