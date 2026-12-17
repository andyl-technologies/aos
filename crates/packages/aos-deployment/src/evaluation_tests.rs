//! Unit tests for pure package-module evaluation sessions and co-projections.

use super::*;

/// Runs store-writing evaluation tests with process-local, disposable state.
fn isolated_evaluator_test(name: &str) -> bool {
    if std::env::var_os("AOS_TEST_EVALUATOR_CHILD").is_some() {
        return false;
    }
    let directory = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(directory.path()).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("evaluation::tests::{name}"),
            "--nocapture",
        ])
        .env("AOS_TEST_EVALUATOR_CHILD", "1")
        .env(
            "AOS_NIX_EVAL_STORE",
            format!("local?root={}", root.display()),
        )
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn eval_projection(expression: &str) -> (Value, String) {
    let executable = std::env::var_os("AOS_NIX_STORE")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::split_paths(&std::env::var_os("PATH")?)
                .map(|directory| directory.join("nix-store"))
                .find(|path| path.is_file())
        })
        .expect("the test requires the source-built AOS Nix suite");
    let mut command = aos_nix::identity::store_command(&executable).unwrap();
    let output = command
        .args(["eval", "--json", "--expr", expression])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    (
        serde_json::from_slice(&output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn session_evaluation(library_source: &str) -> Evaluation {
    let nix_store = std::env::var_os("AOS_NIX_STORE")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::split_paths(&std::env::var_os("PATH")?)
                .map(|directory| directory.join("nix-store"))
                .find(|path| path.is_file())
        })
        .expect("the test requires the source-built AOS Nix suite");
    let source = tempfile::tempdir().unwrap();
    let library = source.path().join("default.nix");
    std::fs::write(&library, library_source).unwrap();
    let mut import = crate::store::verification::live_store_command(Some(&nix_store)).unwrap();
    let output = import
        .args(["--add-fixed", "--recursive", "sha256"])
        .arg(source.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let library = PathBuf::from(std::str::from_utf8(&output.stdout).unwrap().trim());

    Evaluation {
        package_releases: Vec::new(),
        os_release: None,
        os_requirements: Vec::new(),
        nix_store,
        library,
        scope: vec!["session-test".into()],
        packages: ResolvedPackages {
            system: "x86_64-linux".into(),
            modules: Vec::new(),
            artifacts: Vec::new(),
        },
        module_requirements: Vec::new(),
        configuration: Vec::new(),
        retained_inputs: Vec::new(),
        evaluation_input: None,
    }
}

#[test]
fn session_reuses_private_sources_without_reusing_definition_policy() {
    if isolated_evaluator_test("session_reuses_private_sources_without_reusing_definition_policy") {
        return;
    }

    let evaluation = session_evaluation(
        r#"{ system }: { evalPackageModules = args: {
          config.aos.apm.desiredPackages = [ "example" ];
          config.strict = args.checkDefinitions;
        }; }"#,
    );
    let staging = tempfile::tempdir().unwrap();
    let cancellation = CancellationToken::default();
    let mut session = evaluation.session(staging.path());

    assert_eq!(
        session.selected_packages(&cancellation).unwrap(),
        ["example"]
    );
    let views = session.views.as_ref().unwrap();
    let directory = views.directory().to_owned();
    let library = views.read_path(&evaluation.library).unwrap();
    let digest = views.nar_hash(&evaluation.library).unwrap().to_owned();
    let strict = session
        .run_output_checked(60_000, &cancellation, "evaluated.config.strict", true)
        .unwrap();

    assert_eq!(strict, Value::Bool(true));
    let views = session.views.as_ref().unwrap();
    assert_eq!(views.directory(), directory);
    assert_eq!(views.read_path(&evaluation.library).unwrap(), library);
    assert_eq!(views.nar_hash(&evaluation.library).unwrap(), digest);
    let source_views = std::fs::read_dir(staging.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with("evaluation-sources-"))
        .count();
    assert_eq!(
        source_views, 1,
        "queries must reuse the same private source views"
    );
    drop(session);
    assert!(
        !directory.exists(),
        "private views must end with the session"
    );
}

#[test]
fn session_strict_query_rejects_definitions_deferred_by_selection() {
    if isolated_evaluator_test("session_strict_query_rejects_definitions_deferred_by_selection") {
        return;
    }

    let evaluation = session_evaluation(
        r#"{ system }: { evalPackageModules = args:
          if args.checkDefinitions then throw "malformed-strict-definition"
          else { config.aos.apm.desiredPackages = []; };
        }"#,
    );
    let staging = tempfile::tempdir().unwrap();
    let cancellation = CancellationToken::default();
    let mut session = evaluation.session(staging.path());

    assert!(session.selected_packages(&cancellation).unwrap().is_empty());
    let error = session
        .evaluate_with_observer(60_000, &cancellation)
        .err()
        .unwrap();

    assert!(format!("{error:#}").contains("malformed-strict-definition"));
}

#[test]
fn session_reuse_still_honors_cancellation() {
    if isolated_evaluator_test("session_reuse_still_honors_cancellation") {
        return;
    }

    let evaluation = session_evaluation(
        r#"{ system }: { evalPackageModules = args: {
          config.aos.apm.desiredPackages = [];
        }; }"#,
    );
    let staging = tempfile::tempdir().unwrap();
    let cancellation = CancellationToken::default();
    let mut session = evaluation.session(staging.path());
    assert!(session.selected_packages(&cancellation).unwrap().is_empty());
    cancellation.cancel();

    let error = session
        .evaluate_with_observer(60_000, &cancellation)
        .err()
        .unwrap();

    assert!(format!("{error:#}").contains("package evaluation cancelled"));
}

#[test]
fn co_projection_preserves_null_and_configured_observer() {
    if isolated_evaluator_test("co_projection_preserves_null_and_configured_observer") {
        return;
    }

    let projection = deployment_observer_view().unwrap();
    let expected = serde_json::json!({"socketPath":"/run/override.sock","timeoutMillis":1234});
    for (configured, observer) in [
        ("null", Value::Null),
        (
            "{ socketPath = \"/run/override.sock\"; timeoutMillis = 1234; }",
            expected,
        ),
    ] {
        let expression = format!(
            "let evaluated = {{ deployment = {{ checked = true; }}; \
             config.aos.execution.observer = {configured}; }}; in {projection}"
        );

        let (value, _) = eval_projection(&expression);

        assert_eq!(
            value,
            serde_json::json!({"deployment":{"checked":true},"observer":observer})
        );
    }
}

#[test]
fn co_projection_shares_the_fixed_point_and_missing_observer_is_null() {
    if isolated_evaluator_test("co_projection_shares_the_fixed_point_and_missing_observer_is_null")
    {
        return;
    }

    let projection = deployment_observer_view().unwrap();
    let expression = format!(
        "let evaluated = builtins.trace \"shared-evaluation-projection\" \
         {{ deployment = {{ checked = true; }}; config = {{}}; }}; in {projection}"
    );

    let (value, diagnostic) = eval_projection(&expression);

    assert_eq!(
        value,
        serde_json::json!({"deployment":{"checked":true},"observer":null})
    );
    assert_eq!(
        diagnostic.matches("shared-evaluation-projection").count(),
        1
    );
}

#[test]
fn host_package_selection_projects_and_validates_extra_caches() {
    if isolated_evaluator_test("host_package_selection_projects_and_validates_extra_caches") {
        return;
    }

    let evaluation = session_evaluation(
        r#"{ system }: { evalPackageModules = args: {
          config.aos.apm.desiredPackages = [ "terrane" "openssh" ];
          config.aos.apm.extraCaches = [
            "http://10.0.0.5:8080/cache/"
            "https://mirror.internal.example/aos"
            "http://10.0.0.5:8080/cache"
            "http://[::1]:9000/local"
          ];
        }; }"#,
    );
    let staging = tempfile::tempdir().unwrap();
    let cancellation = CancellationToken::default();
    let selection = evaluation
        .host_package_selection(staging.path(), &cancellation)
        .unwrap();

    assert_eq!(selection.packages, ["openssh", "terrane"]);
    assert_eq!(
        selection.extra_caches,
        [
            "http://10.0.0.5:8080/cache/",
            "https://mirror.internal.example/aos",
            "http://[::1]:9000/local",
        ]
    );
}

#[test]
fn extra_cache_url_validation_rejects_disallowed_schemes_and_malformed_urls() {
    for valid in [
        "https://cache.example.org/aos",
        "http://10.1.2.3:8080/cache",
        "http://127.0.0.1:9000",
        "http://[::1]:8080/cache",
        "https://[2001:db8::1]/aos/",
    ] {
        assert!(
            validate_extra_cache_url(valid).is_ok(),
            "expected {valid:?} to be accepted"
        );
    }

    for invalid in [
        "",
        "file:///var/lib/cache",
        "s3://bucket/cache",
        "https://user:pass@cache.example.org/aos",
        "https://cache.example.org/aos#fragment",
        "https://cache.example.org/a b",
        "https://cache.example.org/a\nb",
        "https://cache.example.org:0/aos",
        "https://cache.example.org:99999/aos",
        "https://",
        "http://[::1/cache",
    ] {
        assert!(
            validate_extra_cache_url(invalid).is_err(),
            "expected {invalid:?} to be rejected"
        );
    }
}
