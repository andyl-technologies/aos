//! Process checks for explicit documentation sources without Nix or a checkout.

use std::process::{Command, Output};

fn run(arguments: &[&str], hub_environment: bool) -> Output {
    let directory = tempfile::tempdir().expect("temporary home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_aos"));
    command
        .args(arguments)
        .env_clear()
        .env("HOME", directory.path())
        .current_dir(directory.path());
    if hub_environment {
        command
            .env("AOS_HUB", "https://unused.invalid")
            .env("AOS_TOKEN", "private-test-token");
    }
    command.output().expect("run documentation command")
}

#[test]
fn installed_search_needs_neither_hub_nix_nor_checkout() {
    for hub_environment in [false, true] {
        let output = run(
            &["--json", "doc", "package", "--search", "missing"],
            hub_environment,
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON search results");
        assert!(value.to_string().contains("[]"), "{value}");
    }
}

#[test]
fn invalid_documentation_modes_fail_before_loading_any_source() {
    let cases: &[(&[&str], &str)] = &[
        (&["doc", "hub", "query"], "requires --hub"),
        (
            &["doc", "hub", "query", "--hub", "https://example.test"],
            "requires --registry",
        ),
        (
            &[
                "doc",
                "hub",
                "query",
                "--hub",
                "file:///tmp",
                "--registry",
                "org/main",
            ],
            "HTTP(S) origin",
        ),
        (
            &[
                "doc",
                "hub",
                "query",
                "--hub",
                "https://example.test/path",
                "--registry",
                "org/main",
            ],
            "HTTP(S) origin",
        ),
        (
            &[
                "doc",
                "hub",
                "query",
                "--hub",
                "https://example.test",
                "--registry",
                "../main",
            ],
            "organization/registry",
        ),
        (
            &["doc", "package", "aos", "--registry", "org/main"],
            "unexpected argument '--registry'",
        ),
        (
            &["doc", "package", "aos", "--token", "private-test-token"],
            "unexpected argument '--token'",
        ),
        (
            &["doc", "repo", ".", "--hub", "https://example.test"],
            "unexpected argument '--hub'",
        ),
        (
            &["doc", "repo", ".", "--version", "1"],
            "unexpected argument '--version'",
        ),
        (
            &[
                "doc",
                "package",
                "--search",
                "query",
                "--platform",
                "x86_64-linux",
            ],
            "cannot be used with",
        ),
        (
            &["doc", "package", "aos", "--rebuild"],
            "unexpected argument '--rebuild'",
        ),
        (
            &["doc", "package", "aos", "--search", "query"],
            "cannot be used with",
        ),
    ];
    for (arguments, expected) in cases {
        let output = run(arguments, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{arguments:?}");
        assert!(stderr.contains(expected), "{arguments:?}: {stderr}");
        assert!(
            !stderr.contains("private-test-token"),
            "credential disclosure"
        );
    }
}

#[test]
fn hub_environment_selects_only_explicit_hub_mode() {
    let output = run(&["doc", "hub", "query"], true);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("requires --registry"), "{stderr}");
    assert!(!stderr.contains("private-test-token"));
}

#[test]
fn installed_exact_selectors_reach_local_lookup() {
    let output = run(
        &[
            "doc",
            "package",
            "missing",
            "--version",
            "1",
            "--platform",
            "x86_64-linux",
        ],
        false,
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no native installed documentation matches 'missing'"),
        "{stderr}",
    );
}

#[tokio::test]
async fn explicit_hub_search_uses_remote_source_and_never_falls_back() {
    use aos_http::test_server::{TestHttpServer, TestResponse};

    let response = TestResponse::status(
        401,
        "Unauthorized",
        br#"{"code":"unauthenticated","message":"fixture authorization required"}"#.to_vec(),
    )
    .with_header("Content-Type", "application/json");
    let (server, captured) = TestHttpServer::serve_sequence([response])
        .await
        .expect("start Hub fixture server");
    let origin = server.base_url();

    let output = tokio::task::spawn_blocking(move || {
        run(
            &[
                "doc",
                "hub",
                "query",
                "--hub",
                &origin,
                "--registry",
                "org/main",
            ],
            false,
        )
    })
    .await
    .expect("documentation subprocess task");

    let requests = captured.await.expect("Hub fixture captured requests");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(
        requests[0].target,
        "/aos.hub.v1.DocumentationService/SearchPackageDocumentation"
    );
    let payload: serde_json::Value = requests[0].body_json().expect("search payload");
    assert_eq!(payload["registry"], "org/main");
    assert_eq!(payload["query"], "query");

    assert!(
        !output.status.success(),
        "unauthorized Hub cannot become successful empty local search"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("fixture authorization required") || stderr.contains("401"),
        "{stderr}"
    );
}

#[test]
fn native_runtime_documents_work_offline_and_export_html() {
    let directory = tempfile::tempdir().expect("document directory");
    let input = directory.path().join("options.json");
    let output = directory.path().join("reference.html");
    let document = serde_json::json!({
        "schema": "aos.module.documentation",
        "scope": ["package", "example"],
        "system": "x86_64-linux",
        "packages": [{"name":"example", "version":"1"}],
        "options": [],
        "abilities": {}
    });
    std::fs::write(&input, serde_json::to_vec(&document).unwrap()).unwrap();

    let result = run(
        &[
            "docs",
            "runtime",
            input.to_str().unwrap(),
            "--format",
            "json",
        ],
        false,
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap(),
        document
    );

    let result = run(
        &[
            "docs",
            "runtime",
            input.to_str().unwrap(),
            "--format",
            "html",
            "--output",
            output.to_str().unwrap(),
        ],
        false,
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        std::fs::read_to_string(output)
            .unwrap()
            .contains("Runtime abilities")
    );
    assert!(result.stdout.is_empty());
}

#[test]
fn native_runtime_mode_rejects_missing_documents_and_mixed_selectors() {
    let cases: &[(&[&str], &str)] = &[
        (&["docs", "runtime"], "<PATH>"),
        (
            &["docs", "runtime", "options.json", "--system"],
            "unexpected argument '--system'",
        ),
        (
            &[
                "docs",
                "runtime",
                "options.json",
                "--hub",
                "https://example.test",
            ],
            "unexpected argument '--hub'",
        ),
        (
            &["docs", "package", "example", "--format", "html"],
            "unexpected argument '--format'",
        ),
    ];
    for (arguments, expected) in cases {
        let output = run(arguments, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{arguments:?}");
        assert!(stderr.contains(expected), "{arguments:?}: {stderr}");
    }
}
