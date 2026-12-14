//! Actual CLI wrapper selection of DirectRequired before publication admission.

use aos_http::test_server::{TestHttpServer, TestResponse};

use super::*;

#[tokio::test]
async fn cli_upload_preserves_direct_required_actor_refusal() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("info")).unwrap();
    std::fs::write(root.path().join("HEAD"), "ref: refs/heads/stable\n").unwrap();
    std::fs::write(
        root.path().join("info/refs"),
        format!("{}\trefs/heads/stable\n", "a".repeat(64)),
    )
    .unwrap();

    let responses = ["aa".repeat(32), "bb".repeat(32)]
        .into_iter()
        .map(|principal| {
            TestResponse::json(
                200,
                &hub_types::WhoAmIResponse {
                    deployment_id: "deployment".into(),
                    principal_id: principal,
                    transfer_mode: "direct_required".into(),
                    ..Default::default()
                },
            )
            .unwrap()
        });
    let (server, captured) = TestHttpServer::serve_sequence(responses).await.unwrap();
    let access = HubAccessArgs {
        hub: Some(server.base_url()),
        token: Some("fixture-token".into()),
    };

    let result = upload_registry_publication(
        &access,
        &crate::cli::DirectUploadArgs::default(),
        "example/main",
        None,
        root.path(),
        &Printer::new(0, true, false),
    )
    .await;

    assert!(result.is_err());
    let requests = captured.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| {
        request.method == "POST" && request.target == "/aos.hub.v1.IdentityService/WhoAmI"
    }));
}
