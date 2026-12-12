//! Native apply, observation, reconfiguration, and removal checks.

mod directories;
mod entries;
mod policy;
mod removal_and_recovery;

use std::path::Path;

use aos_activation::activation::Action;
use serde_json::json;
use tempfile::TempDir;

use super::{NativeFilesystem, NativeInvocation};

pub(super) fn fixture() -> (TempDir, NativeFilesystem) {
    let directory = tempfile::tempdir().unwrap();
    let handler = NativeFilesystem {
        state_root: directory.path().join("claims"),
        roots: vec![directory.path().to_path_buf()],
        immutable_roots: vec![directory.path().join("immutable")],
    };
    (directory, handler)
}

pub(super) fn invocation(path: &Path) -> NativeInvocation {
    let input = json!({"path":path, "mode":"0700", "owner":null, "group":null});
    serde_json::from_value(json!({
        "id":"test-directory", "revision":"revision-one", "action":"apply", "previous":null,
        "input":input,
        "effect": {
            "owner":"filesystem", "identity":["test", "filesystem", "directory", "main"],
            "input":input, "inputs":{}, "input_type":{"kind":"submodule","open":true,"fields":{}},
            "after":[], "results":{"path":{"kind":"string"},"resource":{"kind":"string"}},
            "handler":{"kind":"process","artifact":"/nix/store/00000000000000000000000000000000-handler","executable":"/nix/store/00000000000000000000000000000000-handler/bin/handler"},
            "dependencies":[], "revision":"revision-one", "lifetime":"instance", "timeout_ms":1000
        }
    })).unwrap()
}

pub(super) fn call(
    handler: &NativeFilesystem,
    action: &str,
    invocation: &NativeInvocation,
) -> serde_json::Value {
    serde_json::from_slice(
        &handler
            .handle(action, &serde_json::to_vec(invocation).unwrap())
            .unwrap(),
    )
    .unwrap()
}

pub(super) fn assert_rejected(handler: &NativeFilesystem, invocation: &NativeInvocation) {
    let bytes = serde_json::to_vec(invocation).unwrap();
    if let Ok(observed) = handler.handle("observe", &bytes) {
        let observed: serde_json::Value = serde_json::from_slice(&observed).unwrap();
        assert_eq!(observed["status"], "indeterminate");
    }
    assert!(handler.handle("apply", &bytes).is_err());

    let mut removal = invocation.clone();
    removal.action = Action::Remove;
    assert!(
        handler
            .handle("remove", &serde_json::to_vec(&removal).unwrap())
            .is_err()
    );
}
