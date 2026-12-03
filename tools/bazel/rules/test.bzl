"""Developer and CI parity macros for Clippy, rustdoc, doctests, and integration tests."""

load(
    "@rules_rust//rust:defs.bzl",
    _rust_clippy = "rust_clippy",
    _rust_doc = "rust_doc",
    _rust_doc_test = "rust_doc_test",
    _rust_test = "rust_test",
)

def aos_rust_clippy(name, deps, testonly = False, visibility = None, **kwargs):
    """Runs Clippy with the repository's clippy.toml and target lint_config."""
    _rust_clippy(
        name = name,
        deps = deps,
        testonly = testonly,
        visibility = visibility,
        **kwargs
    )

def aos_rust_doc(name, crate, rustdoc_flags = [], visibility = None, **kwargs):
    """Builds rustdoc HTML documentation for a crate using AOS rustdoc."""
    _rust_doc(
        name = name,
        crate = crate,
        rustdoc_flags = rustdoc_flags,
        visibility = visibility,
        **kwargs
    )

def aos_rust_doc_test(name, crate, deps = [], proc_macro_deps = [], timeout = None, visibility = None, **kwargs):
    """Compiles and executes rustdoc doctests for a crate."""
    extra = {}
    if timeout != None:
        extra["timeout"] = timeout
    _rust_doc_test(
        name = name,
        crate = crate,
        deps = deps,
        proc_macro_deps = proc_macro_deps,
        visibility = visibility,
        **dict(extra, **kwargs)
    )

def aos_rust_integration_test(
        name,
        srcs,
        deps = [],
        data = [],
        compile_data = [],
        env = {},
        rustc_env = {},
        args = [],
        edition = "2024",
        timeout = None,
        visibility = None,
        **kwargs):
    """Builds and runs a standalone `tests/*.rs` integration test binary."""
    extra = {}
    if timeout != None:
        extra["timeout"] = timeout
    _rust_test(
        name = name,
        srcs = srcs,
        deps = deps,
        data = data,
        compile_data = compile_data,
        env = env,
        rustc_env = rustc_env,
        args = args,
        edition = edition,
        visibility = visibility,
        **dict(extra, **kwargs)
    )
