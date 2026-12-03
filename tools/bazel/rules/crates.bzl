"""Selects the wasm-clean crate set on wasm32 and the native crate set elsewhere."""

def aos_crates_deps(names):
    """Returns a select() mapping external crate aliases for native and wasm32 targets."""
    return select({
        "@platforms//cpu:wasm32": ["@aos_wasm_crates//:" + name for name in names],
        "//conditions:default": ["@aos_crates//:" + name for name in names],
    })
