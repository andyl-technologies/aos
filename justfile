# AOS Build System
# Thin convenience layer over `aos-dev` and `cargo-shell.nix`

set positional-arguments

AOS_DEV := env_var_or_default("AOS_DEV_BIN", "./tools/dev/aos-dev")

default:
    @just --list

# ===========================================================================
# Package & Image Building
# ===========================================================================

# Build a specific package
build pkg:
    {{AOS_DEV}} build package {{pkg}}

# Build a system image (e.g. server:qcow2, desktop:qcow2)
image target="server:qcow2":
    {{AOS_DEV}} build image {{target}}

# Show package metadata
show pkg:
    {{AOS_DEV}} run aos show {{pkg}}

# Show dependency graph
graph pkg:
    {{AOS_DEV}} run aos graph {{pkg}}

# Show dependency graph in DOT format
graph-dot pkg:
    {{AOS_DEV}} run aos graph {{pkg}} --dot

# Validate package definitions
lint pkg="":
    {{AOS_DEV}} run aos lint {{pkg}}

# ===========================================================================
# Testing & Checks
# ===========================================================================

# Run all configured checks
check:
    {{AOS_DEV}} all checks

# Run eval checks only
test-eval:
    {{AOS_DEV}} run aos test eval

# Run parallel Rust tests (all suites or a specific one)
test-rust suite="":
    {{AOS_DEV}} run aos test rust {{suite}}

# Run build checks only
test-build:
    {{AOS_DEV}} run aos test build

# Run VM integration tests (all suites or a specific one)
test-vm suite="":
    {{AOS_DEV}} run aos test vm {{suite}}

# Run fleet integration tests (all suites or a specific one)
test-fleet suite="":
    {{AOS_DEV}} run aos test fleet {{suite}}

# Run the deployed-Worker DO-SQLite e2e outside the sandbox
test-worker-do-e2e:
    bin=`nix-build -A pkgs.aos-hub-worker-do-e2e --no-out-link`; exec "$bin/bin/aos-hub-worker-do-e2e"

# Run the native Hub image topology e2e
test-hub-e2e:
    bin=`nix-build -A pkgs.aos-hub-e2e --no-out-link`; exec "$bin/bin/aos-hub-e2e"

# Run the production hybrid Hub e2e (Worker + strict proxy + Native + PostgreSQL)
test-hub-hybrid-e2e:
    bin=`nix-build -A pkgs.aos-hub-hybrid-e2e --no-out-link`; exec "$bin/bin/aos-hub-hybrid-e2e"

# ===========================================================================
# Worker (serverless) deployment
# ===========================================================================

# Run the bundled hub installer (wrangler + node + the Worker wasm)
hub *args:
    `nix-build -A pkgs.aos-hub-cloudflare --no-out-link`/bin/aos-hub {{args}}

# ===========================================================================
# Development
# ===========================================================================

# Enter the AOS development shell
shell:
    nix develop

# Interactive Nix REPL with full system loaded
repl:
    {{AOS_DEV}} run aos repl

# Format Nix and Rust sources
fmt *args:
    {{AOS_DEV}} fmt {{args}}

# Debug why a package depends on another
why-depends pkg dep:
    {{AOS_DEV}} run aos why-depends {{pkg}} {{dep}}

# Show repository summary
show-repo:
    {{AOS_DEV}} run aos show

# ===========================================================================
# Maintenance & Caches
# ===========================================================================

# Initialize shared development caches
cache-init:
    {{AOS_DEV}} cache init

# Inspect development cache health
cache-doctor:
    {{AOS_DEV}} cache doctor

# Garbage-collect old store paths
gc:
    {{AOS_DEV}} run aos gc host

# List system generations
gc-list:
    {{AOS_DEV}} run aos gc generations

# ===========================================================================
# Incremental Cargo Builds (via cargo-shell.nix)
# ===========================================================================

# Build the aos CLI incrementally inside the hermetic Cargo dev shell
cli-build bin="aos":
    nix develop --file cargo-shell.nix -c cargo build --manifest-path crates/Cargo.toml --bin {{bin}} --offline

# Run Cargo tests for a workspace crate inside the hermetic Cargo dev shell
cargo-test crate:
    nix develop --file cargo-shell.nix -c cargo test --manifest-path crates/Cargo.toml -p {{crate}} --offline

# Run Cargo clippy for a workspace crate inside the hermetic Cargo dev shell
cargo-clippy crate:
    nix develop --file cargo-shell.nix -c cargo clippy --manifest-path crates/Cargo.toml -p {{crate}} --all-targets --offline

# Generate shell completions
completions shell="bash":
    {{AOS_DEV}} run aos completions {{shell}}

# ===========================================================================
# Direct Nix
# ===========================================================================

# Build a package directly via nix-build
nix-build attr:
    nix-build -A {{attr}}

# Evaluate an attribute to JSON
nix-eval attr:
    nix-instantiate --eval --strict --json -A {{attr}}
