# Build system

Every AOS package is built hermetically from source. The compiler toolchain
starts from a reviewed `hex0` seed, and every later tool is an AOS derivation
built only from earlier AOS derivations. The rules for package authors are in
[`AGENTS.md`](../../../AGENTS.md#hermetic-builds-from-source); this section
explains how the build machinery implements them.

- [Toolchain ladder](toolchain-ladder.md) covers the source bootstrap, the GCC
  version tiers, the per-tier standard environment, and the rules that keep each
  tier's outputs trustworthy.
- [Rust builds](rust-builds.md) covers reusable Cargo dependency artifacts,
  their compatibility contract, development caches, and parallel Rust tests.
- [First-party Bazel workspace](bazel-workspace.md) covers the offline Bazel
  foundation, source-built toolchains, license-domain rules, and local cache
  sharing across Nix sandboxes and `aos-dev bazel`.
- [Development builds](development-builds.md) covers the development shell,
  `aos-dev`, the shared VM image cache, and the image reproducibility check.
- [Package builder notes](package-builders.md) records recipe rules for
  dependency probing, hardening exceptions, Bazel, and fixed-output fetches.
- [Build concurrency](build-concurrency.md) lists the builds that are
  sensitive to high parallelism and how to validate removing a limit.

## Layers

```text
stdenv/bootstrap/    hex0 seed -> stage0 tools -> Mes -> TinyCC -> GCC 2.95.3 era tools (i686)
stdenv/toolchains/   GCC tiers 3.4.6 -> 16.2.0, each built by its predecessor
stdenv/default.nix   wraps the final tier into the global stdenv
pkgs/default.nix     package set: mkDerivation plus language builders
```

`stdenv/phases.nix` owns the shared phase scripts (unpack, configure, build,
install, fixup) and the language phase generators such as the Cargo phases.
`stdenv/cc-wrapper.nix` owns compiler flag injection: include and library
search paths, `-B`, the dynamic linker, rpaths, and hardening flags.
`stdenv/tier-stdenv.nix` instantiates that wrapper for a toolchain tier.
Packages never hand-write those flags; they list their dependencies in
`buildDeps`, `runtimeDeps`, and `propagatedDeps`, and the wrapper and
environment are derived from those lists.

`lib/derivations/mk-derivation.nix` (re-exported via `lib/derivations.nix`)
implements `mkDerivation`, which runs the declared phases under the stdenv's
shell and `PATH`. `pkgs/build-support/_language-builders.nix` (wired into
`pkgs/default.nix`) is a thin composition facade that re-exports the focused
language builders under `pkgs/build-support/_builders/`:

- `pkgs/build-support/_builders/cargo.nix` — `fetchCargoDeps`, `fetchCargoVendor`, `mkCargoPackage`, `mkAosCargoPackage`, `mkCargoArtifacts`, and `mkCargoNextestCheck`
- `pkgs/build-support/_builders/go.nix` — `fetchGoModules` and `mkGoPackage`
- `pkgs/build-support/_builders/bazel.nix` — `fetchBazelDeps` and `mkBazelPackage`
- `pkgs/build-support/_builders/autotools.nix` — `mkAutotoolsPackage`
- `pkgs/build-support/_builders/cmake.nix` — `mkCmakePackage`
- `pkgs/build-support/_builders/meson.nix` — `mkMesonPackage`
- `pkgs/build-support/_builders/python.nix` — `mkPythonPackage`
- Shared helpers in `pkgs/build-support/_builders/_common.nix`, `pkgs/build-support/_builders/_cc-for-build.nix` (native `CC_FOR_BUILD`/`CXX_FOR_BUILD` wrapper snippet for cross-compiled build-time generators), `pkgs/build-support/_builders/_gpgrt-config.nix` (cross `gpgrt-config` wrapper and `PKG_CONFIG_PATH` snippet for GnuPG-ecosystem packages), `_cargo-build-linker.nix`, and `_cross-introspection.nix`

Focused family-specific builders outside `_language-builders.nix` factor out repeated recipe boilerplate:

- `pkgs/build-support/_archive-package.nix` — shared builder for archive-unpacking packages that unpack a source archive, apply optional patch/check steps, and install files directly with `overrideAttrs` preservation
- `pkgs/build-support/_go-env.nix` — offline Go build environment snippet configuring `GOPATH`, `GOCACHE`, `GOPROXY=off`, `CGO_ENABLED`, optional `GOFLAGS`, cross-compilation `GOOS`/`GOARCH`, and optional `$GOPATH/src` workspace linking (`gopathImportPath`)
- `pkgs/build-support/_make-package.nix` — shared builder for plain-Makefile packages with configurable subdirectories, flags, targets, optional `patchPhase`/`configurePhase`, optional pre- or post-install check phases (`checkAfterInstall`), and `overrideAttrs` preservation
- `pkgs/build-support/_perl-module.nix` — shared builder for pure-Perl CPAN modules with build-time import validation and explicit runtime-closure retention
- `pkgs/build-support/_perl-xs-module.nix` — shared builder for compiled Perl XS (`ExtUtils::MakeMaker`) CPAN modules with deterministic install cleanup and cross-compilation support
- `pkgs/libs/_docbook-xml.nix` — shared builder for DocBook XML 4.x document type definitions
- `pkgs/libs/_xorg-package.nix` — shared builder for leaf X.Org autotools packages with cross `malloc0returnsnull` configuration, optional pkg-config symlinks, and license installation
- `pkgs/security/_selinux-component.nix` — shared builder for SELinux userspace components built from the upstream `selinux` release tarball
- `pkgs/toolchain/java/_jamvm.nix` — shared builder for JamVM pure-C Java Virtual Machine releases (`jamvm-1_5`, `jamvm-2_0`) with AArch64 and Darwin backports, bytecode smoke-test probes, and `java` symlink creation
