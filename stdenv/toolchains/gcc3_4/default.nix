# stdenv/toolchains/gcc3_4/default.nix — GCC 3.4 toolchain tier (RHEL 4 era)
#
# First toolchain tier. Takes bootstrap outputs (GCC 2.95.3 era) and builds
# a complete RHEL 4-era tool set with GCC 3.4.6, glibc 2.3.4, and all
# standard POSIX utilities.
#
# Build phases:
#   Phase 1: GCC 3.4.6       — compiled by bootstrap gcc295
#   Phase 2: binutils 2.15   — compiled by this.gcc
#   Phase 3: linux-headers 2.6.9 + glibc 2.3.4 — this.gcc + this.binutils
#   Phase 4: tar 1.14 + gzip 1.3.5 — full compiler + libc (can unpack tarballs)
#   Phase 5: All remaining POSIX tools — full toolchain available
#
# Usage:
#   let
#     bootstrap = import ../../bootstrap {};
#     gcc3_4 = import ./. { inherit bootstrap buildPlatform hostPlatform targetPlatform; };
#   in gcc3_4.gcc  # → GCC 3.4.6
#
{
  bootstrap,
  buildPlatform,
  hostPlatform,
  targetPlatform,
}: let
  # Create prev from bootstrap — all keys that bootstrap provides.
  bootstrapPrev = {
    gcc = bootstrap.gcc;
    glibc = bootstrap.glibc;
    binutils = bootstrap.binutils;
    bash = bootstrap.bash;
    coreutils = bootstrap.coreutils;
    gnumake = bootstrap.gnumake;
    sed = bootstrap.sed;
    grep = bootstrap.grep;
    patch = bootstrap.patch;
    gawk = bootstrap.gawk;
    findutils = bootstrap.findutils;
    diffutils = bootstrap.diffutils;
    tar = bootstrap.tar;
    gzip = bootstrap.gzip;
  };

  # Phase 0: bzip2 built with bootstrap tools (needed to unpack .tar.bz2 sources).
  bzip2Phase0 = import ./bzip2.nix {
    prev = bootstrapPrev;
    inherit buildPlatform hostPlatform;
  };

  prev = bootstrapPrev // {bzip2 = bzip2Phase0;};

  lib = import ../../../lib {
    system = buildPlatform.system;
    bash = prev.bash;
  };

  phases = import ../../phases.nix;

  mkTierStdenv = import ../../tier-stdenv.nix {
    inherit
      lib
      buildPlatform
      hostPlatform
      targetPlatform
      ;
  };

  mkManifestTools = import ../lib/mk-manifest-tools.nix;

  # callPackage: import a file, auto-fill `prev` and platform attrs, pass `this`
  # for intra-tier references, plus any overrides.
  callPackage = path: overrides: let
    fn = import path;
    auto = builtins.intersectAttrs (builtins.functionArgs fn) this;
  in
    fn (
      {
        inherit prev this buildPlatform hostPlatform targetPlatform;
      }
      // auto
      // overrides
    );

  # Phase 4 builds tar 1.14 with bootstrap tar 1.12; Phase 5 uses tar 1.14
  # (which strips setgid directory bits in the sandbox, needed for gzip 1.3.5).
  phase4ToolNames = [
    "tar"
  ];

  phase5ToolNames = [
    "gzip"
    "bash"
    "coreutils"
    "gnumake"
    "sed"
    "grep"
    "gawk"
    "findutils"
    "diffutils"
    "patch"
  ];

  # Recursive attrset for intra-tier dependencies. Phase 1-3 tools can
  # reference each other; manifest-built Phase 4-5 tools are merged below.
  baseThis = {
    inherit
      prev
      buildPlatform
      hostPlatform
      targetPlatform
      ;

    # Phase 1: GCC 3.4.6
    gcc = callPackage ./gcc.nix {};

    # Phase 2: binutils 2.15
    binutils = callPackage ./binutils.nix {};

    # Phase 3: linux headers + glibc
    linuxHeaders = callPackage ./linux-headers.nix {};
    glibc = callPackage ./glibc.nix {};

    # Phase 4 still needs bootstrap tar/gzip to unpack and build the first
    # rebuilt tar/gzip pair. Phase 5 can then use this tier's tar/gzip.
    phase4Stdenv = mkTierStdenv {
      tc = {
        inherit (this) gcc binutils glibc;
        inherit
          (prev)
          bash
          coreutils
          gnumake
          sed
          grep
          gawk
          findutils
          tar
          gzip
          bzip2
          diffutils
          patch
          ;
      };
      staticDefault = true;
    };

    phase5Stdenv = mkTierStdenv {
      tc = {
        inherit (this) gcc binutils glibc tar;
        inherit
          (prev)
          bash
          coreutils
          gnumake
          sed
          grep
          gawk
          findutils
          gzip
          bzip2
          diffutils
          patch
          ;
      };
      staticDefault = true;
    };

    bzip2 = callPackage ./bzip2.nix {
      inherit (this) gcc binutils glibc;
    };

    mkPhase4Tool = import ../lib/mk-autotools-tool.nix {
      inherit
        lib
        phases
        buildPlatform
        hostPlatform
        ;
      tierStdenv = this.phase4Stdenv;
    };

    mkPhase5Tool = import ../lib/mk-autotools-tool.nix {
      inherit
        lib
        phases
        buildPlatform
        hostPlatform
        ;
      tierStdenv = this.phase5Stdenv;
    };

    manifest = import ./manifest.nix {
      inherit buildPlatform hostPlatform;
      inherit (this) gcc binutils glibc;
    };
  };

  phase4Tools = mkManifestTools {
    manifest = baseThis.manifest;
    mkTool = baseThis.mkPhase4Tool;
    names = phase4ToolNames;
  };

  phase5Tools = mkManifestTools {
    manifest = baseThis.manifest;
    mkTool = baseThis.mkPhase5Tool;
    names = phase5ToolNames;
  };

  this = baseThis // phase4Tools // phase5Tools;
in
  import ../lib/finalize-native.nix {
    privateTools = this;
    directory = ./.;
    gccVersion = "3.4.6";
    manifestNames = phase4ToolNames ++ phase5ToolNames;
    extraToolNames = ["bzip2"];
    inherit buildPlatform hostPlatform targetPlatform;
  }
