##! lib/derivations/phases.nix — Default build phases and phase manipulation helpers.
let
  # ---------------------------------------------------------------------------
  # Default phase definitions
  # ---------------------------------------------------------------------------
  defaultUnpackPhase = {
    name = "unpack";
    script = ''
      if [ -z "$src" ]; then
        echo ">>> No source to unpack (src is empty)"
      # Unpack source archive
      elif [ -d "$src" ]; then
        cp -r "$src" source
        chmod -R u+w source
      elif [ -f "$src" ]; then
        case "$src" in
          *.tar.gz|*.tgz)   tar xzf "$src" ;;
          *.tar.bz2|*.tbz2) tar xjf "$src" ;;
          *.tar.xz|*.txz)   tar xJf "$src" ;;
          *.tar.zst)         tar --zstd -xf "$src" ;;
          *.tar)             tar xf "$src" ;;
          *.zip)             unzip "$src" ;;
          *)                 echo "Unknown archive format: $src"; exit 1 ;;
        esac
      else
        echo "Source not found: $src"
        exit 1
      fi

      # Enter the source directory (handle single top-level directory)
      if [ -n "$src" ]; then
        if [ -d source ]; then
          cd source
        else
          ndirs=$(ls -d */ 2>/dev/null | wc -l)
          if [ "$ndirs" -eq 1 ]; then
            cd "$(ls -d */)"
          fi
        fi
      fi
    '';
  };

  defaultConfigurePhase = {
    name = "configure";
    script = ''
      # Configure: run ./configure if it exists
      if [ -x configure ]; then
        ./configure --prefix="$out" $configureFlags
      elif [ -f CMakeLists.txt ]; then
        cmake -B build -DCMAKE_INSTALL_PREFIX="$out" $cmakeFlags
      elif [ -f meson.build ]; then
        meson setup build --prefix="$out" $mesonFlags
      fi
    '';
  };

  defaultBuildPhase = {
    name = "build";
    script = ''
      # Build
      if [ -d build ] && [ -f build/build.ninja ]; then
        ninja -C build -j$NIX_BUILD_CORES
      elif [ -d build ]; then
        cmake --build build -j$NIX_BUILD_CORES
      elif [ -f Makefile ] || [ -f makefile ] || [ -f GNUmakefile ]; then
        make -j$NIX_BUILD_CORES $makeFlags
      fi
    '';
  };

  defaultInstallPhase = {
    name = "install";
    script = ''
      # Install
      if [ -d build ] && [ -f build/build.ninja ]; then
        DESTDIR="" ninja -C build install
      elif [ -d build ]; then
        cmake --install build
      elif [ -f Makefile ] || [ -f makefile ] || [ -f GNUmakefile ]; then
        make install DESTDIR="" $installFlags
      fi
    '';
  };

  # Default fixup phase: strip and shrink-rpath. Runs after install in
  # every derivation. Defined here as the single source of truth;
  # stdenv/phases.nix re-exports these phases for Cargo/Go/Bazel/autotools
  # phase templates so multi-output stripping and cross-target validation
  # cannot drift.
  #
  # Key for closure hygiene: `strip --strip-unneeded` on .so files removes
  # DWARF .debug_line tables that embed gcc's include-dir store path, and
  # `strip -s` on executables does the same. Without this, every compiled
  # object drags ~230 MB of gcc into its runtime closure.
  #
  # Deliberately no `patchShebangs`: packages handle their own shebangs
  # during their build phase, and a generic post-install rewriter here
  # would turn harmless `#!/usr/bin/env ...` references into live
  # `/nix/store/<hash>-python3/bin/python3` paths, pulling python/perl/etc.
  # into closures that never needed them.
  fixupPhaseWith = {
    stripCommand,
    matchMachoHeaderWithCase ? false,
  }: let
    machoHeaderCheck = builtins.concatStringsSep "\n      " (
      if matchMachoHeaderWithCase
      then [
        "case \"$header\" in"
        "  *\"$expected_cpu\"*) ;;"
        "  *)"
        "    echo \"Mach-O architecture mismatch in $f: expected $expected_cpu\" >&2"
        "    echo \"$header\" >&2"
        "    exit 1"
        "    ;;"
        "esac"
      ]
      else [
        "if ! echo \"$header\" | grep -q \"$expected_cpu\"; then"
        "  echo \"Mach-O architecture mismatch in $f: expected $expected_cpu\" >&2"
        "  echo \"$header\" >&2"
        "  exit 1"
        "fi"
      ]
    );
  in {
    name = "fixup";
    _aosStandardFixup = true;
    script = ''
      object_format="''${AOS_OBJECT_FORMAT:-elf}"

      if [ -z "''${dontStrip:-}" ]; then
        echo "stripping..."
        archive_strip_flags=-S
        case "$(${stripCommand} --help 2>&1 || true)" in
          *--enable-deterministic-archives*) archive_strip_flags='-D -S' ;;
        esac
        for o in ''${AOS_OUTPUT_NAMES:-out}; do
          eval "p=\"\''${$o:-}\""
          [ -d "$p" ] || continue
          find "$p" -type f \( -name '*.so*' -o -name '*.dylib' -o -name '*.dylib.*' \) \
            -exec chmod u+w {} \; -exec ${stripCommand} --strip-unneeded {} \; 2>/dev/null || true
          # Use deterministic headers where strip supports them; older bootstrap
          # tools still need their original archive-strip operation.
          find "$p" -type f -name '*.a' \
            -exec chmod u+w {} \; -exec ${stripCommand} $archive_strip_flags {} \; 2>/dev/null || true
          for d in bin sbin libexec; do
            if [ -d "$p/$d" ]; then
              find "$p/$d" -type f \
                -exec chmod u+w {} \; -exec ${stripCommand} -s {} \; 2>/dev/null || true
            fi
          done
        done
      fi

      if [ "$object_format" = elf ] && [ -z "''${dontPatchELF:-}" ] && command -v patchelf >/dev/null 2>&1; then
        echo "shrinking ELF RPATHs..."
        for o in ''${AOS_OUTPUT_NAMES:-out}; do
          eval "p=\"\''${$o:-}\""
          [ -d "$p" ] || continue
          find "$p" -type f \( -name '*.so*' -o -perm -u+x \) | while read f; do
            patchelf --shrink-rpath "$f" 2>/dev/null || true
          done
        done
      fi

      # Cross builds cannot execute their Darwin outputs. Validate every
      # Mach-O candidate structurally and fail if it has the wrong CPU type.
      if [ "$object_format" = macho ] && [ -z "''${dontValidateMachO:-}" ]; then
        echo "validating Mach-O outputs for ''${AOS_TARGET_PLATFORM:-Darwin}..."
        case "''${AOS_TARGET_ARCH:-}" in
          x86_64) expected_cpu=X86_64 ;;
          arm64) expected_cpu=ARM64 ;;
          *)
            echo "unknown Darwin target architecture: ''${AOS_TARGET_ARCH:-unset}" >&2
            exit 1
            ;;
        esac

        for o in ''${AOS_OUTPUT_NAMES:-out}; do
          eval "p=\"\''${$o:-}\""
          [ -d "$p" ] || continue
          find "$p" -type f \( -name '*.dylib' -o -name '*.dylib.*' -o -name '*.so' -o -perm -u+x \) | while read f; do
            if ! header=$(objdump --macho --private-header "$f" 2>/dev/null); then
              # Scripts and data files may be executable, but an ELF image in
              # a Darwin output is always a host/target splice failure. Do not
              # silently stamp a Linux executable or shared library as Darwin.
              magic=$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n')
              if [ "$magic" = 7f454c46 ]; then
                echo "ELF artifact in Darwin output: $f" >&2
                exit 1
              fi
              continue
            fi
            ${machoHeaderCheck}
          done
        done
      fi
    '';
  };

  fixupPhaseFor = stripCommand: fixupPhaseWith {inherit stripCommand;};

  fixupPhase = fixupPhaseFor "strip";

  # A native binutils only recognizes its own object targets. Cross packages
  # without a custom fixup must use the selected target strip so debug sections
  # cannot retain the compiler in otherwise small runtime closures.
  crossElfFixupPhase = fixupPhaseFor "\"$STRIP\"";

  # Preserve the native phase bytes while avoiding grep -q's intentional
  # early pipe close for large Mach-O archives in Darwin cross builds.
  darwinCrossFixupPhase = fixupPhaseWith {
    stripCommand = "strip";
    matchMachoHeaderWithCase = true;
  };

  # Scrub phase: rewrite build-time /nix/store/<hash>- references inside
  # the output so the Nix reference scanner doesn't pull build-only
  # toolchain paths into the runtime closure. Runs after fixup for every
  # derivation; appended unconditionally so cargo/go/bazel phase
  # templates (which bundle their own fixup) also get scrubbed.
  #
  # Preserves references to declared outputs, runtimeDeps, propagatedDeps,
  # and per-package `nukeRefsKeep`. Set `dontNukeRefs = true` on the
  # caller to skip (e.g. for nuke-references itself).
  scrubPhase = {
    name = "scrub";
    script = ''
      if [ -n "''${dontNukeRefs:-}" ]; then
        echo "scrub: skipped (dontNukeRefs set)"
      elif ! command -v nuke-refs >/dev/null 2>&1; then
        echo "scrub: nuke-refs not on PATH, skipping" >&2
      else
        echo "scrubbing build-time refs..."

        # Build the -e keep list: every declared output, every runtime /
        # propagated dep, plus the per-package extension `nukeRefsKeep`.
        # The env vars are nixpkgs-style ($buildInputs = runtimeDeps,
        # $propagatedBuildInputs = propagatedDeps).
        keep_args=""
        append_keep_paths() {
          for p in "$@"; do
            [ -n "$p" ] && keep_args="$keep_args -e $p"
          done
        }

        for o in ''${AOS_OUTPUT_NAMES:-out}; do
          eval "p=\"\''${$o:-}\""
          append_keep_paths "$p"
        done

        # Structured attrs expose dependency lists as arrays. An ordinary
        # scalar expansion reads only element zero, which would silently scrub
        # every later intentional runtime reference from scripts and binaries.
        if declare -p buildInputs 2>/dev/null | grep -q 'declare -a'; then
          append_keep_paths "''${buildInputs[@]}"
        else
          append_keep_paths ''${buildInputs:-}
        fi
        if declare -p propagatedBuildInputs 2>/dev/null | grep -q 'declare -a'; then
          append_keep_paths "''${propagatedBuildInputs[@]}"
        else
          append_keep_paths ''${propagatedBuildInputs:-}
        fi
        if declare -p nukeRefsKeep 2>/dev/null | grep -q 'declare -a'; then
          append_keep_paths "''${nukeRefsKeep[@]}"
        else
          append_keep_paths ''${nukeRefsKeep:-}
        fi

        # Default target set: every executable, library, and
        # pkgconfig/.la/Makefile/sysconfig file. These are the locations
        # compilers, Autotools, and Python embed build-tool paths into. Python's
        # __pycache__ is included because import compiles _sysconfigdata
        # to .pyc at install time, baking the build-time toolchain refs
        # into a binary blob that the .py-only pattern would miss.
        for o in ''${AOS_OUTPUT_NAMES:-out}; do
          eval "p=\"\''${$o:-}\""
          [ -d "$p" ] || continue
          find "$p" \( \
               -path "*/bin/*" -o -path "*/sbin/*" -o -path "*/libexec/*" \
            -o -name "*.so" -o -name "*.so.*" \
            -o -name "*.dylib" -o -name "*.dylib.*" \
            -o -name "*.a" -o -name "*.rlib" \
            -o -name "*.pc"  -o -name "*.la" \
            -o -name "Makefile" \
            -o -name "_sysconfigdata*.py"  -o -name "_sysconfigdata*.pyc" \
            -o -name "_sysconfig_vars*.json" \
            \) -type f -print0 \
          | xargs -0 -r nuke-refs $keep_args
        done
      fi
    '';
  };

  # Record the platform of the produced artifacts independently from the Nix
  # scheduler system. APR and cache publication consume this marker rather
  # than mistaking a Linux-hosted cross build for a Linux package. Ordinary
  # package outputs are directories. File and symlink outputs are helper
  # artifacts with no directory in which the nix-support contract can live.
  targetPlatformMetadataPhase = outputSystem: {
    name = "target-platform-metadata";
    script = ''
      for o in ''${AOS_OUTPUT_NAMES:-out}; do
        eval "p=\"\''${$o:-}\""
        [ -n "$p" ] || continue
        if [ -d "$p" ] && [ ! -L "$p" ]; then
          mkdir -p "$p/nix-support"
          printf '%s\n' '${outputSystem}' > "$p/nix-support/aos-target-platform"
        else
          echo "target-platform-metadata: $o is not a directory output; marker omitted" >&2
        fi
      done
    '';
  };

  defaultPhases = [
    defaultUnpackPhase
    defaultConfigurePhase
    defaultBuildPhase
    defaultInstallPhase
  ];

  # ---------------------------------------------------------------------------
  # Phase manipulation helpers
  # ---------------------------------------------------------------------------

  ## Replace a phase by name. Throws if the phase is not found.
  ## # Type
  ## `[phase] -> string -> phase -> [phase]`
  replacePhase = phases: name: newPhase: let
    found = builtins.any (p: p.name == name) phases;
  in
    if !found
    then throw "replacePhase: phase '${name}' not found in phases list"
    else
      builtins.map (p:
        if p.name == name
        then newPhase
        else p)
      phases;

  ## Insert a new phase after the named phase.
  ## # Type
  ## `[phase] -> string -> phase -> [phase]`
  addPhaseAfter = phases: afterName: newPhase: let
    found = builtins.any (p: p.name == afterName) phases;
  in
    if !found
    then throw "addPhaseAfter: phase '${afterName}' not found in phases list"
    else
      builtins.concatLists (
        builtins.map (
          p:
            if p.name == afterName
            then [
              p
              newPhase
            ]
            else [p]
        )
        phases
      );

  ## Insert a new phase before the named phase.
  ## # Type
  ## `[phase] -> string -> phase -> [phase]`
  addPhaseBefore = phases: beforeName: newPhase: let
    found = builtins.any (p: p.name == beforeName) phases;
  in
    if !found
    then throw "addPhaseBefore: phase '${beforeName}' not found in phases list"
    else
      builtins.concatLists (
        builtins.map (
          p:
            if p.name == beforeName
            then [
              newPhase
              p
            ]
            else [p]
        )
        phases
      );

  ## Remove a phase by name.
  ## # Type
  ## `[phase] -> string -> [phase]`
  removePhase = phases: name: builtins.filter (p: p.name != name) phases;

  # ---------------------------------------------------------------------------
  # Internal: generate the build script from a list of phases
  # ---------------------------------------------------------------------------
  phasesToScript = phases: shell: useStructuredAttrs: let
    phaseScripts =
      builtins.map (phase: ''
        echo ">>> Phase: ${phase.name}"
        ${phase.script}
        echo "<<< Phase: ${phase.name} complete"
      '')
      phases;
    structuredAttrsPreSource =
      if useStructuredAttrs
      then
        "\n"
        + builtins.concatStringsSep "\n" [
          "  # Nix writes scalar attrs as plain `declare` statements. Mark those"
          "  # assignments for export while sourcing the file so compiler and build"
          "  # subprocesses receive the same environment as an unstructured build."
          "  case \"$-\" in"
          "    *a*) __attrs_allexport_was_set=1 ;;"
          "    *) __attrs_allexport_was_set=0; set -a ;;"
          "  esac"
        ]
      else "";
    structuredAttrsPostSource =
      if useStructuredAttrs
      then
        builtins.concatStringsSep "\n" [
          "  if [ \"$__attrs_allexport_was_set\" = 0 ]; then"
          "    set +a"
          "  fi"
          "  unset __attrs_allexport_was_set"
          ""
        ]
      else "";
  in ''
    #!${shell}
    set -eu
    set -o pipefail 2>/dev/null || true

    # Restore env-var attrs when running with __structuredAttrs = true.
    # Idempotent: when NIX_ATTRS_SH_FILE isn't set (the default), this
    # is a no-op.
    #
    # Under __structuredAttrs Nix exposes `outputs` as a bash associative
    # array (declare -A outputs=([out]=/nix/store/… [dev]=/nix/store/…))
    # but does NOT set each output name as a scalar. Re-declare them so
    # phase scripts that reference $out / $dev / etc. keep working.
    if [ -n "''${NIX_ATTRS_SH_FILE:-}" ]; then${structuredAttrsPreSource}
      . "$NIX_ATTRS_SH_FILE"
    ${structuredAttrsPostSource}  if declare -p outputs 2>/dev/null | grep -q 'declare -A'; then
        AOS_OUTPUT_NAMES="''${!outputs[*]}"
        for __o in "''${!outputs[@]}"; do
          declare -g "$__o=''${outputs[$__o]}"
        done
        unset __o
      else
        AOS_OUTPUT_NAMES="''${outputs:-out}"
      fi
    else
      AOS_OUTPUT_NAMES="''${outputs:-out}"
    fi
    export AOS_OUTPUT_NAMES

    # Source the stdenv setup if available
    if [ -n "''${stdenv:-}" ] && [ -f "$stdenv/setup.sh" ]; then
      source "$stdenv/setup.sh"
    fi

    ${builtins.concatStringsSep "\n" phaseScripts}
  '';
in {
  inherit
    defaultUnpackPhase
    defaultConfigurePhase
    defaultBuildPhase
    defaultInstallPhase
    fixupPhaseWith
    fixupPhaseFor
    fixupPhase
    crossElfFixupPhase
    darwinCrossFixupPhase
    scrubPhase
    targetPlatformMetadataPhase
    defaultPhases
    replacePhase
    addPhaseAfter
    addPhaseBefore
    removePhase
    phasesToScript
    ;
  phases = {
    inherit
      defaultUnpackPhase
      defaultConfigurePhase
      defaultBuildPhase
      defaultInstallPhase
      fixupPhaseFor
      fixupPhase
      crossElfFixupPhase
      darwinCrossFixupPhase
      ;
  };
}
