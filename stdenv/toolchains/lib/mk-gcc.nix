# stdenv/toolchains/lib/mk-gcc.nix - shared native GCC builder
#
# Native GCC tiers share the same source staging, in-tree dependency unpack,
# out-of-tree configure, and install scaffolding. Tier files keep the real
# version-specific work: sysroot layout, old-header fixes, specs surgery,
# target library selection, and whether the final compiler uses GCC bootstrap.
{
  prev,
  buildPlatform,
  hostPlatform,
  targetPlatform,
}: spec: let
  optionalString = cond: value:
    if cond
    then value
    else "";

  concat = builtins.concatStringsSep;

  version = spec.version;
  sourceDir = spec.sourceDir or "gcc-${version}";
  name = spec.name or "gcc-${version}";
  bootstrap = spec.bootstrap or false;
  runtimeBinutils = spec.runtimeBinutils or prev.binutils;

  basePathDeps =
    [
      prev.coreutils
      prev.gcc
      prev.binutils
      prev.gnumake
      prev.sed
      prev.grep
      prev.gawk
      prev.findutils
      prev.tar
      prev.gzip
      prev.diffutils
      prev.bash
      prev.patch
    ]
    ++ (
      if prev ? bzip2
      then [prev.bzip2]
      else []
    )
    ++ (
      if prev ? xz
      then [prev.xz]
      else []
    );
  pathDeps = spec.pathDeps or (basePathDeps ++ (spec.extraPathDeps or []));
  path = concat ":" (map (dep: "${dep}/bin") pathDeps);

  autotoolsVars = "AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true";

  inTreeDeps = spec.inTreeDeps or [];
  unpackInTreeDeps = concat "\n" (map (dep: ''
      aos_unpack_archive ${dep.src} ${dep.name}
      chmod -R u+w ${dep.name}
    '')
    inTreeDeps);
  unpackCommands =
    spec.unpackCommands
    or ''
      aos_unpack_archive ${spec.src} ${sourceDir}
    '';

  sourceScriptFilter = spec.sourceScriptFilter or null;
  sourceScriptFilterSetup = optionalString (sourceScriptFilter != null) ''
    source_runtime_inputs="$TMPDIR/gcc-source-runtime-inputs"
    mkdir "$source_runtime_inputs"
    ${sourceScriptFilter}/bin/perl ${../../filter-runtime-scripts.pl} . "$source_runtime_inputs"
  '';
  sourceScriptRoot =
    if sourceScriptFilter == null
    then "."
    else ''"$source_runtime_inputs"'';
  sourceScriptFilterCleanup =
    optionalString (sourceScriptFilter != null)
    "\nrm -r \"$source_runtime_inputs\"";

  freezeAutotoolsDirs = spec.freezeAutotoolsDirs or (["."] ++ (map (dep: dep.name) inTreeDeps));
  freezeAutotoolsDirText = concat " " freezeAutotoolsDirs;
  freezeAutotoolsTimestamps = spec.freezeAutotoolsTimestamps or true;
  freezeAutotoolsScript = optionalString freezeAutotoolsTimestamps ''
    for dir in ${freezeAutotoolsDirText}; do
      find "$dir" -type f \( -name '*.y' -o -name '*.l' -o -name 'Makefile.am' -o -name 'configure.ac' -o -name 'configure.in' -o -name 'acinclude.m4' \) -exec touch {} + 2>/dev/null || true
    done
    sleep 1
    for dir in ${freezeAutotoolsDirText}; do
      find "$dir" -type f \( -name '*.c' -o -name '*.h' \) -exec touch {} + 2>/dev/null || true
    done
    sleep 1
    for dir in ${freezeAutotoolsDirText}; do
      find "$dir" \( -name 'configure' -o -name 'Makefile.in' -o -name 'aclocal.m4' -o -name 'config.h.in' \) -exec touch {} + 2>/dev/null || true
    done
  '';

  configureArgs =
    [
      ''--prefix="$out"''
      "--build=${spec.configureBuild or buildPlatform.config}"
      "--host=${spec.configureHost or hostPlatform.config}"
      "--target=${spec.configureTarget or targetPlatform.config}"
    ]
    ++ (spec.configureFlags or []);
  configureArgsText = concat " \\\n          " configureArgs;

  configureEnv = spec.configureEnv or [];
  configureEnvText = concat " \\\n        " configureEnv;
  configureEnvPrefix = optionalString (configureEnv != []) ''
    ${configureEnvText} \
  '';

  makeFlags = concat " " (spec.makeFlags or []);
  bootstrapTarget =
    if bootstrap
    then "bootstrap"
    else "";
  defaultBuildCommands = ''
    make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES" ${bootstrapTarget} ${makeFlags} ${autotoolsVars}
  '';

  installFlags = concat " " (spec.installFlags or []);
  defaultInstallCommands = ''
    make SHELL="${prev.bash}/bin/bash" install ${installFlags} ${autotoolsVars}
  '';

  aliasCommands = optionalString (spec.createCcAliases or true) ''
    [ -f "$out/bin/gcc" ] && [ ! -f "$out/bin/cc" ] && ln -sf gcc "$out/bin/cc"
    [ -f "$out/bin/g++" ] && [ ! -f "$out/bin/c++" ] && ln -sf g++ "$out/bin/c++"
  '';

  runtimeLibraryLink = optionalString (spec.installRuntimeLibraryLink or false) ''
    # RISC-V drivers search the target lib directory, while native runtime
    # libraries are installed under the compiler prefix's lib directory.
    mkdir -p "$out/${targetPlatform.config}"
    ln -s ../lib "$out/${targetPlatform.config}/lib"
  '';

  finalMessage = spec.finalMessage or "GCC ${version} installed to $out";
in
  builtins.derivation {
    inherit name;
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true MAKEINFO=true
        export PATH="${path}"
        export CONFIG_SHELL="${prev.bash}/bin/bash"
        export SHELL="$CONFIG_SHELL"

        aos_unpack_archive() {
          _archive="$1"
          _dest="$2"
          rm -rf "$TMPDIR/.aos-unpack"
          mkdir -p "$TMPDIR/.aos-unpack"
          case "$_archive" in
            *.tar.gz|*.tgz)   gzip -dc "$_archive" | (cd "$TMPDIR/.aos-unpack" && ${prev.tar}/bin/tar xf -) ;;
            *.tar.bz2|*.tbz2) bzip2 -dc "$_archive" | (cd "$TMPDIR/.aos-unpack" && ${prev.tar}/bin/tar xf -) ;;
            *.tar.xz|*.txz)   xz -dc "$_archive" | (cd "$TMPDIR/.aos-unpack" && ${prev.tar}/bin/tar xf -) ;;
            *) echo "Unsupported archive format: $_archive" >&2; exit 1 ;;
          esac
          mv "$TMPDIR/.aos-unpack"/* "$_dest"
          rmdir "$TMPDIR/.aos-unpack"
        }

        cd "$TMPDIR"
        ${spec.preUnpack or ""}
        ${unpackCommands}
        cd ${sourceDir}
        chmod -R u+w .

        ${unpackInTreeDeps}

        # Upstream helpers can be executed directly by configure or make.
        ${sourceScriptFilterSetup}AOS_RUNTIME_SHELL="$CONFIG_SHELL" \
          "$CONFIG_SHELL" ${../../runtime-scripts.sh} ${sourceScriptRoot}${sourceScriptFilterCleanup}

        ${spec.postUnpack or ""}
        ${freezeAutotoolsScript}

        mkdir -p "$TMPDIR/build"
        cd "$TMPDIR/build"

        ${spec.preConfigure or ""}

        ${configureEnvPrefix}"$CONFIG_SHELL" "$TMPDIR/${sourceDir}/configure" \
          ${configureArgsText}

        ${spec.postConfigure or ""}

        ${spec.buildCommands or defaultBuildCommands}

        ${spec.postBuild or ""}

        ${spec.installCommands or defaultInstallCommands}

        ${aliasCommands}

        ${runtimeLibraryLink}${spec.postInstall or ""}

        # Pin every exported driver, including target-prefixed aliases, to
        # the selected binutils. The final pass supplies this tier's binutils;
        # the construction pass intentionally supplies its predecessor.
        mkdir -p "$out/${targetPlatform.config}/bin"
        for tool in as ld ar nm ranlib strip objcopy objdump; do
          if [ -x "${runtimeBinutils}/bin/$tool" ]; then
            ln -sf "${runtimeBinutils}/bin/$tool" "$out/${targetPlatform.config}/bin/$tool"
          fi
        done

        echo "${finalMessage}"
      ''
    ];
  }
  // {
    passthru =
      (spec.passthru or {})
      // {
        evidenceSources =
          ((spec.passthru or {}).evidenceSources or [])
          ++ [spec.src]
          ++ map (dependency: dependency.src) inTreeDeps;
      };
    meta =
      spec.meta
      or {
        description = "GNU Compiler Collection, version ${version}";
        homepage = "https://gcc.gnu.org/";
        license = "GPL-3.0-or-later";
        build = {
          os = "linux";
        };
        execute = {
          os = "linux";
        };
        target = {
          os = "linux";
        };
      };
  }
