##! fish — User-friendly interactive shell
{
  lib,
  mkCmakePackage,
  fetchurl,
  fetchCargoDeps,
  stdenv,
  buildPackages,
  rust,
  gettext,
  pkg-config,
  python3,
  pcre2,
  ncurses,
  coreutils,
  grep,
  sed,
  gawk,
  procps-ng,
  getent,
}: let
  version = "4.9.2";
  mkCargoBuildLinker = import ../build-support/_builders/_cargo-build-linker.nix;

  isLinux = stdenv.hostPlatform.isLinux;
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  isLinuxCross = stdenv.isCross && stdenv.hostPlatform.isLinux;
  rustForBuild =
    if stdenv.isCross
    then rust.passthru.buildTool
    else rust;
  crossRustCmakeFlags = lib.optionals stdenv.isCross [
    "-DRust_COMPILER=${rustForBuild}/bin/rustc"
    "-DRust_CARGO=${rustForBuild}/bin/cargo"
    "-DRust_CARGO_TARGET=${stdenv.hostPlatform.config}"
  ];

  src = fetchurl {
    urls = ["https://github.com/fish-shell/fish-shell/releases/download/${version}/fish-${version}.tar.xz"];
    hash = "sha256-JrlXac4XqJYrIguj8gdxEX2/6cssO6b07ROeDL/fArE=";
  };
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = "sha256-BHPHlOJ4y0YcwAJT7ZPp9KCFpS4ts6WlkHpUcnxZqEg=";
  };
in
  mkCmakePackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "fish";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A Fish program splitting a colon-delimited string.";
        operation = "Evaluate the program and select the second field.";
        expected = "Fish prints the selected field.";
        argv = ["@out@/bin/fish" "-c" "string split : alpha:beta:gamma | string match beta"];
        stdout = "beta\n";
        stderr = "";
      };
      badInput = {
        input = "A Fish program with an unterminated command substitution.";
        operation = "Parse the malformed Fish program without executing it.";
        expected = "Fish rejects the syntax error with status 127.";
        argv = ["@out@/bin/fish" "-n" "-c" "echo (string upper broken"];
        exitCode = 127;
        stdout = "";
      };
    };

    # Fish removes deprecated interfaces within a major release series.
    # https://fishshell.com/docs/current/relnotes.html
    version = "=${version}";
    inherit src;

    buildDeps =
      [
        (
          if isDarwinCross
          then rustForBuild
          else rust
        )
        gettext
        pkg-config
        python3
      ]
      ++ lib.optionals isLinuxCross [rustForBuild];
    runtimeDeps =
      [
        pcre2
        ncurses
        coreutils
        grep
        sed
        gawk
        gettext
        getent
      ]
      ++ lib.optionals isLinux [procps-ng];
    propagatedDeps = [];
    disallowedReferences = [cargoDeps] ++ lib.optionals (!isDarwinCross) [rust];

    cmakeGenerator = "Ninja";
    cmakeConfigureFlags =
      [''-DCMAKE_INSTALL_DOCDIR="$out/share/doc/fish"'']
      ++ crossRustCmakeFlags;

    postPatch = ''
      sed -i "s|/usr/bin/e|${coreutils}/bin/e|" src/highlight/highlight.rs
      sed -i "s|/usr/bin|${coreutils}/bin|" tests/checks/vars_as_commands.fish
      ${lib.optionalString isLinux ''
        sed -i "s|ps -o|${procps-ng}/bin/ps -o|" tests/checks/jobs.fish
      ''}

      sed -i "s|command grep|command ${grep}/bin/grep|g" share/functions/grep.fish
      for file in share/functions/*.fish share/completions/*.fish; do
        sed -i \
          -e "s|/usr/bin/getent|${getent}/bin/getent|g" \
          -e "s|command awk|command ${gawk}/bin/awk|g" \
          -e "s|[^/]awk |${gawk}/bin/awk |g" \
          "$file"
      done

      sed -i "1s|^#!.*|#!$CONFIG_SHELL|" build_tools/git_version_gen.sh
      sed -i "1s|^#!.*|#!${python3}/bin/python3|" tests/test_driver.py

      # Installed binaries cannot reuse a sandbox source or build tree.
      # Keep runtime detection outside the installed layout without
      # changing the paths used by Cargo's compile-time asset embedding.
      sed -i \
        's|env!("FISH_RESOLVED_BUILD_DIR")|concat!(env!("PREFIX"), "/share/fish/.build-tree")|' \
        src/common.rs
      sed -i \
        -e '/^use fish_build_helper::workspace_root;$/d' \
        -e 's|let workspace_root = workspace_root();|let packaged_source_root = Path::new(PREFIX).join("share/fish/.source-tree");\n        let workspace_root = packaged_source_root.as_path();|' \
        src/env/config_paths.rs
    '';

    preConfigure =
      ''
        export CARGO_HOME="$TMPDIR/cargo"
        export CARGO_INCREMENTAL=0
        mkdir -p "$CARGO_HOME" .cargo
        cat > .cargo/config.toml <<EOF
        [source.crates-io]
        replace-with = "vendored-sources"

        [source."git+https://github.com/fish-shell/rust-pcre2?tag=0.2.9-utf32"]
        git = "https://github.com/fish-shell/rust-pcre2"
        tag = "0.2.9-utf32"
        replace-with = "vendored-sources"

        [source."git+https://github.com/danielrainer/fluent-rs?rev=cf712bced280b217b6307edabc2089b3e57204ab"]
        git = "https://github.com/danielrainer/fluent-rs"
        rev = "cf712bced280b217b6307edabc2089b3e57204ab"
        replace-with = "vendored-sources"

        [source."git+https://codeberg.org/danielrainer/fluent-ftl-tools?rev=5917664c8f2e4928ef1e480ff5c13bbe1e226066"]
        git = "https://codeberg.org/danielrainer/fluent-ftl-tools"
        rev = "5917664c8f2e4928ef1e480ff5c13bbe1e226066"
        replace-with = "vendored-sources"

        [source.vendored-sources]
        directory = "${cargoDeps}"

        [net]
        offline = true
        EOF
      ''
      + lib.optionalString stdenv.isCross (mkCargoBuildLinker {inherit lib stdenv buildPackages;});

    postInstall = ''
      cat >> "$out/etc/fish/config.fish" <<'EOF'
      if test -f /etc/fish/config.fish; and test /etc/fish/config.fish != (status filename)
          source /etc/fish/config.fish
      end
      EOF
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-fish";
        tool = self;
        command = "fish --version && fish -c 'test (math 2 + 2) -eq 4'";
      };
    };

    meta = {
      description = "Smart and user-friendly command-line shell";
      homepage = "https://fishshell.com/";
      license = "GPL-2.0-only";
      mainProgram = "fish";
    };
  }
