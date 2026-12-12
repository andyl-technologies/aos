##! xxHash libraries and checksum command-line tools.
{
  mkDerivation,
  fetchurl,
  buildPackages,
  stdenv,
  lib,
}: let
  version = "0.8.4";
  mkMakePackage = import ../build-support/_make-package.nix {
    inherit lib mkDerivation stdenv;
    gnumake = buildPackages.gnumake;
  };
in
  mkMakePackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "xxhash";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "The three-byte message abc.";
        operation = "Hash the message from standard input with XXH64.";
        expected = "The installed checksum command returns the XXH64 test vector.";
        argv = ["@out@/bin/xxhsum" "-H1" "-"];
        stdin = "abc";
        stdout = "44bc2cf5ad770999  stdin\n";
        stderr = "";
      };
      badInput = {
        input = "A line that is not a checksum record.";
        operation = "Ask the installed command to verify that malformed record.";
        expected = "Checksum verification rejects the malformed input.";
        argv = ["@out@/bin/xxhsum" "--check" "-"];
        stdin = "bad\n";
        stdout = "";
        stderr = "stdin: no properly formatted xxHash checksum lines found\n";
      };
    };
    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    src = fetchurl {
      urls = ["https://github.com/Cyan4973/xxHash/archive/refs/tags/v${version}.tar.gz"];
      hash = "0cnd998anlmd8gg6fpx2jmwcwri5d74zgbdkg65d7hz76l4jff2p";
    };
    extraBuildDeps = [buildPackages.python3];
    runtimeDeps = [];

    sourceRoot = "xxHash-${version}";
    postUnpack = ''
      # GNU make directly execs this recipe line; select AOS bash so
      # its time keyword can measure the complete collision tests.
      ${buildPackages.python3}/bin/python3 - <<'PY'
      from pathlib import Path
      path = Path('tests/collisions/Makefile')
      contents = path.read_text()
      assert '@time ' in contents
      path.write_text(contents.replace('@time ', '@${buildPackages.bash}/bin/bash -c \'time "$$@"\' -- '))
      PY
    '';
    # Upstream asks uname on the Linux builder for the link mode.
    makeFlags =
      [
        ''CC="$CC"''
        ''AR="$AR"''
        ''SHELL="$CONFIG_SHELL"''
      ]
      ++ lib.optional stdenv.hostPlatform.isDarwin "UNAME=Darwin";
    buildFlags = lib.optional stdenv.hostPlatform.isDarwin ''PREFIX="$out"'';
    doCheck = true;
    checkTarget = "test";
    checkFlags = [''-j"$NIX_BUILD_CORES"''];
    installFlags = [''PREFIX="$out"''];
    postInstall = ''
      mkdir -p "$out/share/licenses/xxhash"
      cp LICENSE cli/COPYING "$out/share/licenses/xxhash/"
    '';
    meta = {
      description = "xxHash libraries and checksum command-line tools";
      homepage = "https://xxhash.com/";
      license = "BSD-2-Clause AND GPL-2.0-or-later";
    };
  }
