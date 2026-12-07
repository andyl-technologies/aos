##! pv — Pipeline progress monitor
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "1.11.0";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "pv";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A fixed byte stream and a disabled progress display.";
        operation = "Copy the stream through pv's data path.";
        expected = "pv preserves every input byte on standard output.";
        argv = ["@out@/bin/pv" "--quiet"];
        stdin = "answer=42\n";
        stdout = "answer=42\n";
        stderr = "";
      };
      badInput = {
        input = "A numeric rate limit containing non-numeric text.";
        operation = "Parse the invalid rate-limit argument.";
        expected = "pv rejects the malformed numeric value with a non-success status.";
        argv = ["@out@/bin/pv" "--rate-limit" "not-a-number"];
        exitCode = 64;
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = ["https://www.ivarch.com/programs/sources/pv-${version}.tar.gz"];
      hash = "sha256-/ALJ/CuCsgqSzI2Y+ES+Y/IqvZh1Go5KvIdeHYA2Yus=";
    };

    buildDeps = [gnumake];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf "$src"
          cd pv-${version}
        '';
      }
      {
        name = "configure";
        script = ''./configure $configureFlags --prefix="$out"'';
      }
      {
        name = "build";
        script = ''make -j"$NIX_BUILD_CORES"'';
      }
      {
        name = "install";
        script = ''make install'';
      }
    ];

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-pv";
        tool = self;
        command = "printf test | pv -q >/dev/null";
      };
    };

    meta = {
      description = "Monitors the progress of data through a pipeline";
      homepage = "https://www.ivarch.com/programs/pv.shtml";
      license = "GPL-3.0-or-later";
      mainProgram = "pv";
    };
  }
