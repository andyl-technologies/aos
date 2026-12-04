##! git-lfs — Git extension for large files
{
  lib,
  mkGoPackage,
  fetchGoModules,
  fetchurl,
  bash,
  git,
}: let
  version = "3.8.0";
  src = fetchurl {
    urls = ["https://github.com/git-lfs/git-lfs/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-oS7PwX6+4ALR9qzKeUQgKdQcv15bS6ngIkntlt4gMA8=";
  };
  goModules = fetchGoModules {
    inherit src;
    hash = "sha256-e/oSsIW+Qi67mpl6f22TjPxDpwqZ894w7hgtstarwdk=";
  };
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "git-lfs";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A fixed 17-byte object to encode as a Git LFS pointer.";
        operation = "Generate the pointer with git-lfs pointer --file.";
        expected = "Git LFS emits the exact canonical pointer document.";
        argv = ["@out@/bin/git-lfs" "pointer" "--file=object.bin"];
        files = {
          "object.bin" = "AOS large object\n";
        };
        stdout = "version https://git-lfs.github.com/spec/v1\noid sha256:87adda3b1671602f7e758e5ed8c1dfa5f1dffe89e9bcfbd7540b6c4ffb6d94a4\nsize 17\n";
        stderr = "Git LFS pointer for object.bin\n\n";
      };
      badInput = {
        input = "A pointer document with a nonnumeric size.";
        operation = "Validate the malformed document in strict pointer-check mode.";
        expected = "Git LFS rejects the malformed pointer with status 1.";
        argv = ["@out@/bin/git-lfs" "pointer" "--check" "--strict" "--file=invalid.pointer"];
        files = {
          "invalid.pointer" = "version https://git-lfs.github.com/spec/v1\noid sha256:87adda3b1671602f7e758e5ed8c1dfa5f1dffe89e9bcfbd7540b6c4ffb6d94a4\nsize seventeen\n";
        };
        stdout = "";
      };
    };

    inherit version src goModules;
    goPackage = ".";
    goOutput = "git-lfs";
    ldflags = "-s -w -X github.com/git-lfs/git-lfs/v3/config.Vendor=${version}";
    doCheck = false;
    runtimeDeps = [bash git];
    postInstall = ''
      # LFS invokes Git for repository configuration and filter operations.
      mkdir -p "$out/libexec"
      mv "$out/bin/git-lfs" "$out/libexec/git-lfs"
      cat > "$out/bin/git-lfs" <<EOF
      #!${bash}/bin/bash
      export PATH="${git}/bin\''${PATH:+:}\$PATH"
      exec "$out/libexec/git-lfs" "\$@"
      EOF
      chmod +x "$out/bin/git-lfs"
    '';

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-git-lfs";
        tool = self;
        command = "git-lfs version";
      };
    };
    meta = {
      description = "Git extension for versioning large files";
      homepage = "https://git-lfs.com/";
      license = "MIT";
      mainProgram = "git-lfs";
    };
  }
