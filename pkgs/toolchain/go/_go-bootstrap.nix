##! Shared builder for intermediate Go bootstrap stages (Go 1.17+).
##! Underscore prefix = not auto-discovered. Imported by go-1_XX.nix files.
{
  lib,
  mkDerivation,
  fetchurl,
  stdenv,
  buildPackages,
}: {
  pname,
  version,
  srcHash,
  prevGo,
  description,
  platformSupport ? lib.packagePlatform.presets.linuxAndDarwinToolchain,
  smokeTest ?
    lib.qualification.singleCommandProbe {
      primary = {
        input = "A Go program that sorts three strings.";
        operation = "Compile and run the program with the packaged Go toolchain.";
        expected = "The program prints the strings in lexical order.";
        argv = ["@out@/bin/go" "run" "@work@/primary/main.go"];
        files = {
          "main.go" = "package main\n\nimport (\n    \"fmt\"\n    \"sort\"\n)\n\nfunc main() {\n    values := []string{\"gamma\", \"alpha\", \"beta\"}\n    sort.Strings(values)\n    fmt.Println(values)\n}\n";
        };
        stdout = "[alpha beta gamma]\n";
        stderr = "";
        timeoutSeconds = 120;
      };
      badInput = {
        input = "A Go program with a missing expression in a declaration.";
        operation = "Compile the malformed program with the packaged Go toolchain.";
        expected = "The Go parser rejects the source with status 1.";
        argv = ["@out@/bin/go" "run" "@work@/bad-input/invalid.go"];
        files = {
          "invalid.go" = "package main\nfunc main() { value := ; _ = value }\n";
        };
        stdout = "";
        timeoutSeconds = 120;
      };
    },
}: let
  src = fetchurl {
    urls = [
      "https://go.dev/dl/go${version}.src.tar.gz"
    ];
    hash = srcHash;
  };
in
  if stdenv.hostPlatform.isDarwin
  then
    import ./_go-darwin.nix {
      inherit mkDerivation version src stdenv platformSupport pname description;
      nativeGo = buildPackages.${pname};
    }
  else if stdenv.isCross
  then
    import ./_go-linux-cross.nix {
      inherit mkDerivation version src stdenv platformSupport pname description;
      nativeGo = buildPackages.${pname};
    }
  else
    mkDerivation {
      inherit platformSupport pname smokeTest version src;

      buildDeps = [prevGo];
      runtimeDeps = [];
      dontStrip = true; # Go runtime metadata in custom ELF sections

      phases = [
        {
          name = "unpack";
          script = ''
            tar xf $src
            cd go
          '';
        }
        {
          name = "build";
          script = ''
            export GOROOT_BOOTSTRAP=${prevGo}
            export GOROOT_FINAL=$out
            export GOCACHE="''${GOCACHE:-$TMPDIR/go-cache}"
            export CGO_ENABLED=0
            cd src
            bash make.bash
            cd ..
          '';
        }
        {
          name = "install";
          script = ''
            mkdir -p $out/bin $out/src $out/pkg
            cp -a bin/* $out/bin/
            cp -a src/* $out/src/
            cp -a pkg/* $out/pkg/
          '';
        }
      ];

      meta = {
        inherit description;
        homepage = "https://go.dev";
        license = "BSD-3-Clause";
      };
    }
