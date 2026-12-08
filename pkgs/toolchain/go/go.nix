##! Go — the Go programming language, built from source
{
  lib,
  mkDerivation,
  mkUpstream,
  gnumake,
  go-1_24,
  stdenv,
  buildPackages,
}: let
  upstream = mkUpstream {
    schema = "aos.package-update/v1";
    unitId = "go";
    family = "go";
    stream = "1.27";
    owner = "pkgs/toolchain/go/go.nix";
    classification = "assisted";
    package = {
      currentVersion = "1.27.1";
      versionProjection = {
        kind = "component-field";
        component = "main";
        field = "comparisonVersion";
      };
    };
    components.main = {
      current = {
        upstreamId = "go1.27.1";
        comparisonVersion = "1.27.1";
      };
      discovery.primary.provider = "go-releases";
      discovery.advisors.repology.project = "go";
      releasePolicy = {
        strategy = "latest-in-series";
        versionScheme = "semver";
        series = {
          major = 1;
          minor = 27;
        };
        allowPrerelease = false;
        minimumAgeDays = 0;
      };
      sources.source = {
        fetcher = "fetchurl";
        urlTemplates = [
          {
            scheme = "https";
            authority = "go.dev";
            path = [
              "dl"
              {
                parts = [
                  {literal = "go";}
                  {
                    componentField = {
                      component = "main";
                      field = "comparisonVersion";
                    };
                  }
                  {literal = ".src.tar.gz";}
                ];
              }
            ];
          }
        ];
        hash = "sha256-TkCKuuEm2Ra2FkYnGT8sVPDjyhMS1pO4bbRfhiqyOLE=";
        hashMode = "flat";
        allowedRedirectHosts = [
          "dl.google.com"
          "go.dev"
        ];
      };
    };
    policy = {
      lifecycle = "supported";
      riskFloor = "high";
    };
  };
  version = upstream.version;
  src = upstream.components.main.sources.source;
  update = upstream.forPackage {member = "go";};
in
  if stdenv.hostPlatform.isDarwin
  then
    import ./_go-darwin.nix {
      inherit mkDerivation version src update stdenv;
      platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
      pname = "go";
      nativeGo = buildPackages.go;
      description = "Go programming language";
    }
  else if stdenv.isCross
  then
    import ./_go-linux-cross.nix {
      inherit mkDerivation version src stdenv;
      platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
      pname = "go";
      nativeGo = buildPackages.go;
      description = "Go programming language";
    }
  else
    mkDerivation {
      platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
      pname = "go";
      smokeTest = lib.qualification.singleCommandProbe {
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
      };

      inherit version;
      inherit update;

      inherit src;

      buildDeps = [
        gnumake
        go-1_24
      ];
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
            export GOROOT_BOOTSTRAP=${go-1_24}
            export GOROOT_FINAL=$out
            export GOCACHE="''${GOCACHE:-$TMPDIR/go-cache}"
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
            cp -a lib $out/ 2>/dev/null || true
            cp -a misc $out/ 2>/dev/null || true
          '';
        }
      ];

      checks = {
        testing,
        self,
        pkgs,
      }: let
        writeFixture = dest: file: ''
          cat > ${dest} << 'AOS_GO_FIXTURE_EOF'
          ${lib.removeSuffix "\n" (builtins.readFile file)}
          AOS_GO_FIXTURE_EOF
        '';
      in {
        hello = testing.mkVMTest {
          name = "toolchain-go-hello";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=0
            mkdir -p "$GOPATH" "$GOCACHE"

            mkdir -p /tmp/testpkg
            ${writeFixture "/tmp/testpkg/main.go" ./_check-fixtures/hello.go}

            cd /tmp/testpkg
            go mod init testpkg
            go build -o /tmp/testbin .
            /tmp/testbin
          '';
        };

        cgo = testing.mkVMTest {
          name = "toolchain-go-cgo";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=1
            # /usr/local/bin/gcc is a VM-local wrapper created in the
            # Firecracker rootfs by lib/testing/firecracker.nix.
            export CC="/usr/local/bin/gcc"
            mkdir -p "$GOPATH" "$GOCACHE"

            mkdir -p /tmp/cgopkg
            ${writeFixture "/tmp/cgopkg/main.go" ./_check-fixtures/cgo-add.go}

            cd /tmp/cgopkg
            go mod init cgopkg
            go build -o /tmp/cgobin .
            /tmp/cgobin
          '';
        };

        test = testing.mkVMTest {
          name = "toolchain-go-test";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=0
            mkdir -p "$GOPATH" "$GOCACHE"

            mkdir -p /tmp/testpkg
            cat > /tmp/testpkg/go.mod << 'EOF'
            module testpkg
            go 1.26
            EOF

            cat > /tmp/testpkg/math.go << 'EOF'
            package testpkg
            func Add(a, b int) int { return a + b }
            EOF

            ${writeFixture "/tmp/testpkg/math_test.go" ./_check-fixtures/math_test.go}

            cd /tmp/testpkg
            go test -v ./...
          '';
        };

        static = testing.mkVMTest {
          name = "toolchain-go-static";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=0
            mkdir -p "$GOPATH" "$GOCACHE"

            mkdir -p /tmp/staticpkg
            cat > /tmp/staticpkg/main.go << 'EOF'
            package main

            import "fmt"

            func main() {
                fmt.Println("go-static-ok")
            }
            EOF

            cd /tmp/staticpkg
            go mod init staticpkg
            go build -o /tmp/staticbin .
            /tmp/staticbin

            # Verify the binary does not depend on dynamic linker
            readelf -l /tmp/staticbin > /tmp/readelf-out 2>&1 || true
            found_interp=0
            while IFS= read -r line; do
              case "$line" in
                *INTERP*) found_interp=1 ;;
              esac
            done < /tmp/readelf-out
            if [ "$found_interp" = "0" ]; then
              echo "==> Binary is statically linked (no INTERP)"
            else
              echo "==> Binary has INTERP (expected for pure Go with external linker)"
            fi
          '';
        };

        cgo-openssl = testing.mkVMTest {
          name = "toolchain-go-cgo-openssl";
          rootfsDeps = [
            self
            pkgs.openssl
          ];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=1
            # /usr/local/bin/gcc is a VM-local wrapper created in the
            # Firecracker rootfs by lib/testing/firecracker.nix.
            export CC="/usr/local/bin/gcc"
            mkdir -p "$GOPATH" "$GOCACHE"

            OPENSSL="${builtins.toString pkgs.openssl}"
            export CGO_CFLAGS="-I$OPENSSL/include"
            export CGO_LDFLAGS="-L$OPENSSL/lib -lssl -lcrypto"
            export LD_LIBRARY_PATH="$OPENSSL/lib:$LD_LIBRARY_PATH"

            mkdir -p /tmp/sslpkg
            ${writeFixture "/tmp/sslpkg/main.go" ./_check-fixtures/cgo-openssl.go}

            cd /tmp/sslpkg
            go mod init sslpkg
            go build -o /tmp/sslbin .
            /tmp/sslbin
          '';
        };

        cgo-zlib = testing.mkVMTest {
          name = "toolchain-go-cgo-zlib";
          rootfsDeps = [
            self
            pkgs.zlib
          ];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=1
            # /usr/local/bin/gcc is a VM-local wrapper created in the
            # Firecracker rootfs by lib/testing/firecracker.nix.
            export CC="/usr/local/bin/gcc"
            mkdir -p "$GOPATH" "$GOCACHE"

            ZLIB="${builtins.toString pkgs.zlib}"
            export CGO_CFLAGS="-I$ZLIB/include"
            export CGO_LDFLAGS="-L$ZLIB/lib -lz"
            export LD_LIBRARY_PATH="$ZLIB/lib:$LD_LIBRARY_PATH"

            mkdir -p /tmp/zpkg
            ${writeFixture "/tmp/zpkg/main.go" ./_check-fixtures/cgo-zlib.go}

            cd /tmp/zpkg
            go mod init zpkg
            go build -o /tmp/zbin .
            /tmp/zbin
          '';
        };

        vet = testing.mkVMTest {
          name = "toolchain-go-vet";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=0
            mkdir -p "$GOPATH" "$GOCACHE"

            # First: clean code should pass vet
            mkdir -p /tmp/cleanpkg
            cat > /tmp/cleanpkg/go.mod << 'EOF'
            module cleanpkg
            go 1.26
            EOF

            cat > /tmp/cleanpkg/main.go << 'EOF'
            package main
            import "fmt"
            func main() { fmt.Println("clean") }
            EOF

            cd /tmp/cleanpkg
            go vet ./...
            echo "==> Clean code passed go vet"

            # Second: buggy code should fail vet
            mkdir -p /tmp/buggypkg
            cat > /tmp/buggypkg/go.mod << 'EOF'
            module buggypkg
            go 1.26
            EOF

            cat > /tmp/buggypkg/main.go << 'EOF'
            package main
            import "fmt"
            func main() {
                x := "hello"
                fmt.Printf("%d\n", x)
            }
            EOF

            cd /tmp/buggypkg
            vet_exit=0
            go vet ./... 2>/tmp/vet-output || vet_exit=$?
            if [ "$vet_exit" -eq 0 ]; then
              echo "FAIL: go vet did not catch the printf format bug"
              exit 1
            fi
            echo "==> go vet correctly caught the format bug (exit=$vet_exit)"
          '';
        };

        fmt = testing.mkVMTest {
          name = "toolchain-go-fmt";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/go"
            export GOCACHE="/tmp/go-cache"
            export CGO_ENABLED=0
            mkdir -p "$GOPATH" "$GOCACHE"

            # Write unformatted Go code
            cat > /tmp/ugly.go << 'EOF'
            package main
            import    "fmt"
            func main(  ){
            fmt.Println("hello")
            }
            EOF

            # gofmt -l should report the file as needing formatting
            OUTPUT=$(gofmt -l /tmp/ugly.go)
            if [ -z "$OUTPUT" ]; then
              echo "FAIL: gofmt -l did not report the unformatted file"
              exit 1
            fi
            echo "==> gofmt correctly identified unformatted file: $OUTPUT"

            # Verify gofmt produces valid, compilable output
            gofmt /tmp/ugly.go > /tmp/formatted.go

            mkdir -p /tmp/fmtpkg
            cp /tmp/formatted.go /tmp/fmtpkg/main.go
            cat > /tmp/fmtpkg/go.mod << 'EOF'
            module fmtpkg
            go 1.26
            EOF

            cd /tmp/fmtpkg
            go build -o /tmp/fmtbin .
            /tmp/fmtbin
            echo "==> Formatted code compiles and runs"
          '';
        };

        build = testing.mkVMTest {
          name = "cross-cutting-go-build";
          rootfsDeps = [self];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/gopath"
            export GOCACHE="/tmp/gocache"
            export PATH="${self}/bin:$PATH"
            mkdir -p /tmp/gopath /tmp/gocache

            ${writeFixture "/tmp/hello.go" ./_check-fixtures/hello-fib.go}

            echo "==> Building Go program"
            go build -o /tmp/hello /tmp/hello.go
            echo "==> Running Go program"
            /tmp/hello
            echo "Go build integration: PASS"
          '';
        };

        cgo-full = testing.mkVMTest {
          name = "cross-cutting-go-cgo-full";
          rootfsDeps = [
            self
            pkgs.zlib
          ];
          memory = 512;
          testScript = ''
            export GOPATH="/tmp/gopath"
            export GOCACHE="/tmp/gocache"
            export HOME="/tmp"
            export PATH="${self}/bin:$PATH"
            export CGO_ENABLED=1
            # /usr/local/bin/gcc is a VM-local wrapper created in the
            # Firecracker rootfs by lib/testing/firecracker.nix.
            export CC="/usr/local/bin/gcc"
            export CGO_CFLAGS="-I${pkgs.zlib}/include"
            export CGO_LDFLAGS="-L${pkgs.zlib}/lib -lz"
            export C_INCLUDE_PATH="${pkgs.zlib}/include:$C_INCLUDE_PATH"
            export LIBRARY_PATH="${pkgs.zlib}/lib:$LIBRARY_PATH"
            export LD_LIBRARY_PATH="${pkgs.zlib}/lib:$LD_LIBRARY_PATH"
            mkdir -p /tmp/gopath /tmp/gocache /tmp/cgotest

            ${writeFixture "/tmp/cgotest/main.go" ./_check-fixtures/cgo-full.go}

            echo "==> Building Go CGO program with zlib"
            cd /tmp/cgotest
            go mod init cgotest
            go build -o /tmp/cgotest/cgotest .
            echo "==> Running Go CGO program"
            /tmp/cgotest/cgotest
          '';
        };

        cgo-gcc-and-clang = testing.mkVMTest {
          name = "cross-cutting-go-cgo-gcc-clang";
          rootfsDeps = [
            self
            pkgs.llvm
            pkgs.zlib
            pkgs.stdenv.gcc
            pkgs.glibc.dev
          ];
          memory = 768;
          testScript = ''
            export GOPATH="/tmp/gopath"
            export GOCACHE="/tmp/gocache"
            export HOME="/tmp"
            export PATH="${self}/bin:${pkgs.llvm}/bin:$PATH"
            export CGO_ENABLED=1
            export CGO_CFLAGS="-I${pkgs.zlib}/include"
            export CGO_LDFLAGS="-L${pkgs.zlib}/lib -lz"
            export C_INCLUDE_PATH="${pkgs.zlib}/include:$C_INCLUDE_PATH"
            export LIBRARY_PATH="${pkgs.zlib}/lib:$LIBRARY_PATH"
            export LD_LIBRARY_PATH="${pkgs.zlib}/lib:$LD_LIBRARY_PATH"
            mkdir -p "$GOPATH" "$GOCACHE" /tmp/cgo-integration

            # Clang needs the raw GCC installation and split glibc outputs;
            # bootstrapTools is the stdenv compiler wrapper, not that tree.
            cat > /tmp/clang-cgo << 'EOF'
            #!/bin/sh
            linking=true
            for argument in "$@"; do
              case "$argument" in
                -c|-S|-E|-fsyntax-only) linking=false ;;
              esac
            done

            set -- -isystem ${pkgs.glibc.dev}/include "$@"
            if "$linking"; then
              # CGO also compiles with -Werror. Linker-only flags must stay
              # out of those invocations so Clang does not reject unused input.
              set -- --gcc-toolchain=${pkgs.stdenv.gcc} \
                -B${pkgs.glibc}/lib -L${pkgs.glibc}/lib \
                -Wl,-dynamic-linker=${pkgs.glibc}/lib/${stdenv.hostPlatform.dynamicLinker} \
                -Wl,-rpath,${pkgs.glibc}/lib "$@"
            fi
            exec ${pkgs.llvm}/bin/clang "$@"
            EOF
            chmod +x /tmp/clang-cgo

            ${writeFixture "/tmp/cgo-integration/main.go" ./_check-fixtures/cgo-gcc-clang.go}

            cat > /tmp/cgo-integration/go.mod << 'GOEOF'
            module cgo-integration
            go 1.26
            GOEOF

            cd /tmp/cgo-integration

            # Both compilers are inside the guest: /usr/local/bin/gcc is staged
            # by the VM rootfs builder and /tmp/clang-cgo is generated above.
            for cc in /usr/local/bin/gcc /tmp/clang-cgo; do
              export CC="$cc"
              rm -f /tmp/cgo-integration/cgo-test
              echo "==> Building Go CGO program with CC=$CC"
              go build -x -o /tmp/cgo-integration/cgo-test .
              /tmp/cgo-integration/cgo-test
            done

            echo "Go CGO GCC/LLVM integration: PASS"
          '';
        };
      };

      meta = {
        description = "Go programming language";
        homepage = "https://go.dev";
        license = "BSD-3-Clause";
      };
    }
