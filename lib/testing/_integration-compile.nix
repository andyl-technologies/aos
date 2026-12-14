# lib/testing/_integration-compile.nix — Compile, link, tool, and version checks
#
# Provides headless microVM integration checks that compile C/C++ programs or
# execute CLI tools against AOS packages.
{
  pkgs,
  mkVMTest,
}: let
  libc = pkgs.glibc;
  libcDev = libc.dev or libc;

  # Build colon-separated paths for C_INCLUDE_PATH, LIBRARY_PATH, and
  # LD_LIBRARY_PATH from a list of packages, automatically including the split
  # glibc headers and libraries so the source-built compiler finds standard
  # headers.
  makeIncludePath = deps:
    builtins.concatStringsSep ":" (
      builtins.concatMap (
        dep: let
          base = builtins.toString dep;
        in ["${base}/include"]
      )
      deps
      ++ ["${libcDev}/include"]
    );

  makeLibraryPath = deps:
    builtins.concatStringsSep ":" (
      builtins.concatMap (
        dep: let
          base = builtins.toString dep;
        in ["${base}/lib"]
      )
      deps
      ++ ["${libc}/lib"]
    );

  # Compile, link, and run a C program against a library.
  mkLinkCheck = {
    pname,
    library,
    testSource,
    includes ? [],
    libs ? [],
    extraDeps ? [],
  }: let
    allLibDeps = [library] ++ extraDeps;
    includeFlags = builtins.concatStringsSep " " (builtins.map (i: "-I${i}") includes);
    libFlags = builtins.concatStringsSep " " libs;
    includePath = makeIncludePath allLibDeps;
    libraryPath = makeLibraryPath allLibDeps;
  in
    mkVMTest {
      name = pname;
      rootfsDeps = allLibDeps;
      testScript = ''
                export C_INCLUDE_PATH="${includePath}:$C_INCLUDE_PATH"
                export LIBRARY_PATH="${libraryPath}:$LIBRARY_PATH"
                export LD_LIBRARY_PATH="${libraryPath}:$LD_LIBRARY_PATH"

                cat > /tmp/test.c << 'TESTSRC'
        ${testSource}
        TESTSRC

                echo "==> Compiling test program"
                gcc -o /tmp/test /tmp/test.c ${includeFlags} ${libFlags}
                echo "==> Running test program"
                /tmp/test
                echo "==> Test program exited successfully"
      '';
    };

  # Run a CLI tool and optionally verify exact output.
  mkToolCheck = {
    pname,
    tool,
    command,
    expectedOutput ? null,
    extraDeps ? [],
  }: let
    allDeps = [tool] ++ extraDeps;
    checkOutput =
      if expectedOutput != null
      then ''
        ACTUAL=$(cat /tmp/tool-output)
        EXPECTED="${expectedOutput}"
        if [ "$ACTUAL" != "$EXPECTED" ]; then
          printf 'Expected: %s\n' "$EXPECTED" >&2
          printf 'Actual:   %s\n' "$ACTUAL" >&2
          exit 1
        fi
        echo "==> Output matches expected value"
      ''
      else "";
  in
    mkVMTest {
      name = pname;
      rootfsDeps = allDeps;
      testScript = ''
        echo "==> Running tool check"
        if ! ( ${command} ) > /tmp/tool-output 2>&1; then
          cat /tmp/tool-output
          exit 1
        fi
        echo "==> Command exited successfully"
        cat /tmp/tool-output
        ${checkOutput}
      '';
    };

  # Compile-only (no run) to verify headers and linkage.
  mkCompileCheck = {
    pname,
    deps,
    testSource,
    flags ? "",
  }: let
    includePath = makeIncludePath deps;
    libraryPath = makeLibraryPath deps;
  in
    mkVMTest {
      name = pname;
      rootfsDeps = deps;
      testScript = ''
                export C_INCLUDE_PATH="${includePath}:$C_INCLUDE_PATH"
                export LIBRARY_PATH="${libraryPath}:$LIBRARY_PATH"

                cat > /tmp/test.c << 'TESTSRC'
        ${testSource}
        TESTSRC

                echo "==> Compiling test program (compile-only)"
                gcc -o /tmp/test /tmp/test.c ${flags}
                echo "==> Compilation succeeded"
      '';
    };

  # Compile and run a C++ program (for header-only and C++ libraries).
  mkCxxCompileCheck = {
    pname,
    deps,
    testSource,
    flags ? "-std=c++17",
  }: let
    includeFlags = builtins.concatStringsSep " " (builtins.map (dep: "-isystem ${dep}/include") deps);
    libraryPath = makeLibraryPath deps;
  in
    mkVMTest {
      name = pname;
      rootfsDeps = [pkgs.gcc] ++ deps;
      memory = 512;
      testScript = ''
                # libc must follow libstdc++ so its include_next directives work.
                # Environment include paths would move libc ahead of those headers.
                unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH
                export LIBRARY_PATH="${libraryPath}:$LIBRARY_PATH"
                export LD_LIBRARY_PATH="${libraryPath}:$LD_LIBRARY_PATH"

                cat > /tmp/test.cpp << 'TESTSRC'
        ${testSource}
        TESTSRC

                echo "==> Compiling C++ test program"
                ${pkgs.gcc}/bin/g++ ${flags} ${includeFlags} \
                  -idirafter ${libcDev}/include -o /tmp/test /tmp/test.cpp
                echo "==> Running test program"
                /tmp/test
                echo "==> Test program exited successfully"
      '';
    };

  # Compare header version macros to the runtime library version.
  # headerCode: C fragment defining `const char *header_ver = ...;`
  # runtimeCode: C fragment defining `const char *runtime_ver = ...;`
  # libs: linker flags (e.g. ["-lssl" "-lcrypto"])
  mkVersionCheck = {
    pkg,
    name,
    headerCode,
    runtimeCode,
    libs ? [],
  }: let
    includePath = makeIncludePath [pkg];
    libraryPath = makeLibraryPath [pkg];
    libFlags = builtins.concatStringsSep " " libs;
  in
    mkVMTest {
      name = "${pkg.pname or "pkg"}-version-${name}";
      rootfsDeps = [pkg];
      testScript = ''
        export C_INCLUDE_PATH="${includePath}:$C_INCLUDE_PATH"
        export LIBRARY_PATH="${libraryPath}:$LIBRARY_PATH"
        export LD_LIBRARY_PATH="${libraryPath}:$LD_LIBRARY_PATH"

        cat > /tmp/check_version.c << 'EOF'
        #include <stdio.h>
        #include <string.h>
        ${headerCode}
        int main(void) {
            ${runtimeCode}
            if (strcmp(header_ver, runtime_ver) != 0) {
                fprintf(stderr, "MISMATCH: header=%s runtime=%s\n", header_ver, runtime_ver);
                return 1;
            }
            printf("MATCH: %s\n", runtime_ver);
            return 0;
        }
        EOF

        echo "==> Checking ${name} version consistency"
        gcc -o /tmp/check_version /tmp/check_version.c ${libFlags}
        /tmp/check_version
        echo "==> Version consistency check passed"
      '';
    };
in {
  inherit
    mkLinkCheck
    mkToolCheck
    mkCompileCheck
    mkCxxCompileCheck
    mkVersionCheck
    ;
}
