##! Shared builder for JamVM pure-C Java Virtual Machine releases.
##! Underscore prefix = not auto-discovered. Imported by jamvm-1_5 and jamvm-2_0.
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  stdenv,
  buildPackages,
  libffi,
  zlib,
}: {
  pname,
  version,
  hash,
  aarch64PatchHash,
  classpath,
  description,
  extraBuildDeps ? [],
  noStrictAliasingOnAarch64 ? false,
  extraDarwinPostPatch ? "",
  extraLinuxPostPatch ? "",
  checks ? null,
}: let
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  isLinuxAarch64 = stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64;

  aarch64Patch = fetchurl {
    urls = [
      "https://cgit.git.savannah.gnu.org/cgit/guix.git/plain/gnu/packages/patches/jamvm-${version}-aarch64-support.patch?id=f23b95a3b24003f46293d67ce2ab4c2d1785853d"
    ];
    hash = aarch64PatchHash;
  };
in
  mkAutotoolsPackage (
    {
      platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
      inherit pname;
      version = "=${version}";

      smokeTest = lib.qualification.pythonScriptProbe {
        primary = {
          input = "A Java 5 classfile whose main method prints answer=42.";
          operation = "Load and execute the class through the packaged JamVM runtime.";
          expected = "JamVM executes the bytecode and returns the fixed answer.";
          script = "import base64, pathlib, subprocess\nencoded = pathlib.Path(\"Qualification.class.b64\").read_text()\npathlib.Path(\"Qualification.class\").write_bytes(base64.b64decode(encoded))\nresult = subprocess.run([\"@out@/bin/jamvm\", \"Qualification\"], capture_output=True, text=True)\nassert result.returncode == 0, (result.stdout, result.stderr)\nassert result.stdout == \"answer=42\\n\" and result.stderr == \"\"\nprint(\"${pname} operation passed\")\n";
          files = {
            "Qualification.class.b64" = "yv66vgAAADEAHQoABgAPCQAQABEIABIKABMAFAcAFQcAFgEABjxpbml0PgEAAygpVgEABENvZGUBAA9MaW5lTnVtYmVyVGFibGUBAARtYWluAQAWKFtMamF2YS9sYW5nL1N0cmluZzspVgEAClNvdXJjZUZpbGUBABJRdWFsaWZpY2F0aW9uLmphdmEMAAcACAcAFwwAGAAZAQAJYW5zd2VyPTQyBwAaDAAbABwBAA1RdWFsaWZpY2F0aW9uAQAQamF2YS9sYW5nL09iamVjdAEAEGphdmEvbGFuZy9TeXN0ZW0BAANvdXQBABVMamF2YS9pby9QcmludFN0cmVhbTsBABNqYXZhL2lvL1ByaW50U3RyZWFtAQAHcHJpbnRsbgEAFShMamF2YS9sYW5nL1N0cmluZzspVgAhAAUABgAAAAAAAgABAAcACAABAAkAAAAdAAEAAQAAAAUqtwABsQAAAAEACgAAAAYAAQAAAAEACQALAAwAAQAJAAAAIQACAAEAAAAJsgACEgO2AASxAAAAAQAKAAAABgABAAAAAQABAA0AAAACAA4=";
          };
          stdout = "${pname} operation passed\n";
        };
        badInput = {
          input = "A classfile truncated inside its constant pool.";
          operation = "Attempt to load the malformed class through JamVM.";
          expected = "JamVM rejects the malformed constant pool before execution.";
          script = "import sys\nimport base64, pathlib, subprocess\nencoded = pathlib.Path(\"Broken.class.b64\").read_text()\npathlib.Path(\"Broken.class\").write_bytes(base64.b64decode(encoded))\nresult = subprocess.run([\"@out@/bin/jamvm\", \"Broken\"], capture_output=True, text=True)\nassert result.returncode != 0 and \"ClassFormatError\" in result.stderr\n\nsys.stderr.write(\"${pname} rejected invalid input\\n\")\nraise SystemExit(7)\n";
          files = {
            "Broken.class.b64" = "yv66vgAAADEAHQoABgAPCQ==";
          };
          stderr = "${pname} rejected invalid input\n";
        };
      };

      src = fetchurl {
        urls = [
          "https://downloads.sourceforge.net/project/jamvm/jamvm/JamVM%20${version}/jamvm-${version}.tar.gz"
        ];
        inherit hash;
      };

      buildDeps =
        extraBuildDeps
        ++ lib.optionals (isDarwinCross || isLinuxAarch64) [
          buildPackages.autoconf
          buildPackages.automake
          buildPackages.libtool
          buildPackages.m4
        ]
        ++ lib.optional isLinuxAarch64 buildPackages.patch;

      runtimeDeps =
        [classpath zlib]
        ++ lib.optional isDarwinCross libffi;

      hardeningDisable = ["fortify3"];
      dontDisableStatic = true;

      postPatch =
        if isDarwinCross
        then ''
          # Add _GNU_SOURCE for pthread_getattr_np (GNU extension).
          sed -i '1i #define _GNU_SOURCE' src/os/linux/os.c 2>/dev/null || true

          # Backport Guix's reviewed AArch64 definitions. Darwin uses
          # libffi for native calls, so no Linux assembly enters the target.
          patch -p1 < ${aarch64Patch}

          sed -i \
            -e '/i\[\[3456\]\]86-\*-darwin/a x86_64-*-darwin*) host_os=darwin libdl_needed=no ;;' \
            -e '/arm\*-\*-darwin/a aarch64*-*-darwin*) host_cpu=aarch64 host_os=darwin libdl_needed=no ;;' \
            -e '/src\/os\/darwin\/i386\/Makefile/a\    src/os/darwin/x86_64/Makefile \\' \
            -e '/src\/os\/darwin\/arm\/Makefile/a\    src/os/darwin/aarch64/Makefile \\' \
            configure.ac

          cp -a src/os/darwin/i386 src/os/darwin/x86_64
          cp -a src/os/linux/aarch64 src/os/darwin/aarch64
          sed -i 's/ init.c dll_md.c callNative.S/ init.c dll_md.c/' \
            src/os/darwin/aarch64/Makefile.am
          sed -i 's/DIST_SUBDIRS = /DIST_SUBDIRS = x86_64 aarch64 /' \
            src/os/darwin/Makefile.am
          ${lib.optionalString (extraDarwinPostPatch != "") "\n${extraDarwinPostPatch}"}
          ACLOCAL_PATH=${buildPackages.libtool}/share/aclocal autoreconf -fi
        ''
        else if isLinuxAarch64
        then ''
          # This release predates AArch64; use the existing reviewed Guix
          # port, including its native-call assembly, for the Linux target.
          sed -i '1i #define _GNU_SOURCE' src/os/linux/os.c
          patch -p1 < ${aarch64Patch}
          ACLOCAL_PATH=${buildPackages.libtool}/share/aclocal autoreconf -fi
        ''
        else ''
          # Add _GNU_SOURCE for pthread_getattr_np (GNU extension).
          sed -i '1i #define _GNU_SOURCE' src/os/linux/os.c 2>/dev/null || true
          ${lib.optionalString (extraLinuxPostPatch != "") "\n${extraLinuxPostPatch}"}
        '';

      preConfigure = ''
        export CFLAGS="-O2${lib.optionalString (isLinuxAarch64 && noStrictAliasingOnAarch64) " -fno-strict-aliasing"} -std=gnu11 -Wno-error -Wno-implicit-function-declaration -Wno-incompatible-pointer-types"
      '';

      configureFlags =
        lib.optional isDarwinCross "--enable-ffi"
        ++ ["--with-classpath-install-dir=${classpath}"];

      postInstall = ''
        # Create java symlink so this can be used as JAVA_HOME.
        ln -s jamvm "$out/bin/java"
      '';

      meta = {
        inherit description;
        homepage = "https://jamvm.sourceforge.net/";
        license = "GPL-2.0";
      };
    }
    // lib.optionalAttrs (checks != null) {inherit checks;}
  )
