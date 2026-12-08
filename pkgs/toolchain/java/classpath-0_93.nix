##! classpath-0_93 — GNU Classpath 0.93 Java standard library (last Jikes-buildable release)
{
  mkAutotoolsPackage,
  fetchurl,
  lib,
  stdenv,
  buildPackages,
  jikes,
  fastjar,
  pkg-config,
  zip,
}: let
  version = "0.93";
  fastjarForBuild =
    if stdenv.isCross
    then buildPackages.fastjar
    else fastjar;
  jikesForBuild =
    if stdenv.isCross
    then buildPackages.jikes
    else jikes;
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "classpath-0_93";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The GNU Classpath standard-library archive.";
        operation = "Open the archive and inspect core Java class entries.";
        expected = "The archive is valid ZIP data containing Object, String, and ArrayList classes.";
        script = "import pathlib, zipfile\narchive = next(pathlib.Path(\"@out@\").rglob(\"glibj.zip\"))\nwith zipfile.ZipFile(archive) as jar:\n    names = set(jar.namelist())\nassert {\"java/lang/Object.class\", \"java/lang/String.class\", \"java/util/ArrayList.class\"} <= names\nprint(\"classpath-0_93 data passed\")\n";
        stdout = "classpath-0_93 data passed\n";
      };
      badInput = {
        input = "A request for a Java core class absent from the standard-library archive.";
        operation = "Resolve the nonexistent class entry in the archive index.";
        expected = "The archive lookup rejects the unknown class.";
        script = "import pathlib, sys, zipfile\narchive = next(pathlib.Path(\"@out@\").rglob(\"glibj.zip\"))\nwith zipfile.ZipFile(archive) as jar:\n    if \"java/lang/AosNonexistent.class\" in jar.namelist():\n        raise SystemExit(2)\nsys.stderr.write(\"classpath-0_93 rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "classpath-0_93 rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://mirrors.kernel.org/gnu/classpath/classpath-${version}.tar.gz"
      ];
      hash = "sha256-3y0JNhKr0j/mfpQJ2JuyqOebFmT+Ky2kDhyO1pPjKUU=";
    };

    buildDeps =
      [
        jikesForBuild
        fastjarForBuild
        pkg-config
        zip
      ]
      ++ lib.optionals (stdenv.isCross && stdenv.hostPlatform.isDarwin) [
        buildPackages.automake
        buildPackages.patch
      ];
    runtimeDeps = [];

    dontDisableStatic = true;
    env.CFLAGS = "-O2 -Wno-error";
    postPatch =
      lib.optionalString (stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64) ''
        # The bundled fdlibm predates AArch64's IEEE-754 word layout.
        sed -i '/#ifdef __alpha__/i #ifdef __aarch64__\n#define __IEEE_LITTLE_ENDIAN\n#endif\n' \
          native/fdlibm/ieeefp.h
      ''
      + ''
        # Fix implicit function declarations for GCC 14 (C23 default)
        sed -i '1i #include <stdlib.h>' native/fdlibm/dtoa.c

        # Disable -Werror — old code triggers many new GCC 14 warnings
        find . -name Makefile.in -exec sed -i 's/-Werror//g' {} +
        find . -name configure -exec sed -i 's/-Werror//g' {} +${lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isDarwin) ''

          # This 2006 release predates AArch64. Refresh only config.sub; the
          # generated configure logic remains upstream and cross-aware.
          cp ${buildPackages.automake}/share/automake-*/config.sub config.sub

          # The upstream script filters thousands of omit patterns by
          # rescanning the full class list for every pattern.
          ${buildPackages.patch}/bin/patch -p1 < ${./classpath-0_93-batch-omit.patch}

          # GNU Classpath's fdlibm predates AArch64 but uses the standard
          # little-endian IEEE-754 word layout on that architecture.
          sed -i '/#ifdef __alpha__/i #ifdef __aarch64__\n#define __IEEE_LITTLE_ENDIAN\n#endif\n' \
            native/fdlibm/ieeefp.h''}
      '';
    configureFlags =
      [
        "--disable-gtk-peer"
        "--disable-gconf-peer"
        "--disable-alsa"
        "--disable-dssi"
        "--disable-gjdoc"
        "--disable-plugin"
        "--disable-examples"
        "--with-jikes"
        "--with-fastjar=${fastjarForBuild}/bin/fastjar"
      ]
      ++ lib.optionals (stdenv.isCross && stdenv.hostPlatform.isDarwin) [
        "--build=${stdenv.buildPlatform.config}"
        "--host=${stdenv.hostPlatform.config}"
      ];

    meta = {
      description = "GNU Classpath 0.93 — Java standard library implementation";
      homepage = "https://www.gnu.org/software/classpath/";
      license = "GPL-2.0-with-classpath-exception";
    };
  }
