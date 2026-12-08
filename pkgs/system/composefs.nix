##! composefs — Composite-filesystem builder (mkcomposefs)
##!
##! Builds the EROFS-formatted metadata image that AOS uses as the
##! bottom lower of the `/etc` overlay. The runtime mount is plain
##! `mount -t erofs ... -o ro,nodev,nosuid`; the `composefs.ko` /
##! `mount.composefs` runtime is not used. We therefore disable fuse
##! support and ship only the build-time tools (`mkcomposefs`,
##! `composefs-info`, `composefs-dump`).
{
  lib,
  mkMesonPackage,
  fetchurl,
  stdenv,
  openssl,
}: let
  version = "1.0.8";
in
  mkMesonPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "composefs";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A source directory containing one fixed regular file.";
        operation = "Build a composefs image and inspect its metadata with composefs-info.";
        expected = "Mkcomposefs creates a nonempty image that composefs-info accepts.";
        script = "import pathlib, subprocess\nbuild = subprocess.run([\"@out@/bin/mkcomposefs\", \"source\", \"image.cfs\"], capture_output=True)\nassert build.returncode == 0, build.stderr\nassert pathlib.Path(\"image.cfs\").stat().st_size > 0\ninspect = subprocess.run([\"@out@/bin/composefs-info\", \"image.cfs\"], capture_output=True)\nassert inspect.returncode == 0, inspect.stderr\nprint(\"composefs operation passed\")\n";
        files = {
          "source/answer.txt" = "qualified\n";
        };
        stdout = "composefs operation passed\n";
      };
      badInput = {
        input = "A source-directory path that does not exist.";
        operation = "Attempt to build a composefs image from the missing tree.";
        expected = "Mkcomposefs rejects the missing source path.";
        script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/mkcomposefs\", \"absent\", \"invalid.cfs\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"composefs rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "composefs rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/composefs/composefs/releases/download/v${version}/composefs-${version}.tar.xz"
      ];
      hash = "sha256-IHOE3rGWGYrEdkxbQrtVj3xmFJQwKzgK/AlEdnhTg4Y=";
    };

    runtimeDeps = [openssl];
    propagatedDeps = [];

    mesonLibdir = null;
    mesonBuildType = null;
    preConfigure = lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
      # Meson's installed library must retain the target OpenSSL path;
      # its temporary build-tree search paths are removed on install.
      export PKG_CONFIG_PATH="${openssl}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
      export LDFLAGS="''${LDFLAGS:-} -Wl,-rpath,${openssl}/lib"
    '';
    mesonFlags = [
      "-Dfuse=disabled"
      "-Dman=disabled"
    ];

    meta = {
      description = "composefs — composite filesystem image builder";
      homepage = "https://github.com/composefs/composefs";
      # COPYING in the v1.0.8 release tarball:
      # `GPL-2.0-or-later OR Apache-2.0`. Parts derived from EROFS are
      # effectively `GPL-2.0-only OR Apache-2.0`; small `LGPL-2.1-or-later`
      # components live in libcomposefs.
      license = "GPL-2.0-or-later OR Apache-2.0";
    };
  }
