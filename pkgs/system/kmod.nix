##! kmod — Linux kernel module handling
{
  lib,
  mkDerivation,
  fetchurl,
  meson,
  ninja,
  pkg-config,
  openssl,
  jansson,
  zlib,
  xz,
  zstd,
  stdenv,
}: let
  version = "34";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "kmod";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lkmod"];
      primary = {
        input = "The syntactically valid kernel module name loop.";
        operation = "Construct and inspect a module object through libkmod.";
        expected = "Libkmod returns an object retaining the exact module name.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"kmod primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"kmod rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <string.h>\n#include <libkmod.h>\nint main(void) {\n    struct kmod_ctx *context = kmod_new(NULL, NULL);\n    struct kmod_module *module = NULL;\n    if (context == NULL) return 2;\n    int status = kmod_module_new_from_name(context, \"loop\", &module);\n    int valid = status == 0 && module != NULL\n        && strcmp(kmod_module_get_name(module), \"loop\") == 0;\n    if (module != NULL) kmod_module_unref(module);\n    kmod_unref(context);\n    return valid ? pass() : 3;\n}\n\n";
        stdout = "kmod primary passed\n";
      };
      badInput = {
        input = "A kernel module path that does not exist.";
        operation = "Construct a module from the missing path through libkmod.";
        expected = "Libkmod returns ENOENT and no module object.";
        source = "#include <stdio.h>\nstatic int pass(void) { return puts(\"kmod primary passed\") == EOF; }\nstatic int reject(void) {\n    fputs(\"kmod rejected invalid input\\n\", stderr);\n    return 7;\n}\n#include <errno.h>\n#include <libkmod.h>\nint main(void) {\n    struct kmod_ctx *context = kmod_new(NULL, NULL);\n    struct kmod_module *module = NULL;\n    if (context == NULL) return 2;\n    int status = kmod_module_new_from_path(context, \"missing-qualification.ko\", &module);\n    if (module != NULL) kmod_module_unref(module);\n    kmod_unref(context);\n    return status == -ENOENT && module == NULL ? reject() : 3;\n}\n\n";
        stderr = "kmod rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        # kernel.org retired /pub/linux/utils/kernel/kmod/ (kmod moved
        # to github.com/kmod-project, which publishes no dist tarball
        # assets); the whole directory 404s now. The cgit snapshot
        # service still serves per-tag archives (same source nixpkgs
        # uses), and kmod >= 33 is meson-native so the git tree builds
        # like the dist tarball.
        "https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git/snapshot/kmod-${version}.tar.gz"
      ];
      hash = "sha256-y0e+STZrWW5FVO7rdZWxKP6yYWGcdnVgPgBLB8XrvVs=";
    };

    buildDeps = [
      meson
      ninja
      pkg-config
    ];
    runtimeDeps = [
      openssl
      jansson
      zlib
      xz
      zstd
    ];
    propagatedDeps = [
      openssl
      zlib
      xz
      zstd
    ];

    module = ./_kmod-abilities;

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd kmod-${version}
        '';
      }
      {
        name = "configure";
        script =
          lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
            # Bootstrap XZ also provides liblzma.pc. Resolve target libraries
            # before build-tool metadata so Meson never links a native archive.
            export PKG_CONFIG_PATH="${lib.makeSearchPath "lib/pkgconfig" [openssl zlib xz zstd]}''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
            # Meson removes inferred build RPATHs during installation. Keep
            # the cross wrapper's declared runtime paths as explicit flags.
            export LDFLAGS="$NIX_LDFLAGS ''${LDFLAGS:-}"
          ''
          + ''
            nativeMesonRoot=$(dirname "$(dirname "$(command -v meson)")")
            export PYTHONPATH="$nativeMesonRoot/lib/python3/site-packages''${PYTHONPATH:+:$PYTHONPATH}"
            meson setup build \
              $mesonFlags \
              --prefix=$out \
              --sysconfdir=$out/etc \
              -Ddistconfdir=$out/lib \
              -Dzlib=enabled \
              -Dxz=enabled \
              -Dzstd=enabled \
              -Dmanpages=false \
              -Dbashcompletiondir=no
          '';
      }
      {
        name = "build";
        script = ''
          ninja -C build -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          nativeMesonRoot=$(dirname "$(dirname "$(command -v meson)")")
          export PYTHONPATH="$nativeMesonRoot/lib/python3/site-packages''${PYTHONPATH:+:$PYTHONPATH}"
          ninja -C build install

          mkdir -p $out/bin
          cc -std=c11 -Wall -Wextra -Werror -O2 \
            ${./_kmod-handler.c} \
            -o $out/bin/aos-kmod-handler \
            -ljansson -lcrypto
        '';
      }
    ];

    meta = {
      mainProgram = "aos-kmod-handler";
      description = "kmod — Linux kernel module handling tools";
      homepage = "https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git";
      license = "LGPL-2.1-or-later";
    };
  }
