##! qemu — Headless virtual machines and Linux process emulation
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  bash,
  pkg-config,
  meson,
  ninja,
  binutils,
  python3,
  setuptools,
  distlib,
  glib,
  pixman,
  zlib,
  libslirp,
  samba-smbd,
  dtc,
  libcap-ng,
  libseccomp,
  libusb1,
  libgcrypt,
  gnutls,
  fuse3,
  gcc-libs,
  stdenv,
  zstd,
  buildPackages,
  enableLinuxUser ? stdenv.hostPlatform.isLinux,
}: let
  version = "11.1.1";
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;

  buildPython =
    if stdenv.isCross
    then buildPackages.python3
    else python3;
  buildBinutils =
    if stdenv.isCross
    then buildPackages.binutils
    else binutils;
  buildMeson =
    if stdenv.isCross
    then buildPackages.meson
    else meson;
  buildSetuptools =
    if stdenv.isCross
    then buildPackages.setuptools
    else setuptools;
  buildDistlib =
    if stdenv.isCross
    then buildPackages.distlib
    else distlib;
  buildBash =
    if stdenv.isCross
    then buildPackages.bash
    else bash;
  # Ninja otherwise launches commands through the absent host /bin/sh.
  # Scope the compatibility tool to QEMU so compiler identities stay stable.
  buildNinja =
    (
      if stdenv.isCross
      then buildPackages.ninja
      else ninja
    )
    .passthru
    .withCommandShell
    buildBash;

  darwinSigner =
    if isDarwinCross
    then
      import ./_darwin-signer.nix {
        inherit (buildPackages) mkDerivation fetchurl gnumake pkg-config openssl;
      }
    else null;
  darwinQemuArch =
    if stdenv.hostPlatform.constraints.cpu == "arm64"
    then "aarch64"
    else stdenv.hostPlatform.constraints.cpu;

  qemuTargetFlag =
    if enableLinuxUser
    then "--target-list=x86_64-softmmu,aarch64-softmmu,i386-linux-user,x86_64-linux-user,aarch64-linux-user,riscv64-linux-user"
    else "--target-list=x86_64-softmmu,aarch64-softmmu";
  sambaSmbdConfigureFlag = "--smbd=${samba-smbd}/sbin/smbd";
  qemuConfigureFlags =
    [
      qemuTargetFlag
    ]
    ++ (
      if isDarwinCross
      then [
        "--disable-kvm"
        "--enable-hvf"
        "--cross-prefix="
        "--host-cc=$PWD/.aos-build-tools/cc-for-build"
        "--cpu=${stdenv.hostPlatform.constraints.cpu}"
      ]
      else if stdenv.isCross
      then [
        "--enable-kvm"
        "--cross-prefix="
        "--host-cc=$PWD/.aos-build-tools/cc-for-build"
        "--cpu=${stdenv.hostPlatform.constraints.cpu}"
      ]
      else ["--enable-kvm"]
    )
    ++ [
      "--disable-plugins"
      "--enable-slirp"
      "--enable-virtfs"
      "--disable-bsd-user"
      (
        if enableLinuxUser
        then "--enable-linux-user"
        else "--disable-linux-user"
      )
      "--disable-download"
      "--disable-docs"
      "--disable-guest-agent"
      "--disable-sdl"
      "--disable-gtk"
      "--disable-opengl"
      "--disable-virglrenderer"
      "--disable-vnc"
      "--disable-spice"
      "--disable-curses"
      "--disable-xen"
      "--disable-brlapi"
      "--disable-usb-redir"
      "--disable-vde"
      "--disable-libnfs"
      "--disable-libssh"
      "--disable-smartcard"
      "--enable-fdt=system"
      "--audio-drv-list="
    ]
    ++ lib.optionals (!isDarwinCross) [
      "--enable-cap-ng"
      "--enable-seccomp"
      "--enable-libusb"
      "--disable-nettle"
      "--enable-gcrypt"
      "--enable-gnutls"
      "--enable-vhost-net"
      "--enable-fuse"
      "--enable-slirp-smbd"
      sambaSmbdConfigureFlag
    ]
    # Thread exit unwinds through glibc's dlopen of libgcc_s. Retain it even
    # when QEMU itself has no direct references to its exported symbols. Keep
    # the scoped linker state in one argument so Meson cannot reorder it.
    ++ lib.optional stdenv.hostPlatform.isLinux "--extra-ldflags=-Wl,--push-state,--no-as-needed,-l:libgcc_s.so.1,--pop-state"
    ++ lib.optionals isDarwinCross [
      "--disable-cap-ng"
      "--disable-seccomp"
      "--disable-libusb"
      "--disable-nettle"
      "--disable-gcrypt"
      "--disable-gnutls"
      "--disable-vhost-net"
      "--disable-fuse"
    ]
    # Mach-O executables use Darwin's platform-default PIE model. QEMU's
    # generic probe passes `-pie` under `-Werror`, which Clang correctly
    # rejects there as an unused ELF-style command-line option.
    ++ lib.optional (!isDarwinCross) "--enable-pie";
  qemuConfigureFlagsScript = builtins.concatStringsSep " \\\n            " qemuConfigureFlags;

  qemuRuntimeDeps =
    [
      glib
      pixman
      zlib
      zstd
      libslirp
      dtc
    ]
    ++ lib.optionals (!isDarwinCross) [
      libcap-ng
      libseccomp
      libusb1
      libgcrypt
      gnutls
      fuse3
      samba-smbd
    ]
    ++ lib.optional stdenv.hostPlatform.isLinux gcc-libs;
  qemuRuntimeRpath = builtins.concatStringsSep ":" (map (dependency: "${dependency}/lib") qemuRuntimeDeps);
in
  mkDerivation {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          cpu = ["x86_64" "aarch64"];
          os = ["darwin"];
        }
      ];
      target = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
        {
          abi = ["darwin"];
          cpu = ["x86_64" "aarch64"];
          os = ["darwin"];
        }
      ];
      role = "public-package";
    };
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "qemu-img reports the two images as identical.";
        "files" = {
          "left.raw" = "AOS raw image payload\n";
          "right.raw" = "AOS raw image payload\n";
        };
        "input" = "Two raw disk-image byte streams with identical contents.";
        "operation" = "Compare the images byte for byte through qemu-img's raw-image reader.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/qemu-img"
              "compare"
              "-f"
              "raw"
              "-F"
              "raw"
              "left.raw"
              "right.raw"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "Images are identical.\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "qemu-img identifies the content mismatch and returns its comparison status.";
        "files" = {
          "left.raw" = "answer=41\n";
          "right.raw" = "answer=42\n";
        };
        "input" = "Two raw disk-image byte streams that differ in one value.";
        "operation" = "Compare the mismatched images through qemu-img.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/qemu-img"
              "compare"
              "-f"
              "raw"
              "-F"
              "raw"
              "left.raw"
              "right.raw"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
          }
        ];
      };
    };

    pname = "qemu";
    # QEMU permits deprecated interface removal without a major-version bump.
    # https://www.qemu.org/docs/master/about/deprecated.html
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://download.qemu.org/qemu-${version}.tar.xz"
      ];
      hash = "sha256-B5/7/4pxEbvIkCIQfLq/O7/WFNX8nXzGdZkRlqyhJII=";
    };

    buildDeps =
      if stdenv.isCross
      then
        [
          buildPackages.gnumake
          buildPackages.pkg-config
          buildMeson
          buildNinja
          buildBinutils
          buildPython
          buildSetuptools
          buildDistlib
          buildPackages.glib.tools
          buildPackages.dtc
        ]
        ++ lib.optional isDarwinCross darwinSigner
      else [
        gnumake
        pkg-config
        meson
        buildNinja
        buildBinutils
        python3
        setuptools
        distlib
        glib.dev
        glib.tools
      ];
    runtimeDeps = qemuRuntimeDeps ++ lib.optional enableLinuxUser bash;
    propagatedDeps = [];

    # The Darwin install is finalized and signed below. Either generic
    # mutating pass would invalidate the resulting Mach-O code signatures.
    dontStrip = lib.optionalString isDarwinCross "1";
    dontNukeRefs = lib.optionalString isDarwinCross "1";

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd qemu-${version}
          ${lib.optionalString isDarwinCross ''
            # QEMU's macOS packaging helper assumes Xcode's proprietary
            # codesign, Rez, and SetFile utilities. ldid supplies the runtime-
            # significant ad-hoc signature and HVF entitlement from a
            # hermetic Linux-native build. Nix store paths and NAR archives do
            # not preserve resource forks or Finder flags, so omit only that
            # legacy executable-icon metadata.
            sed -i \
              's|codesign --entitlements "$ENTITLEMENT" --force -s - "$SRC"|ldid -S"$ENTITLEMENT" "$SRC"|' \
              scripts/entitlement.sh
            sed -i '/^Rez -append /d; /^SetFile -a C /d' scripts/entitlement.sh
            grep -q 'ldid -S"$ENTITLEMENT" "$SRC"' scripts/entitlement.sh
            ! grep -Eq '^(Rez|SetFile|codesign) ' scripts/entitlement.sh
          ''}
          # Patch Python shebangs for Nix sandbox
          find . -type f -name '*.py' | while read f; do
            if head -1 "$f" | grep -q '^#!'; then
              sed -i "1s|#!/usr/bin/env python3|#!${buildPython}/bin/python3|" "$f"
              sed -i "1s|#!/usr/bin/python3|#!${buildPython}/bin/python3|" "$f"
            fi
          done
          # Meson executes these generators directly, so their interpreters
          # must also be available without host /bin paths.
          find scripts -type f -exec sed -i \
            -e "1s|^#![[:space:]]*/bin/sh\(.*\)|#!${buildBash}/bin/bash\1|" \
            -e "1s|^#![[:space:]]*/bin/bash\(.*\)|#!${buildBash}/bin/bash\1|" \
            -e "1s|^#![[:space:]]*/usr/bin/env sh\(.*\)|#!${buildBash}/bin/bash\1|" \
            -e "1s|^#![[:space:]]*/usr/bin/env bash\(.*\)|#!${buildBash}/bin/bash\1|" {} +
          # Rewriting the generator's shebang makes it newer than the
          # release tarball's matching generated option table. Make would
          # otherwise rerun Meson introspection without configure's feature
          # selections, which probes optional compilers such as rustc.
          touch scripts/meson-buildoptions.sh
        '';
      }
      {
        name = "configure";
        script = ''
          ${
            if stdenv.isCross
            then ''
              # QEMU's host compiler builds executables that run on the
              # x86_64 build platform. Isolate it from target headers and
              # hardening inherited by the cross compiler environment.
              native_cc="${buildPackages.cc}/bin/cc"
              mkdir -p .aos-build-tools
              cat > .aos-build-tools/cc-for-build <<EOF
              #!$CONFIG_SHELL
              unset AOS_HARDENING_ENABLE AOS_TARGET_ARCH AOS_TARGET_PLATFORM
              unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH
              unset MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_LDFLAGS SDKROOT
              exec "$native_cc" "\$@"
              EOF
              chmod +x .aos-build-tools/cc-for-build
            ''
            else ""
          }
          # QEMU 11 validates pip and wheel before installing its vendored
          # qemu.qmp wheel. AOS Python retains its source-tree ensurepip
          # wheel, while setuptools retains wheel as vendored source.
          # Expose both as system packages to the isolated QEMU venv so its
          # offline install never attempts a PyPI fallback.
          pip_wheel=${buildPython}/lib/python3.14/ensurepip/_bundled/pip-25.3-py3-none-any.whl
          test -f "$pip_wheel"
          export PYTHONPATH="$pip_wheel:${buildSetuptools}/lib/python3.14/site-packages/setuptools/_vendor:${buildMeson}/lib/python3/site-packages:${buildDistlib}/lib/python3.14/site-packages:${buildSetuptools}/lib/python3.14/site-packages''${PYTHONPATH:+:$PYTHONPATH}"
          ${
            if stdenv.isCross
            then ''
              export PYTHON=${buildPython}/bin/python3
              export PKG_CONFIG=${buildPackages.pkg-config}/bin/pkg-config
              export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
              export C_INCLUDE_PATH="${glib.dev}/include''${C_INCLUDE_PATH:+:$C_INCLUDE_PATH}"
              # GLib keeps its unversioned linker-name symlinks in the
              # development output. They resolve to the runtime output, so
              # the installed QEMU closure retains only the actual library.
              export LDFLAGS="''${LDFLAGS:-} -L${glib.dev}/lib"
            ''
            else ""
          }

          # configure re-executes itself after entering build/.
          sed -i "1s|^#!.*|#!$CONFIG_SHELL|" configure
          "$CONFIG_SHELL" ./configure \
            --prefix=$out \
            ${lib.optionalString isDarwinCross "--extra-cflags='-D__MAC_OS_X_VERSION_MIN_REQUIRED=110000 -D__MAC_OS_X_VERSION_MAX_ALLOWED=150000' \\\n            "}${qemuConfigureFlagsScript}

          ${lib.optionalString (!isDarwinCross) ''
            test -x ${samba-smbd}/sbin/smbd
            grep -F '#define CONFIG_SMBD_COMMAND "${samba-smbd}/sbin/smbd"' \
              build/config-host.h
          ''}
        '';
      }
      {
        name = "build";
        script = ''
          # decodetree.py iterates field-name sets while generating the ARM
          # translators. Pin Python's hash order so those C inputs and the
          # resulting emulator binaries are byte-reproducible.
          export PYTHONHASHSEED=0
          make -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          make install${lib.optionalString isDarwinCross ''

            # These are firmware payloads consumed as guest data, never host
            # programs. Upstream ships them executable, which makes the HPPA
            # ELF images look like invalid Darwin executables to the generic
            # artifact validator. Normalize only the installed mode; keep the
            # firmware bytes unchanged.
            for firmware in \
              hppa-firmware.img \
              hppa-firmware64.img \
              qboot.rom \
              vof.bin; do
              test -f "$out/share/qemu/$firmware"
              chmod a-x "$out/share/qemu/$firmware"
            done
          ''}

          ${lib.optionalString (!stdenv.hostPlatform.isDarwin) ''
            # ELF-relative function ranges survive stripping and let local
            # profilers resolve samples without retaining DWARF or paths.
            for executable in "$out"/bin/qemu-system-*; do
              [ -f "$executable" ] || continue
              executable_name=''${executable##*/}
              ${buildPython}/bin/python3 ${./_qemu-function-map.py} \
                --nm ${buildBinutils}/bin/nm \
                --executable "$executable" \
                --output "$out/share/qemu/symbols/$executable_name.tsv"
            done
          ''}

          ${lib.optionalString (stdenv.isCross && !isDarwinCross) ''
            # QEMU's generated Meson cross file preserves explicitly found
            # GLib paths but drops the wrapper's remaining install RPATH.
            # Restore the declared target runtime closure before the common
            # fixup phase shrinks each executable to the libraries it uses.
            for executable in "$out"/bin/*; do
              [ -f "$executable" ] || continue
              patchelf --print-rpath "$executable" >/dev/null 2>&1 || continue
              patchelf --add-rpath "${qemuRuntimeRpath}" "$executable"
            done
          ''}

          ${lib.optionalString enableLinuxUser ''
            # binfmt_misc's P flag inserts the original argv[0] after the
            # executable path. Translate that contract to QEMU's -0 option.
            for architecture in i386 x86_64 aarch64 riscv64; do
              test -x "$out/bin/qemu-$architecture"
              cat > "$out/bin/qemu-$architecture-binfmt-P" <<EOF
            #!${bash}/bin/bash
            set -eu
            if [ "\$#" -lt 2 ]; then
              echo "binfmt interpreter requires executable path and original argv[0]" >&2
              exit 64
            fi
            program=\$1
            original_argv0=\$2
            shift 2
            exec "$out/bin/qemu-$architecture" -0 "\$original_argv0" "\$program" "\$@"
            EOF
              chmod 755 "$out/bin/qemu-$architecture-binfmt-P"
            done
          ''}

          mkdir -p "$out/share/licenses/qemu"
          install -m 644 COPYING "$out/share/licenses/qemu/COPYING"
          install -m 644 LICENSE "$out/share/licenses/qemu/LICENSE"
          install -m 644 ${../../LICENSES/GPL-2.0-or-later.txt} \
            "$out/share/licenses/qemu/GPL-2.0-or-later.txt"

          ${lib.optionalString isDarwinCross ''
            # Finalize Mach-O contents before applying their signatures. The
            # generic fixup and scrub phases are disabled for this derivation
            # because changing even one byte afterward invalidates the code
            # directory hashes.
            find "$out" -type f \( -name '*.dylib' -o -name '*.dylib.*' \) \
              -exec strip --strip-unneeded {} \; 2>/dev/null || true
            find "$out" -type f -name '*.a' \
              -exec strip -S {} \; 2>/dev/null || true
            for d in bin sbin libexec; do
              if [ -d "$out/$d" ]; then
                find "$out/$d" -type f -exec strip -s {} \; 2>/dev/null || true
              fi
            done

            keep_args="-e $out"
            for p in ${glib} ${pixman} ${zlib} ${libslirp} ${dtc}; do
              keep_args="$keep_args -e $p"
            done
            find "$out" \( \
                 -path '*/bin/*' -o -path '*/sbin/*' -o -path '*/libexec/*' \
              -o -name '*.so' -o -name '*.so.*' \
              -o -name '*.dylib' -o -name '*.dylib.*' \
              -o -name '*.pc' -o -name '*.la' -o -name Makefile \
              \) -type f -print0 \
              | xargs -0 -r nuke-refs $keep_args

            entitlements=$PWD/accel/hvf/entitlements.plist
            find "$out" -type f \( \
                 -name '*.dylib' -o -name '*.dylib.*' -o -name '*.so' \
              -o -perm -u+x \
              \) | while read f; do
              if ! objdump --macho --private-header "$f" >/dev/null 2>&1; then
                continue
              fi
              if [ "$f" = "$out/bin/qemu-system-${darwinQemuArch}" ]; then
                ldid -S"$entitlements" "$f"
              else
                ldid -S "$f"
              fi
            done

            ldid -e "$out/bin/qemu-system-${darwinQemuArch}" \
              | grep -q '<key>com.apple.security.hypervisor</key>'
          ''}
        '';
      }
    ];

    checks = {
      testing,
      self,
      pkgs,
    }:
      lib.optionalAttrs enableLinuxUser {
        linux-user = import ../../tests/build/qemu-linux-user.nix {
          inherit pkgs;
          qemu = self;
        };
      };

    meta = {
      # Shared catalog text must agree across every published target platform;
      # stock `qemu` includes Linux user-mode emulation on Linux hosts.
      description = "QEMU headless system emulators (with Linux process emulation on Linux)";
      homepage = "https://www.qemu.org";
      license = ["GPL-2.0-only" "GPL-2.0-or-later"];
    };
  }
