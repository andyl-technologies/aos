##! systemd — System and service manager
{
  lib,
  service-management,
  init-system,
  dbus,
  aos-configuration-provider,
  aos-host-policy,
  mkDerivation,
  buildPackages,
  stdenv,
  mkGithubUpstream,
  gnumake,
  pkg-config,
  gawk,
  linux-headers,
  util-linux,
  kmod,
  zlib,
  xz,
  lz4,
  zstd,
  zfs,
  openssl,
  perl,
  meson,
  ninja,
  python3,
  gperf,
  getent,
  libcap,
  libxcrypt,
  pcre2,
  audit,
  libselinux,
  libsepol,
  libseccomp,
  acl,
  cryptsetup,
  elfutils,
  linux-pam,
  tpm2-tss,
  coreutils,
  cpio,
  binutils,
  dosfstools,
  e2fsprogs,
  erofs-utils,
  fakeroot,
  findutils,
  gcc-libs,
  gptfdisk,
  grep,
  iproute2,
  jq,
  less,
  mtools,
  sbsigntools,
  sed,
  tar,
  bash,
  bzip2,
  python3-pefile,
  python3-pyelftools,
  aos-recovery,
  aos-systemd-provider,
  nix,
  pe-tools,
}: let
  buildShell =
    if stdenv.isCross
    then buildPackages.bash
    else bash;
  # Current Ninja launches commands through /bin/sh. Use the source-built
  # shell for this builder without changing the compiler toolchain graph.
  buildNinja =
    (
      if stdenv.isCross
      then buildPackages.ninja
      else ninja
    )
    .passthru
    .withCommandShell
    buildShell;
  identityShells = import ./_systemd-abilities/identity-shells.nix {inherit bash util-linux;};

  upstream = mkGithubUpstream {
    unitId = "systemd-261";
    family = "systemd";
    stream = "261";
    owner = "pkgs/system/systemd.nix";
    version = "261.2";
    upstreamId = "v261.2";
    repository = "systemd/systemd";
    provider = "github-tags";
    tagPrefix = "v";
    repology = "systemd";
    major = 261;
    versionScheme = "numeric";
    riskFloor = "critical";
    source = {
      authority = "github.com";
      path = [
        "systemd"
        "systemd"
        "archive"
        "refs"
        "tags"
        {
          parts = [
            {literal = "v";}
            {
              componentField = {
                component = "main";
                field = "comparisonVersion";
              };
            }
            {literal = ".tar.gz";}
          ];
        }
      ];
      hash = "sha256-7RBZ/5ZPXfNbYFZDTMF8yD+G3JE/EEiZSKCxm2CBxew=";
    };
  };
  inherit (upstream) version;

  # PYTHONPATH that makes `import pefile` / `import elftools` succeed
  # when ukify runs (both also needed during meson configure — see
  # the configure phase's PYTHONPATH export). python3.nix pins 3.14.
  ukifyPythonPath = "${python3-pefile}/lib/python3.14/site-packages:${python3-pyelftools}/lib/python3.14/site-packages";

  # Late RPATH entries retain dlopen libraries even without DT_NEEDED entries.
  # Helper executables retain their own tools; adding those tool roots here
  # would pull image assembly and Python into every PID 1 runtime closure.
  systemdRuntimeLibraries = [
    bzip2
    util-linux
    kmod
    zlib
    xz
    lz4
    zstd
    openssl
    libcap
    libxcrypt
    audit
    libselinux
    libsepol
    pcre2
    libseccomp
    acl
    cryptsetup
    elfutils
    linux-pam
    tpm2-tss
  ];

  systemdRuntimeDeps =
    systemdRuntimeLibraries
    ++ [
      bash
      python3
      coreutils
      cpio
      dosfstools
      e2fsprogs
      erofs-utils
      fakeroot
      findutils
      gcc-libs
      gawk
      gptfdisk
      grep
      iproute2
      jq
      less
      mtools
      sbsigntools
      sed
      tar
      zfs
      aos-recovery
      pe-tools
      nix
    ];
  systemdRuntimeLibraryPath = builtins.concatStringsSep ":" (
    map (dependency: "${dependency}/lib") systemdRuntimeLibraries
  );
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "systemd";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "An absolute filesystem path.";
        operation = "Escape the path as a systemd unit-name component.";
        expected = "systemd-escape emits the canonical escaped path.";
        argv = ["@out@/bin/systemd-escape" "--path" "/var/lib/aos"];
        stdout = "var-lib-aos\n";
        stderr = "";
      };
      badInput = {
        input = "A relative path, which is outside --path's accepted input domain.";
        operation = "Attempt to escape the relative value as an absolute path.";
        expected = "systemd-escape rejects the relative path.";
        argv = ["@out@/bin/systemd-escape" "--path" "relative/path"];
        stdout = "";
      };
    };

    inherit version;
    module = ./_systemd-abilities;
    # Native resource handlers pin the real system-bus manager identity. The
    # broker's package module is required even when systemd is installed alone.
    moduleDeps = [service-management init-system aos-configuration-provider aos-host-policy linux-pam dbus];

    # Keep UKI construction and kernel installation in `tools`, including
    # kernel-install's Python hook. PID 1 and boot-time generators do not need
    # that interpreter. Image builders select systemd.tools explicitly.
    # Native effect entry points have their own small authenticated NAR.
    # Only handlers reference out; out must not link back to these wrappers.
    outputs = ["out" "tools" "handlers"];

    # The package performs ELF path cleanup below, then retains its declared
    # runtime directories for libraries loaded on demand. A second DT_NEEDED-
    # only shrink would remove libmount and prevent PID 1 from booting.
    dontPatchELF = true;

    src = upstream.components.main.sources.source;
    update = upstream.update;

    # Patches applied after unpack (via mkDerivation's built-in patch phase):
    #   0001 — Remove /usr/lib, /usr/local/lib, /lib fallback paths from
    #          path-lookup.c so systemd only searches SYSTEM_DATA_UNIT_DIR
    #          (= $out/lib/systemd/system with --prefix=$out) and /etc.
    #   0002 — Add PREFIX "/lib/" to CONF_PATHS macro in constants.h so
    #          systemd finds tmpfiles.d, sysctl.d, modules-load.d etc. in
    #          the Nix store.
    #   0004 — Skip creating /run/systemd for test-run managers so offline
    #          analysis tools can run inside the Nix sandbox.
    #   0005 — Fail closed when RootHashSignature= is present but the kernel
    #          rejects the dm-verity signed-key activation.
    #   0006 — Keep an embedded signed UKI command line authoritative over
    #          addon and SMBIOS fragments that run before initrd validation.
    patches = [
      ./patches/0001-remove-usr-lib-unit-lookup-paths.patch
      ./patches/0002-add-prefix-to-conf-paths.patch
      ./patches/0004-skip-runtime-dir-for-test-run-manager.patch
      ./patches/0005-fail-closed-on-roothash-signature-rejection.patch
      ./patches/0006-ignore-external-cmdline-for-embedded-uki.patch
    ];

    buildDeps = [
      binutils
      gnumake
      pkg-config
      gawk
      perl
      meson
      buildNinja
      python3
      gperf
      getent
      # Kernel UAPI headers are compile-time only. Keeping them out of
      # runtimeDeps avoids a dead RPATH/RUNPATH entry (linux-headers ships no
      # shared library) and keeps the 7 MiB header tree out of the closure.
      linux-headers
    ];
    # Installed helpers and the cryptsetup/ukify wrappers execute the target
    # interpreters. TPM2 supplies libtss2-esys/rc/mu and the device TCTI for
    # systemd-cryptsetup's TPM2 token, systemd-pcrextend, and systemd-measure.
    # Image assembly pins its build-platform tools independently. The ukify
    # wrapper retains binutils only in `tools`, while these native providers
    # are executed by wrappers installed in the runtime output.
    runtimeDeps = systemdRuntimeDeps ++ [aos-systemd-provider aos-configuration-provider];
    propagatedDeps = [];

    # systemd's many [0]/[1] trailing-array structs get narrowed to a fixed
    # size by -fstrict-flex-arrays=3, so _FORTIFY_SOURCE aborts tools like
    # systemd-tmpfiles at runtime ("buffer overflow detected"). Step down to
    # level 1 (nixpkgs' default level); fortify3 and the rest stay on.
    hardeningDisable = ["strictflexarrays3"];
    hardeningEnable = ["strictflexarrays1"];

    # The ukify wrapper installed into $tools/bin references python3 +
    # the pefile / pyelftools site-packages. Listed in nukeRefsKeep so
    # scrubPhase preserves the hashes only inside the tools output.
    nukeRefsKeep = [binutils python3 python3-pefile python3-pyelftools];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd systemd-${version}
        '';
      }
      {
        name = "patch-source";
        script = ''
          AOS_LIBSECCOMP=${libseccomp}
          AOS_KMOD=${kmod}
          . ${./_systemd/patch-source.sh}
        '';
      }
      {
        name = "configure";
        script = ''
          AOS_UKIFY_PYTHON_PATH=${ukifyPythonPath}
          AOS_VERSION=${version}
          AOS_UTIL_LINUX=${util-linux}
          AOS_KMOD=${kmod}
          AOS_LINUX_HEADERS=${linux-headers}
          . ${./_systemd/configure.sh}
        '';
      }
      {
        name = "build";
        script = ''
          ninja -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          AOS_BOOT_INTEGRITY_TARGET=${./aos-boot-integrity-failure.target} \
          AOS_PYTHON3=${python3} \
          AOS_BASH=${bash} \
          AOS_VERITY_ROOT_SETUP_IN=${./aos-systemd-verity-root-setup.sh.in} \
          AOS_BOOT_CREDENTIAL_SEAL_IN=${./aos-systemd-boot-credential-seal.sh.in} \
          "$CONFIG_SHELL" ${./_systemd/install.sh}
        '';
      }
      {
        name = "wrap-runtime-tools";
        script = ''
          AOS_SYSTEMD_RUNTIME_LIBRARY_PATH=${systemdRuntimeLibraryPath} \
          AOS_BASH=${bash} \
          AOS_BINUTILS=${binutils} \
          AOS_UKIFY_PYTHON_PATH=${ukifyPythonPath} \
          AOS_PYTHON3=${python3} \
          "$CONFIG_SHELL" ${./_systemd/wrap-runtime-tools.sh}
        '';
      }
      {
        name = "install-native-platform-tools";
        script = ''
          mkdir -p "$handlers/bin"
          cat > "$handlers/bin/aos-systemd-credential-encrypt" << EOF
          #!${bash}/bin/bash
          exec "${aos-systemd-provider}/bin/aos-systemd-credential-encrypt" \\
            --systemd-creds "$out/bin/systemd-creds" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-systemd-credential-encrypt"

          cat > "$handlers/bin/aos-systemd-boot-platform" << EOF
          #!${bash}/bin/bash
          exec "${aos-systemd-provider}/bin/aos-systemd-boot-platform" \\
            --bootctl "$out/bin/bootctl" \\
            --bless-boot "$out/lib/systemd/systemd-bless-boot" \\
            --mount "${util-linux}/bin/mount" \\
            --systemctl "$out/bin/systemctl" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-systemd-boot-platform"

          cat > "$handlers/bin/aos-systemd-boot-measurements" << EOF
          #!${bash}/bin/bash
          exec "${aos-systemd-provider}/bin/aos-systemd-boot-measurements" \\
            --openssl "${openssl}/bin/openssl" \\
            --objcopy "${pe-tools}/bin/objcopy" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-systemd-boot-measurements"

        '';
      }
      {
        name = "install-native-image-stage";
        script = ''
          mkdir -p "$handlers/bin"
          cat > "$handlers/bin/aos-systemd-image-stage" << EOF
          #!${bash}/bin/bash
          exec "${aos-systemd-provider}/bin/aos-systemd-image-stage" \\
            --mount "${util-linux}/bin/mount" \\
            --umount "${util-linux}/bin/umount" \\
            --blkid "${util-linux}/sbin/blkid" \\
            --veritysetup "${cryptsetup}/sbin/veritysetup" \\
            --nix-store "${nix}/bin/nix-store" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-systemd-image-stage"
        '';
      }
      {
        name = "install-native-network-handler";
        script = ''
          mkdir -p "$handlers/libexec" "$handlers/bin"
          cp ${./_systemd-abilities/network-handler.py} "$handlers/libexec/aos-network-handler.py"
          cat > "$handlers/bin/aos-network-handler" << EOF
          #!${bash}/bin/bash
          exec "${python3}/bin/python3" "$handlers/libexec/aos-network-handler.py" \\
            --systemctl "$out/bin/systemctl" \\
            --wait-online "$out/lib/systemd/systemd-networkd-wait-online" \\
            --unit-directory "$out/lib/systemd/system" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-network-handler"
        '';
      }
      {
        name = "install-native-service-handler";
        script = ''
          mkdir -p "$handlers/libexec" "$handlers/bin"
          cp ${./_systemd-abilities/service-handler.py} "$handlers/libexec/aos-service-handler.py"
          cp ${./_systemd-abilities/aos_service_resources.py} "$handlers/libexec/aos_service_resources.py"
          cp ${./_systemd-abilities/aos_service_storage.py} "$handlers/libexec/aos_service_storage.py"
          cat > "$handlers/bin/aos-service-handler" << EOF
          #!${bash}/bin/bash
          export PYTHONPATH="$handlers/libexec"
          exec "${python3}/bin/python3" -B "$handlers/libexec/aos-service-handler.py" \\
            --systemctl "$out/bin/systemctl" \\
            --true-executable "${coreutils}/bin/true" \\
            --flock-executable "${util-linux}/bin/flock" \\
            --mac-condition-executable "$handlers/bin/aos-service-handler" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-service-handler"

          cp ${./_systemd-abilities/bootstrap-provider.py} "$handlers/libexec/aos-systemd-bootstrap.py"
          cat > "$handlers/bin/aos-systemd-bootstrap" << EOF
          #!${bash}/bin/bash
          export PYTHONPATH="$handlers/libexec"
          exec "${python3}/bin/python3" -B "$handlers/libexec/aos-systemd-bootstrap.py" \\
            --nix-store "${nix}/bin/nix-store" \\
            --nix-hash "${nix}/bin/nix-hash" \\
            --group-renderer "$handlers/bin/aos-systemd-native-resources" \\
            --true-executable "${coreutils}/bin/true" \\
            --flock-executable "${util-linux}/bin/flock" \\
            --mac-condition-executable "$handlers/bin/aos-service-handler" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-systemd-bootstrap"
        '';
      }
      {
        name = "install-native-resource-handler";
        script = ''
          mkdir -p "$handlers/bin"
          cat > "$handlers/bin/aos-systemd-native-resources" << EOF
          #!${bash}/bin/bash
          exec "${aos-systemd-provider}/bin/aos-systemd-native-resource-provider" \\
            --systemd-creds "$out/bin/systemd-creds" \\
            --login-shell "${identityShells.login}" \\
            --nologin-shell "${identityShells.nologin}" \\
            "\$@"
          EOF
          chmod +x "$handlers/bin/aos-systemd-native-resources"
        '';
      }
      {
        name = "verify-runtime-configuration-paths";
        script = ''
          AOS_CRYPTSETUP=${cryptsetup} \
          AOS_FORBIDDEN_TOOLS="${lib.concatStringsSep " " (map toString [python3 cpio dosfstools erofs-utils fakeroot mtools aos-recovery pe-tools])}" \
          AOS_NIX=${nix} \
          AOS_IS_CROSS=${
            if stdenv.isCross
            then "1"
            else "0"
          } \
          "$CONFIG_SHELL" ${./_systemd/verify-runtime-paths.sh}
        '';
      }
    ];

    meta = {
      description = "systemd — system and service manager for Linux";
      homepage = "https://systemd.io";
      license = "LGPL-2.1-or-later";
    };
  }
