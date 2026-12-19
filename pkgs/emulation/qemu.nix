##! qemu — Headless virtual machines and Linux process emulation
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  bash,
  perl,
  pkg-config,
  meson,
  ninja,
  binutils,
  python3,
  python3-pygdbmi,
  setuptools,
  distlib,
  glib,
  pixman,
  zlib,
  libslirp,
  samba-smbd,
  dtc,
  blake3-c,
  libcap-ng,
  libseccomp,
  libusb1,
  libgcrypt,
  gnutls,
  fuse3,
  gcc-libs,
  libisoburn,
  mtools,
  socat,
  coreutils ? null,
  diffutils ? null,
  e2fsprogs ? null,
  fakeroot ? null,
  findutils ? null,
  gawk ? null,
  grep ? null,
  iproute2 ? null,
  kmod ? null,
  linux ? null,
  sed ? null,
  util-linux ? null,
  stdenv,
  zstd,
  buildPackages,
  pname ? "qemu",
  smokeTest ? null,
  enablePlugins ? false,
  applyCruciblePatch ? false,
  enableLinuxUser ? pname == "qemu" && stdenv.hostPlatform.isLinux,
  testOnlyNonDistributable ? false,
  fullUpstreamTestSuiteOnly ? false,
  focusedUpstreamTest ? null,
  qemuTestRunner ? null,
  atomicPatch ? import ./qemu-patches/_atomic-patch.nix,
}: let
  _testArtifactPolicy =
    if testOnlyNonDistributable && !applyCruciblePatch
    then throw "test-only QEMU artifacts require the tracked Crucible atomic patch"
    else null;
  _focusedTestPolicy =
    if focusedUpstreamTest != null && (!fullUpstreamTestSuiteOnly || focusedUpstreamTest != "io-qcow2-108")
    then throw "the focused QEMU diagnostic requires the full test VM and selects only io-qcow2-108"
    else null;
  _fullTestSuitePolicy =
    if fullUpstreamTestSuiteOnly && (!applyCruciblePatch || !testOnlyNonDistributable)
    then throw "the full patched-QEMU test suite must be a non-distributable Crucible test artifact"
    else null;
  fullTestVmInputs = {
    inherit
      coreutils
      diffutils
      e2fsprogs
      fakeroot
      findutils
      gawk
      grep
      iproute2
      kmod
      linux
      sed
      util-linux
      ;
  };
  missingFullTestVmInputs =
    builtins.filter
    (name: fullTestVmInputs.${name} == null)
    (builtins.attrNames fullTestVmInputs);
  _fullTestVmPolicy =
    if fullUpstreamTestSuiteOnly && (stdenv.isCross || !stdenv.hostPlatform.isLinux)
    then throw "the full patched-QEMU test suite requires a native Linux KVM builder"
    else if fullUpstreamTestSuiteOnly && missingFullTestVmInputs != []
    then
      throw "the full patched-QEMU test suite requires explicit VM inputs: ${
        builtins.concatStringsSep ", " missingFullTestVmInputs
      }"
    else if fullUpstreamTestSuiteOnly && qemuTestRunner == null
    then throw "the full patched-QEMU test suite requires an explicit generic QEMU runner"
    else null;
  version = atomicPatch.qemuVersion;
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;

  # The Crucible check phase executes the built target programs, so a cross
  # build would run them under the build machine's user-mode emulator. Upstream
  # linux-user fork handling (still present in QEMU 11.1.1) drops the parent's
  # other vCPUs from the child's CPU list but leaves their indices registered
  # with the TCG plugin core. When the fork child of a multithreaded process
  # starts a thread, the new vCPU reuses such an index, and a plugin-enabled
  # emulator aborts in qemu_plugin_vcpu_init__async before the program under
  # test runs. Every GLib trap subprocess, libqtest launch, and hot-fork case
  # here forks from a process that already runs QEMU's call_rcu thread, and
  # QEMU's RCU atfork child handler restarts that thread. The emulator defect,
  # not the patch set, would decide those results, so only native builds run
  # the Crucible checks and install their evidence.
  runCrucibleChecks =
    applyCruciblePatch && !fullUpstreamTestSuiteOnly && !stdenv.isCross;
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
  buildPygdbmi =
    if stdenv.isCross
    then buildPackages.python3-pygdbmi
    else python3-pygdbmi;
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
  buildPerl =
    if stdenv.isCross
    then buildPackages.perl
    else perl;
  buildGnutls =
    if stdenv.isCross
    then buildPackages.gnutls
    else gnutls;
  buildLibisoburn =
    if stdenv.isCross
    then buildPackages.libisoburn
    else libisoburn;
  buildMtools =
    if stdenv.isCross
    then buildPackages.mtools
    else mtools;
  buildSocat =
    if stdenv.isCross
    then buildPackages.socat
    else socat;
  buildZstd =
    if stdenv.isCross
    then buildPackages.zstd
    else zstd;
  fullUpstreamTestTools = [
    buildPygdbmi
    buildBash
    buildPerl
    buildGnutls
    buildLibisoburn
    buildMtools
    buildSocat
    buildZstd
  ];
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
  patchDir = ./qemu-patches;
  atomicPatchPath = patchDir + "/${atomicPatch.file}";
  atomicPatchHash = let
    actual = builtins.hashFile "sha256" atomicPatchPath;
  in
    if actual == atomicPatch.sha256
    then actual
    else throw "QEMU atomic patch hash drifted: ${actual}";
  patchBranchBundleHash = let
    actual = builtins.hashFile "sha256" atomicPatch.bundle;
  in
    if actual == atomicPatch.bundleSha256
    then actual
    else throw "QEMU patch branch bundle hash drifted: ${actual}";
  atomicPatchCommit = {
    inherit
      (atomicPatch)
      file
      commit
      tree
      subject
      ;
  };
  patchBranchMaterial = builtins.toJSON {
    inherit
      (atomicPatch)
      branchRef
      branchModel
      bundleSha256
      baseCommit
      baseTree
      ;
    inherit atomicPatchCommit;
  };
  patchBranchMaterialHash = builtins.hashString "sha256" patchBranchMaterial;
  qemuNixHash = builtins.hashFile "sha256" ./qemu.nix;
  thoroughTestInventory = ../../tests/crucible/qemu-thorough-test-inventory.txt;
  testInventoryValidator = ../../tests/crucible/qemu-test-inventory.py;
  io108Diagnostic = ../../tests/crucible/qemu-io108-diagnostic.py;
  thoroughTestCount = builtins.length (
    builtins.filter (name: name != "")
    (lib.splitString "\n" (builtins.readFile thoroughTestInventory))
  );
  shmemLib = builtins.readFile ../../crates/crucible/crucible-qemu-shmem/src/lib.rs;
  shmemGeneratedHeader = ../../crates/crucible/crucible-qemu-shmem/include/crucible_shmem_abi.h;
  shmemHeaderInstallPath = "include/aos/crucible/crucible_shmem_abi.h";
  shmemHeaderHash = builtins.hashFile "sha256" shmemGeneratedHeader;
  qemuSimCapability =
    if applyCruciblePatch
    then "qemu-crucible"
    else "none";
  firstLineWith = label: prefix: content: let
    matches = builtins.filter (line: lib.hasPrefix prefix line) (lib.splitString "\n" content);
  in
    if matches == []
    then throw "qemu-crucible package failed to read ${label}"
    else builtins.head matches;
  shmemAbiVersion =
    lib.removeSuffix ";"
    (lib.removePrefix "pub const ABI_VERSION: u32 = " (
      firstLineWith "Crucible shmem ABI version" "pub const ABI_VERSION: u32 = " shmemLib
    ));
  shmemAbi = "crucible-shmem-abi-v${shmemAbiVersion}";
  pluginFlag =
    if enablePlugins
    then "--enable-plugins"
    else "--disable-plugins";
  # The stock Linux package also executes foreign build tools. Keep Crucible's
  # system-emulator target set and its inertness reference unchanged.
  qemuTargetFlag =
    if enableLinuxUser
    then "--target-list=x86_64-softmmu,aarch64-softmmu,i386-linux-user,x86_64-linux-user,aarch64-linux-user,riscv64-linux-user"
    else "--target-list=x86_64-softmmu,aarch64-softmmu";
  qemuTargetList = lib.removePrefix "--target-list=" qemuTargetFlag;
  sambaSmbdExecutable = "sbin/smbd";
  sambaSmbdConfigureFlag = "--smbd=${samba-smbd}/${sambaSmbdExecutable}";
  normalizeSambaSmbdConfigureFlag = executable: flag:
    if !lib.hasPrefix "--smbd=" flag
    then flag
    else if !isDarwinCross && flag == "--smbd=${samba-smbd}/${executable}"
    then "--smbd=@aos-samba-smbd@/${executable}"
    else throw "unexpected QEMU smbd configure flag: ${flag}";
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
      pluginFlag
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
    # Mach-O executables use Darwin's platform-default PIE model.  QEMU's
    # generic probe passes `-pie` under `-Werror`, which Clang correctly
    # rejects there as an unused ELF-style command-line option.
    ++ lib.optional (!isDarwinCross) "--enable-pie";
  qemuConfigureIdentityFlags =
    map (normalizeSambaSmbdConfigureFlag sambaSmbdExecutable) qemuConfigureFlags;
  qemuConfigureFlagsMaterial = builtins.concatStringsSep "\n" qemuConfigureFlags;
  sambaSmbdRecipeHash = builtins.hashString "sha256" ''
    samba.nix=${builtins.hashFile "sha256" ../networking/samba.nix}
    samba-smbd.nix=${builtins.hashFile "sha256" ../networking/samba-smbd.nix}
    samba-cross/heimdal-build-tools.nix=${builtins.hashFile "sha256" ../networking/_samba-cross/heimdal-build-tools.nix}
    samba-cross/aarch64-linux.answers=${builtins.hashFile "sha256" ../networking/_samba-cross/aarch64-linux.answers}
  '';
  sambaSmbdVersion = lib.optionalString (!isDarwinCross) samba-smbd.version;
  sambaSmbdSourceHash = lib.optionalString (!isDarwinCross) samba-smbd.src.outputHash;
  sambaSmbdSourceHashAlgo =
    lib.optionalString (!isDarwinCross) samba-smbd.src.outputHashAlgo;
  qemuConfigureIdentityMaterial = ''
    ${builtins.concatStringsSep "\n" qemuConfigureIdentityFlags}
    ${lib.optionalString (!isDarwinCross) ''
      samba_smbd_version=${sambaSmbdVersion}
      samba_smbd_source_hash_algo=${sambaSmbdSourceHashAlgo}
      samba_smbd_source_hash=${sambaSmbdSourceHash}
      samba_smbd_recipe_hash=${sambaSmbdRecipeHash}
      samba_smbd_executable=${sambaSmbdExecutable}
    ''}
  '';
  qemuConfigureFlagsHash = builtins.hashString "sha256" qemuConfigureIdentityMaterial;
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
    ++ lib.optional applyCruciblePatch blake3-c
    ++ lib.optional stdenv.hostPlatform.isLinux gcc-libs;
  qemuRuntimeRpath = builtins.concatStringsSep ":" (map (dependency: "${dependency}/lib") qemuRuntimeDeps);
  fullUpstreamTestGuestRoots =
    [
      gnumake
      pkg-config
      meson
      ninja
      python3
      setuptools
      distlib
      glib.dev
      glib.tools
      coreutils
      diffutils
      findutils
      gawk
      grep
      iproute2
      kmod
      sed
      util-linux
      linux
      stdenv.cc
    ]
    ++ stdenv.initialPath
    ++ qemuRuntimeDeps
    ++ fullUpstreamTestTools;
  fullUpstreamTestGuestPath = builtins.concatStringsSep ":" (
    builtins.concatMap (dependency: [
      "${dependency}/bin"
      "${dependency}/sbin"
    ])
    fullUpstreamTestGuestRoots
  );
  fullUpstreamTestGuestGraph =
    lib.concatLists
    (lib.imap (index: dependency: [
        "qemu-full-test-closure-${builtins.toString index}"
        dependency
      ])
      fullUpstreamTestGuestRoots);
  fullUpstreamTestHarnessMutationMaterial = ''
    ${lib.optionalString (focusedUpstreamTest != null) ''
      diagnostic_selection=${focusedUpstreamTest}
      diagnostic_helper_sha256=${builtins.hashFile "sha256" io108Diagnostic}
    ''}
    mutation_version=2
    mutation_scope=post-build-test-harness-only
    temp_root=$TMPDIR
    qemu_machine_temp_policy=explicit-environment
    migration_stress_temp_policy=explicit-environment
    vfio_guest_temp_policy=/tmp
    guest_shebang_allowlist=tests/functional/aarch64/test_device_passthrough.py:20,60:/bin/bash;tests/lcitool/libvirt-ci/lcitool/ansible/playbooks/update/templates/gitlab-runner.j2:1:/bin/sh
    remaining_var_tmp_allowlist=tests/docker/Makefile.include:container-mount-only
    meson_thorough_report=build/meson-logs/check-report-thorough-thorough.junit.xml
    meson_runner=all-configured-tests:thorough:no-rebuild
    test_shebang_scope=all-files-under-tests-python-scripts
    test_python=build/pyvenv/bin/python3
    test_perl=${buildPerl}/bin/perl
    test_shell=${buildBash}/bin/bash
    ${lib.optionalString fullUpstreamTestSuiteOnly ''
      test_certtool=${buildGnutls}/bin/certtool
      test_mformat=${buildMtools}/bin/mformat
      test_socat=${buildSocat}/bin/socat
      test_xorriso=${buildLibisoburn}/bin/xorriso
      test_zstd=${buildZstd}/bin/zstd
      test_inventory_sha256=${builtins.hashFile "sha256" thoroughTestInventory}
      test_inventory_validator_sha256=${builtins.hashFile "sha256" testInventoryValidator}
    ''}
  '';
  fullUpstreamTestHarnessMutationHash =
    builtins.hashString "sha256" fullUpstreamTestHarnessMutationMaterial;
  qemuBuildIdentityMaterial = ''
    qemu_package=${pname}
    qemu_version=${version}
    qemu_source_hash=${atomicPatch.qemuSourceHash}
    qemu_nix_hash=${qemuNixHash}
    qemu_configure_flags_hash=${qemuConfigureFlagsHash}
    qemu_configure_target_list=${qemuTargetList}
    qemu_atomic_patch_hash=${atomicPatchHash}
    qemu_patch_branch_ref=${atomicPatch.branchRef}
    qemu_patch_branch_model=${atomicPatch.branchModel}
    qemu_patch_branch_bundle_hash=${patchBranchBundleHash}
    qemu_patch_branch_base_commit=${atomicPatch.baseCommit}
    qemu_patch_branch_base_tree=${atomicPatch.baseTree}
    qemu_patch_branch_head_commit=${atomicPatch.commit}
    qemu_patch_branch_material_hash=${patchBranchMaterialHash}
    qemu_plugins_enabled=${
      if enablePlugins
      then "true"
      else "false"
    }
    qemu_crucible_atomic_patch_applied=${
      if applyCruciblePatch
      then "true"
      else "false"
    }
    qemu_sim_capability=${qemuSimCapability}
    qemu_shmem_abi_version=${shmemAbiVersion}
    qemu_shmem_abi=${shmemAbi}
    qemu_shmem_header=${shmemHeaderInstallPath}
    qemu_shmem_header_hash=${shmemHeaderHash}
  '';
  qemuBuildIdentity = builtins.hashString "sha256" qemuBuildIdentityMaterial;
  patchPhase =
    if applyCruciblePatch
    then "      patch --batch --forward --fuzz=0 --no-backup-if-mismatch -p1 < ${atomicPatchPath}\n"
    else "";
in
  assert _focusedTestPolicy == null;
  assert _testArtifactPolicy == null;
  assert _fullTestSuitePolicy == null;
  assert _fullTestVmPolicy == null;
    mkDerivation {
      platformSupport =
        if pname == "qemu"
        then {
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
        }
        else {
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
          ];
          target = [];
          role = "build-input";
        };
      smokeTest =
        if smokeTest != null
        then smokeTest
        else
          lib.qualification.commandProbe {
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

      inherit pname;
      # QEMU permits deprecated interface removal without a major-version bump.
      # https://www.qemu.org/docs/master/about/deprecated.html
      version = "=${version}";

      # The complete native build script exceeds Linux's 128 KiB argument cap.
      passBuildScriptAsFile = true;

      src = fetchurl {
        urls = [
          "https://download.qemu.org/qemu-${version}.tar.xz"
        ];
        hash = atomicPatch.qemuSourceHash;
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
          ++ lib.optionals fullUpstreamTestSuiteOnly fullUpstreamTestTools
          ++ lib.optional isDarwinCross darwinSigner
        else
          [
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
          ]
          ++ lib.optionals fullUpstreamTestSuiteOnly (
            fullUpstreamTestTools
            ++ [
              e2fsprogs
              fakeroot
              qemuTestRunner
            ]
          );
      runtimeDeps = qemuRuntimeDeps ++ lib.optional enableLinuxUser bash;
      propagatedDeps = [];
      exportReferencesGraph =
        if fullUpstreamTestSuiteOnly
        then fullUpstreamTestGuestGraph
        else [];
      requiredSystemFeatures = lib.optional fullUpstreamTestSuiteOnly "kvm";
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
            mkdir -p include/aos/crucible
            cp ${shmemGeneratedHeader} include/aos/crucible/crucible_shmem_abi.h
            grep -q '#define CRUCIBLE_SHMEM_ABI_VERSION ${shmemAbiVersion}u' \
              include/aos/crucible/crucible_shmem_abi.h
            cat > "$TMPDIR/qemu-crucible-shmem-abi-probe.c" <<'EOF'
            #include <aos/crucible/crucible_shmem_abi.h>

            #ifndef CRUCIBLE_SHMEM_ABI_VERSION
            #error "qemu-crucible generated shmem header must expose an ABI version"
            #endif

            #if CRUCIBLE_SHMEM_ABI_VERSION != CRUCIBLE_EXPECTED_SHMEM_ABI_VERSION
            #error "qemu-crucible generated shmem header ABI version drifted"
            #endif

            CRUCIBLE_SHMEM_STATIC_ASSERT(
                sizeof(crucible_shmem_region_header) == CRUCIBLE_SHMEM_REGION_HEADER_SIZE,
                "qemu-crucible region header layout");
            CRUCIBLE_SHMEM_STATIC_ASSERT(
                offsetof(crucible_shmem_frame_entry, data) == CRUCIBLE_SHMEM_FRAME_ENTRY_DATA_OFFSET,
                "qemu-crucible frame data offset");

            int qemu_crucible_shmem_abi_probe(void)
            {
                return (int)CRUCIBLE_SHMEM_ABI_VERSION;
            }
            EOF
            cc -std=c11 -Iinclude \
              -DCRUCIBLE_EXPECTED_SHMEM_ABI_VERSION=${shmemAbiVersion} \
              -c "$TMPDIR/qemu-crucible-shmem-abi-probe.c" \
              -o "$TMPDIR/qemu-crucible-shmem-abi-probe.o"
            ${patchPhase}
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
            export PYTHONPATH="${lib.optionalString fullUpstreamTestSuiteOnly "${buildPygdbmi}/lib/python3.14/site-packages:"}$pip_wheel:${buildSetuptools}/lib/python3.14/site-packages/setuptools/_vendor:${buildMeson}/lib/python3/site-packages:${buildDistlib}/lib/python3.14/site-packages:${buildSetuptools}/lib/python3.14/site-packages''${PYTHONPATH:+:$PYTHONPATH}"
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
              --extra-cflags='-DQEMU_CRUCIBLE_BUILD_ID="${qemuBuildIdentity}" -DQEMU_CRUCIBLE_ATOMIC_PATCH_HASH="${atomicPatchHash}" -DQEMU_CRUCIBLE_SHMEM_HEADER_HASH="${shmemHeaderHash}"${lib.optionalString isDarwinCross " -D__MAC_OS_X_VERSION_MIN_REQUIRED=110000 -D__MAC_OS_X_VERSION_MAX_ALLOWED=150000"}' \
              ${qemuConfigureFlagsScript}

            ${lib.optionalString (!isDarwinCross) ''
              test -x ${samba-smbd}/sbin/smbd
              grep -F '#define CONFIG_SMBD_COMMAND "${samba-smbd}/sbin/smbd"' \
                build/config-host.h
            ''}
            ${lib.optionalString fullUpstreamTestSuiteOnly ''
              # Check names as well as cardinality before compiling the suite.
              # The reviewed inventory is independent of this configure run.
              (
                cd build
                ./pyvenv/bin/meson test --no-rebuild --setup thorough --list
              ) > build/qemu-thorough.inventory
              ${buildPython}/bin/python3 ${testInventoryValidator} configured \
                ${thoroughTestInventory} build/qemu-thorough.inventory \
                --introspection build/meson-info/intro-tests.json
              cp ${thoroughTestInventory} qemu-thorough-test-inventory.txt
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
            ${
              if focusedUpstreamTest != null
              then ''
                ${buildNinja}/bin/ninja -C build -j$NIX_BUILD_CORES \
                  qemu-img qemu-io qemu-nbd \
                  storage-daemon/qemu-storage-daemon qemu-system-x86_64
                make -C build Makefile.mtest
              ''
              else "make -j$NIX_BUILD_CORES"
            }
          '';
        }
        {
          name = "full-upstream-test-suite";
          script =
            if fullUpstreamTestSuiteOnly
            then ''
              set -eu

              # Configure and compile from the same patched source as the
              # shipped binary. Only after that build is complete, make the
              # upstream test harness hermetic and record every changed test
              # input independently from qemuBuildIdentity.
              suite_tmp_root="$TMPDIR/qemu-full-upstream-test-suite"
              mkdir -p "$suite_tmp_root"
              export TMPDIR="$suite_tmp_root"

              mutation_manifest=full-upstream-test-suite.mutations.tsv
              printf 'kind\tpath\tbefore_sha256\tafter_sha256\tbefore\tafter\n' \
                > "$mutation_manifest"

              for temp_helper in \
                python/qemu/machine/machine.py \
                python/qemu/machine/qtest.py \
                tests/functional/x86_64/test_acpi_bits.py; do
                test "$(grep -Fc 'base_temp_dir: str = "/var/tmp",' "$temp_helper")" -eq 1
                before_hash=$(sha256sum "$temp_helper" | cut -d ' ' -f 1)
                sed -i \
                  's|base_temp_dir: str = "/var/tmp",|base_temp_dir: str = os.environ["TMPDIR"],|' \
                  "$temp_helper"
                after_hash=$(sha256sum "$temp_helper" | cut -d ' ' -f 1)
                printf 'temp-default\t%s\t%s\t%s\t%s\t%s\n' \
                  "$temp_helper" "$before_hash" "$after_hash" \
                  'base_temp_dir: str = "/var/tmp",' \
                  'base_temp_dir: str = os.environ["TMPDIR"],' \
                  >> "$mutation_manifest"
              done

              constructor_file=tests/functional/qemu_test/testcase.py
              constructor_before='tmp_vm = QEMUMachine(self.qemu_bin)'
              constructor_after='tmp_vm = QEMUMachine(self.qemu_bin, base_temp_dir=os.environ["TMPDIR"])'
              test "$(grep -Fc "$constructor_before" "$constructor_file")" -eq 1
              before_hash=$(sha256sum "$constructor_file" | cut -d ' ' -f 1)
              sed -i "s|$constructor_before|$constructor_after|" "$constructor_file"
              after_hash=$(sha256sum "$constructor_file" | cut -d ' ' -f 1)
              printf 'temp-constructor\t%s\t%s\t%s\t%s\t%s\n' \
                "$constructor_file" "$before_hash" "$after_hash" \
                "$constructor_before" "$constructor_after" \
                >> "$mutation_manifest"

              migration_helper=tests/migration-stress/guestperf/engine.py
              test "$(grep -Fc '/var/tmp/' "$migration_helper")" -eq 3
              before_hash=$(sha256sum "$migration_helper" | cut -d ' ' -f 1)
              sed -i \
                -e 's|uri = "unix:/var/tmp/qemu-migrate-%d.migrate" % os.getpid()|uri = "unix:" + os.path.join(os.environ["TMPDIR"], "qemu-migrate-%d.migrate" % os.getpid())|' \
                -e 's|dstmonaddr = "/var/tmp/qemu-dst-%d-monitor.sock" % os.getpid()|dstmonaddr = os.path.join(os.environ["TMPDIR"], "qemu-dst-%d-monitor.sock" % os.getpid())|' \
                -e 's|srcmonaddr = "/var/tmp/qemu-src-%d-monitor.sock" % os.getpid()|srcmonaddr = os.path.join(os.environ["TMPDIR"], "qemu-src-%d-monitor.sock" % os.getpid())|' \
                "$migration_helper"
              after_hash=$(sha256sum "$migration_helper" | cut -d ' ' -f 1)
              printf 'temp-helper\t%s\t%s\t%s\t%s\t%s\n' \
                "$migration_helper" "$before_hash" "$after_hash" \
                'three host socket paths under /var/tmp' \
                'three host socket paths under os.environ["TMPDIR"]' \
                >> "$mutation_manifest"

              # This functional test names a guest temporary file. Keep that
              # guest path independent of the forbidden host /var/tmp fallback
              # so the executable test inventory contains no ambiguous use.
              vfio_test=tests/functional/x86_64/test_vfio_user_client.py
              test "$(grep -Fc '/var/tmp/gpio.out' "$vfio_test")" -eq 3
              before_hash=$(sha256sum "$vfio_test" | cut -d ' ' -f 1)
              sed -i 's|/var/tmp/gpio.out|/tmp/gpio.out|g' "$vfio_test"
              after_hash=$(sha256sum "$vfio_test" | cut -d ' ' -f 1)
              printf 'guest-temp-path\t%s\t%s\t%s\t%s\t%s\n' \
                "$vfio_test" "$before_hash" "$after_hash" \
                '/var/tmp/gpio.out' '/tmp/gpio.out' \
                >> "$mutation_manifest"

              test_python="$PWD/build/pyvenv/bin/python3"
              test -x "$test_python"
              "$test_python" -c 'import qemu.qmp'
              test -x ${buildPerl}/bin/perl
              test -x ${buildBash}/bin/bash
              test "$(command -v certtool)" = ${buildGnutls}/bin/certtool
              test "$(command -v mformat)" = ${buildMtools}/bin/mformat
              test "$(command -v socat)" = ${buildSocat}/bin/socat
              test "$(command -v xorriso)" = ${buildLibisoburn}/bin/xorriso
              test "$(command -v zstd)" = ${buildZstd}/bin/zstd
              # First-line scripts in these trees run on the build host or are
              # sourced by its test runner. Python entry points must retain the
              # configured QEMU environment, including its vendored qemu.qmp
              # wheel. The one guest configuration template is excluded here
              # and asserted below with guest paths.
              find tests python scripts -type f \
                -exec grep -IlE '^#![[:space:]]*(/usr/bin/env|/usr/bin/python3|/bin/bash|/bin/sh)' {} + \
                | LC_ALL=C sort \
                | while IFS= read -r test_script; do
                  if test "$test_script" = \
                    tests/lcitool/libvirt-ci/lcitool/ansible/playbooks/update/templates/gitlab-runner.j2; then
                    continue
                  fi
                  first_line=$(head -n 1 "$test_script")
                  case "$first_line" in
                    '#!/usr/bin/env python3'|'#! /usr/bin/env python3'|'#!/usr/bin/python3')
                      replacement="#!$test_python"
                      ;;
                    '#!/usr/bin/env python')
                      replacement="#!$test_python"
                      ;;
                    '#!/usr/bin/env perl')
                      replacement='#!${buildPerl}/bin/perl'
                      ;;
                    '#!/usr/bin/env bash'|'#!/usr/bin/env sh'|'#!/bin/bash'|'#! /bin/bash'|'#!/bin/sh'|'#! /bin/sh')
                      replacement='#!${buildBash}/bin/bash'
                      ;;
                    '#!/bin/bash -e'|'#!/bin/sh -e')
                      replacement='#!${buildBash}/bin/bash -e'
                      ;;
                    *)
                      continue
                      ;;
                  esac

                  before_hash=$(sha256sum "$test_script" | cut -d ' ' -f 1)
                  sed -i "1c$replacement" "$test_script"
                  after_hash=$(sha256sum "$test_script" | cut -d ' ' -f 1)
                  printf 'shebang\t%s\t%s\t%s\t%s\t%s\n' \
                    "$test_script" "$before_hash" "$after_hash" \
                    "$first_line" "$replacement" \
                    >> "$mutation_manifest"
                done

              # The device-passthrough test writes these two scripts into its
              # guest filesystems. They explicitly use Bash features and the
              # guest launch command already requires Bash, so retain a
              # guest-valid /bin/bash instead of an unavailable store path.
              guest_fixture=tests/functional/aarch64/test_device_passthrough.py
              test "$(grep -xc '#!/usr/bin/env bash' "$guest_fixture")" -eq 2
              before_hash=$(sha256sum "$guest_fixture" | cut -d ' ' -f 1)
              sed -i 's|^#!/usr/bin/env bash$|#!/bin/bash|' "$guest_fixture"
              after_hash=$(sha256sum "$guest_fixture" | cut -d ' ' -f 1)
              printf 'guest-payload-shebang\t%s\t%s\t%s\t%s\t%s\n' \
                "$guest_fixture" "$before_hash" "$after_hash" \
                'two embedded #!/usr/bin/env bash guest payloads' \
                'two embedded #!/bin/bash guest payloads' \
                >> "$mutation_manifest"
              guest_template=tests/lcitool/libvirt-ci/lcitool/ansible/playbooks/update/templates/gitlab-runner.j2
              test "$(head -n 1 "$guest_template")" = '#!/bin/sh'
              guest_template_hash=$(sha256sum "$guest_template" | cut -d ' ' -f 1)
              printf 'guest-payload-allowlist\t%s\t%s\t%s\t%s\t%s\n' \
                "$guest_template" "$guest_template_hash" "$guest_template_hash" \
                '#!/bin/sh' '#!/bin/sh; unchanged guest configuration template' \
                >> "$mutation_manifest"

              collect_grep_inventory() {
                inventory_name=$1
                output_path=$2
                grep_options=$3
                pattern=$4
                shift 4

                inventory_status=0
                find "$@" -type f \
                  -exec ${buildBash}/bin/bash -u -c '
                    inventory_name=$1
                    grep_options=$2
                    pattern=$3
                    shift 3

                    grep_status=0
                    grep "$grep_options" "$pattern" "$@" || grep_status=$?
                    case "$grep_status" in
                      0 | 1)
                        ;;
                      *)
                        printf "grep failed while collecting %s (status %s)\n" \
                          "$inventory_name" "$grep_status" >&2
                        exit "$grep_status"
                        ;;
                    esac
                  ' qemu-test-inventory "$inventory_name" \
                  "$grep_options" "$pattern" {} + \
                  | LC_ALL=C sort > "$output_path" \
                  || inventory_status=$?
                if [ "$inventory_status" -ne 0 ]; then
                  echo "failed to collect $inventory_name (status $inventory_status)" >&2
                  exit "$inventory_status"
                fi
              }

              forbidden_shebangs=$TMPDIR/forbidden-test-shebangs
              collect_grep_inventory \
                'forbidden test shebang inventory' "$forbidden_shebangs" \
                -IlE '^#![[:space:]]*(/usr/bin/env|/usr/bin/python3)' \
                tests python scripts
              if test -s "$forbidden_shebangs"; then
                echo 'executable test inputs retain forbidden host interpreter paths:' >&2
                cat "$forbidden_shebangs" >&2
                exit 1
              fi
              guest_shebangs=$TMPDIR/guest-test-shebangs
              expected_guest_shebangs=$TMPDIR/expected-guest-test-shebangs
              collect_grep_inventory \
                'guest-valid test shebang inventory' "$guest_shebangs" \
                -InHE '^#![[:space:]]*/bin/(ba)?sh([[:space:]].*)?$' \
                tests python scripts
              printf '%s\n' \
                'tests/functional/aarch64/test_device_passthrough.py:20:#!/bin/bash' \
                'tests/functional/aarch64/test_device_passthrough.py:60:#!/bin/bash' \
                'tests/lcitool/libvirt-ci/lcitool/ansible/playbooks/update/templates/gitlab-runner.j2:1:#!/bin/sh' \
                > "$expected_guest_shebangs"
              if ! diff -u "$expected_guest_shebangs" "$guest_shebangs"; then
                echo 'guest-valid test shebang inventory drifted' >&2
                exit 1
              fi
              ! grep -F '/var/tmp' \
                python/qemu/machine/machine.py \
                python/qemu/machine/qtest.py \
                tests/functional/x86_64/test_acpi_bits.py \
                tests/functional/qemu_test/testcase.py \
                tests/migration-stress/guestperf/engine.py
              remaining_var_tmp=$TMPDIR/remaining-test-var-tmp
              expected_var_tmp=$TMPDIR/expected-test-var-tmp
              collect_grep_inventory \
                'remaining /var/tmp inventory' "$remaining_var_tmp" \
                -Il '/var/tmp' tests python scripts
              printf '%s\n' tests/docker/Makefile.include > "$expected_var_tmp"
              if ! diff -u "$expected_var_tmp" "$remaining_var_tmp"; then
                echo 'test inputs retain an unclassified /var/tmp path' >&2
                exit 1
              fi
              docker_makefile_hash=$(sha256sum tests/docker/Makefile.include | cut -d ' ' -f 1)
              printf 'allowlist\t%s\t%s\t%s\t%s\t%s\n' \
                tests/docker/Makefile.include \
                "$docker_makefile_hash" "$docker_makefile_hash" \
                '/var/tmp/qemu' 'container mount path; unchanged and not host-executed' \
                >> "$mutation_manifest"
              mutation_manifest_hash=$(sha256sum "$mutation_manifest" | cut -d ' ' -f 1)
              test -n "$mutation_manifest_hash"

              # Preserve the exact configured and compiled tree at the path
              # embedded by Meson. The host filesystem is deliberately only
              # an input to mkfs.ext4; every test executes against the guest's
              # writable ext4 root.
              guest_root="$TMPDIR/qemu-full-test-root"
              mkdir -p \
                "$guest_root/bin" \
                "$guest_root/build" \
                "$guest_root/dev" \
                "$guest_root/dev/pts" \
                "$guest_root/dev/shm" \
                "$guest_root/etc" \
                "$guest_root/nix/store" \
                "$guest_root/proc" \
                "$guest_root/results" \
                "$guest_root/run" \
                "$guest_root/sbin" \
                "$guest_root/sys" \
                "$guest_root/tmp" \
                "$guest_root/var/tmp"
              chmod 1777 "$guest_root/tmp" "$guest_root/var/tmp"

              # exportReferencesGraph files stay in the unpack parent after
              # the QEMU source phase changes into qemu-${version}.
              grep -h '^/nix/store/' ../qemu-full-test-closure-* \
                | LC_ALL=C sort -u > "$TMPDIR/qemu-full-test-closure-paths"
              test -s "$TMPDIR/qemu-full-test-closure-paths"
              while IFS= read -r closure_path; do
                test -e "$closure_path"
                cp -a "$closure_path" "$guest_root/nix/store/"
                test -e "$guest_root$closure_path"
              done < "$TMPDIR/qemu-full-test-closure-paths"

              cp -a "$PWD" "$guest_root/build/qemu-${version}"
              ${lib.optionalString (focusedUpstreamTest != null) ''
                cp ${io108Diagnostic} "$guest_root/qemu-io108-diagnostic.py"
              ''}
              ln -s ${buildBash}/bin/bash "$guest_root/bin/bash"
              ln -s ${buildBash}/bin/bash "$guest_root/bin/sh"

              cat > "$guest_root/etc/passwd" <<'PASSWD'
              root:x:0:0:root:/root:/bin/bash
              nobody:x:65534:65534:Nobody:/:/bin/sh
              PASSWD
              cat > "$guest_root/etc/group" <<'GROUP'
              root:x:0:
              nobody:x:65534:
              GROUP
              cat > "$guest_root/etc/nsswitch.conf" <<'NSSWITCH'
              passwd: files
              group: files
              shadow: files
              hosts: files
              NSSWITCH
              cat > "$guest_root/etc/hosts" <<'HOSTS'
              127.0.0.1 localhost
              ::1 localhost
              HOSTS

              cat > "$guest_root/qemu-full-test-suite" <<'GUEST_TEST'
              #!${buildBash}/bin/bash
              set -eu

              export PATH="/bin:/sbin:${fullUpstreamTestGuestPath}"
              export HOME=/tmp
              # QEMU's functional helpers read TMPDIR when their modules load.
              export TMPDIR=/tmp
              export CONFIG_SHELL=${buildBash}/bin/bash
              export NIX_BUILD_CORES=8
              export PYTHONPATH="${buildPygdbmi}/lib/python3.14/site-packages:${buildPython}/lib/python3.14/ensurepip/_bundled/pip-25.3-py3-none-any.whl:${buildSetuptools}/lib/python3.14/site-packages/setuptools/_vendor:${buildMeson}/lib/python3/site-packages:${buildDistlib}/lib/python3.14/site-packages:${buildSetuptools}/lib/python3.14/site-packages"

              cd /build/qemu-${version}
              test "$PWD" = /build/qemu-${version}
              out=/results/output
              mutation_manifest=full-upstream-test-suite.mutations.tsv
              mutation_manifest_hash=$(sha256sum "$mutation_manifest" | cut -d ' ' -f 1)
              test -n "$mutation_manifest_hash"

              test_python="$PWD/build/pyvenv/bin/python3"
              test -x "$test_python"
              "$test_python" - <<'PYTHON'
              import os
              from pathlib import Path

              probe = Path("build/.aos-ext4-xattr-probe")
              probe.write_bytes(b"ext4-xattr-probe")
              os.setxattr(probe, b"user.aos.qemu-test", b"supported")
              if os.getxattr(probe, b"user.aos.qemu-test") != b"supported":
                  raise SystemExit("ext4 user xattr round trip failed")
              probe.unlink()

              master_fd, slave_fd = os.openpty()
              os.close(master_fd)
              os.close(slave_fd)

              shm_probe = Path("/dev/shm/aos-qemu-test")
              shm_probe.write_bytes(b"posix-shm-probe")
              shm_probe.unlink()
              PYTHON
              build_identity_object=build/libsystem.a.p/plugins_crucible-fault-vmstate.c.o
              test -f "$build_identity_object"
              strings "$build_identity_object" | grep -F -x -q '${qemuBuildIdentity}'
              test -f build/meson-info/intro-tests.json
              test -f build/Makefile.mtest

              # QEMU's generated Make test wrapper invokes Meson with
              # --no-rebuild. Run that configured inventory directly: the
              # test-only shebang rewrites must not regenerate the already
              # compiled build graph in the smaller guest tool closure.
              # Thorough mode includes slow and optional tests. Missing
              # upstream functional assets remain explicit JUnit skips.
              export QEMU_TEST_NO_DOWNLOAD=1
              thorough_junit=build/meson-logs/check-report-thorough-thorough.junit.xml
              (
                cd build
                ./pyvenv/bin/meson test --no-rebuild --setup thorough --list
              ) > full-upstream-test-suite.inventory
              LC_ALL=C sort -o full-upstream-test-suite.inventory \
                full-upstream-test-suite.inventory
              test -s full-upstream-test-suite.inventory
              cmp qemu-thorough-test-inventory.txt full-upstream-test-suite.inventory
              ${lib.optionalString (focusedUpstreamTest != null) ''
                # A diagnostic result records failures without asserting that
                # the complete regression gate passed.
                ${buildPython}/bin/python3 /qemu-io108-diagnostic.py \
                  --source "$PWD" --output "$out"
                mkdir -p "$out/nix-support"
                cp "$mutation_manifest" "$out/test-harness.mutations.tsv"
                cp build/meson-info/intro-tests.json "$out/configured-tests.json"
                cat > "$out/tested-qemu-build-identity.env" <<'DIAGNOSTIC_IDENTITY'
                ${qemuBuildIdentityMaterial}
                qemu_build_id=${qemuBuildIdentity}
                qemu_test_harness_mutation_hash=${fullUpstreamTestHarnessMutationHash}
                DIAGNOSTIC_IDENTITY
                cat > "$out/nix-support/aos-release-policy" <<'DIAGNOSTIC_POLICY'
                policy_version=1
                artifact_role=test-evidence
                standalone_release=false
                release_via=none-test-only
                corresponding_source_required=false
                publishable=false
                DIAGNOSTIC_POLICY
                exit 0
              ''}
              # Thorough migration includes COLO cases whose cumulative run
              # time can exceed Meson's 480-second per-test limit in this VM.
              if (
                cd build
                ./pyvenv/bin/meson test --no-rebuild -t 2 \
                  --setup thorough --num-processes "$NIX_BUILD_CORES" \
                  --verbose --logbase check-report-thorough
              ) > full-upstream-test-suite.log 2>&1; then
                suite_status=0
              else
                suite_status=$?
              fi
              cat full-upstream-test-suite.log
              if [ "$suite_status" -ne 0 ]; then
                # Preserve reports on the results disk before the guest exits.
                # The outer runner extracts them before checking success.
                failure_evidence="$out/share/aos/crucible"
                mkdir -p "$failure_evidence"
                cp full-upstream-test-suite.log full-upstream-test-suite.inventory \
                  "$mutation_manifest" "$failure_evidence/"
                for report_suffix in txt json junit.xml; do
                  report_path="build/meson-logs/check-report-thorough-thorough.$report_suffix"
                  if [ -f "$report_path" ]; then
                    cp "$report_path" "$failure_evidence/"
                  fi
                done
                printf 'FAIL\nmeson_status=%s\n' "$suite_status" > "$out/result"
                echo "QEMU's complete configured Meson tests failed with status $suite_status" >&2
                exit "$suite_status"
              fi

              junit=$thorough_junit
              test -s "$junit"
              ${buildPython}/bin/python3 - "$junit" \
                full-upstream-test-suite.summary \
                full-upstream-test-suite.skipped \
                full-upstream-test-suite.top-level-skipped <<'PYTHON'
              import hashlib
              import sys
              import xml.etree.ElementTree as ET

              junit_path, summary_path, skipped_path, top_skipped_path = sys.argv[1:]
              root = ET.parse(junit_path).getroot()
              cases = list(root.iter("testcase"))
              suites = root.findall("testsuite")

              failed = []
              errored = []
              skipped = []
              for case in cases:
                  name = case.get("name", "<unnamed>")
                  suite = case.get("classname", "<unknown-suite>")
                  qualified_name = f"{suite}::{name}"
                  if case.find("failure") is not None:
                      failed.append(qualified_name)
                  if case.find("error") is not None:
                      errored.append(qualified_name)
                  skip = case.find("skipped")
                  if skip is not None:
                      reason = skip.get("message") or (skip.text or "").strip()
                      reason = " ".join(reason.split()) or "<no-reason>"
                      skipped.append((qualified_name, reason))

              if not cases:
                  raise SystemExit("QEMU test report contains no test cases")
              if not suites:
                  raise SystemExit("QEMU test report contains no test suites")
              if failed or errored:
                  raise SystemExit(
                      "QEMU test report is not green: "
                      f"{len(failed)} failed, {len(errored)} errored"
                  )

              # Meson groups tests without TAP subcases in the common `qemu`
              # suite. Every other suite represents one of the reviewed
              # configured top-level test invocations, even when it contains
              # multiple TAP subcases. The outer validation also joins each
              # actual Meson JSON result to the exact configured names.
              top_level_tests = 0
              top_level_skipped = []
              for suite in suites:
                  suite_name = suite.get("name", "<unnamed-suite>")
                  suite_cases = suite.findall("testcase")
                  if not suite_cases:
                      raise SystemExit(f"QEMU test suite has no cases: {suite_name}")

                  if suite_name == "qemu":
                      top_level_tests += len(suite_cases)
                      top_level_skipped.extend(
                          f"qemu::{case.get('name', '<unnamed>')}"
                          for case in suite_cases
                          if case.find("skipped") is not None
                      )
                  else:
                      top_level_tests += 1
                      if all(case.find("skipped") is not None for case in suite_cases):
                          top_level_skipped.append(suite_name)

              top_level_skipped.sort()
              skip_inventory = "".join(f"{name}\n" for name in top_level_skipped)
              skip_inventory_hash = hashlib.sha256(skip_inventory.encode()).hexdigest()
              if top_level_tests != ${toString thoroughTestCount}:
                  raise SystemExit(
                      "QEMU configured test count drifted: "
                      f"expected ${toString thoroughTestCount}, observed {top_level_tests}"
                  )
              if len(top_level_skipped) != 459:
                  raise SystemExit(
                      "QEMU top-level skip count drifted: "
                      f"expected 459, observed {len(top_level_skipped)}"
                  )
              expected_skip_hash = (
                  "8e7cdfe49aaa3e59335e541af1d6305cd39fea662d04b212c302d42b191d8222"
              )
              if skip_inventory_hash != expected_skip_hash:
                  raise SystemExit(
                      "QEMU top-level skip inventory drifted: "
                      f"expected {expected_skip_hash}, observed {skip_inventory_hash}"
                  )

              passed = top_level_tests - len(top_level_skipped)
              with open(summary_path, "w", encoding="utf-8") as summary:
                  print(f"tests={top_level_tests}", file=summary)
                  print(f"passed={passed}", file=summary)
                  print(f"failed={len(failed)}", file=summary)
                  print(f"errors={len(errored)}", file=summary)
                  print(f"skipped={len(top_level_skipped)}", file=summary)
                  print(f"subtests={len(cases)}", file=summary)
                  print(f"subtests_skipped={len(skipped)}", file=summary)
                  print(f"skip_inventory_sha256={skip_inventory_hash}", file=summary)

              with open(skipped_path, "w", encoding="utf-8") as skipped_file:
                  for qualified_name, reason in sorted(skipped):
                      print(f"{qualified_name}\t{reason}", file=skipped_file)

              with open(top_skipped_path, "w", encoding="utf-8") as top_skipped_file:
                  top_skipped_file.write(skip_inventory)
              PYTHON
              cat full-upstream-test-suite.summary

              mkdir -p "$out/nix-support" "$out/share/aos/crucible"
              cp full-upstream-test-suite.log \
                "$out/share/aos/crucible/full-upstream-test-suite.log"
              cp full-upstream-test-suite.inventory \
                "$out/share/aos/crucible/full-upstream-test-suite.inventory"
              cp full-upstream-test-suite.summary \
                "$out/share/aos/crucible/full-upstream-test-suite.summary"
              cp full-upstream-test-suite.skipped \
                "$out/share/aos/crucible/full-upstream-test-suite.skipped"
              cp full-upstream-test-suite.top-level-skipped \
                "$out/share/aos/crucible/full-upstream-test-suite.top-level-skipped"
              cp "$junit" \
                "$out/share/aos/crucible/full-upstream-test-suite.junit.xml"
              cp build/meson-logs/check-report-thorough-thorough.txt \
                "$out/share/aos/crucible/full-upstream-test-suite.meson-log.txt"
              cp build/meson-logs/check-report-thorough-thorough.json \
                "$out/share/aos/crucible/full-upstream-test-suite.meson-log.json"
              cp build/meson-info/intro-tests.json \
                "$out/share/aos/crucible/configured-tests.json"
              cp build/Makefile.mtest \
                "$out/share/aos/crucible/configured-test-targets.mk"
              cp "$mutation_manifest" \
                "$out/share/aos/crucible/full-upstream-test-suite.mutations.tsv"
              cat > "$out/share/aos/crucible/qemu-test-harness-mutation.env" <<'MUTATION'
              ${fullUpstreamTestHarnessMutationMaterial}
              qemu_test_harness_mutation_hash=${fullUpstreamTestHarnessMutationHash}
              MUTATION
              printf 'mutation_manifest_sha256=%s\n' "$mutation_manifest_hash" \
                >> "$out/share/aos/crucible/qemu-test-harness-mutation.env"

              cat > "$out/share/aos/crucible/qemu-build-identity.env" <<'IDENTITY'
              ${qemuBuildIdentityMaterial}
              qemu_build_id=${qemuBuildIdentity}
              qemu_test_harness_mutation_hash=${fullUpstreamTestHarnessMutationHash}
              IDENTITY
              printf 'qemu_test_harness_manifest_hash=%s\n' "$mutation_manifest_hash" \
                >> "$out/share/aos/crucible/qemu-build-identity.env"
              cat > "$out/result" <<'RESULT'
              PASS
              gate=gate:qemu-full-upstream-test-suite
              attr_path=checks.crucible.phase7.qemuFullUpstreamTestSuite
              upstream_runner=meson-test-no-rebuild
              upstream_target=all-configured-tests
              meson_test_setup=thorough
              selection=all-configured-tests
              functional_asset_policy=no-download
              filesystem=ext4
              execution_environment=qemu-kvm-vm
              outer_qemu=${qemuTestRunner}
              qemu_test_harness_mutation_hash=${fullUpstreamTestHarnessMutationHash}
              qemu_build_id=${qemuBuildIdentity}
              qemu_version=${version}
              qemu_atomic_patch_hash=${atomicPatchHash}
              RESULT
              printf 'qemu_test_harness_manifest_hash=%s\n' "$mutation_manifest_hash" \
                >> "$out/result"
              cat full-upstream-test-suite.summary >> "$out/result"

              cat > "$out/nix-support/aos-release-policy" <<'RELEASE_POLICY'
              policy_version=1
              artifact_role=test-evidence
              standalone_release=false
              release_via=none-test-only
              corresponding_source_required=false
              publishable=false
              RELEASE_POLICY

              (
                cd "$out"
                find . -type f ! -name result-artifacts.sha256 -print0 \
                  | LC_ALL=C sort -z \
                  | xargs -0 sha256sum > result-artifacts.sha256
              )
              GUEST_TEST
              chmod 0555 "$guest_root/qemu-full-test-suite"

              mkdir -p "$guest_root/lib"
              ln -s ${linux}/lib/modules "$guest_root/lib/modules"

              cat > "$guest_root/poweroff.c" <<'POWEROFF_C'
              #include <linux/reboot.h>
              #include <stdio.h>
              #include <sys/reboot.h>
              #include <unistd.h>

              int main(void)
              {
                  sync();
                  if (reboot(LINUX_REBOOT_CMD_POWER_OFF) != 0) {
                      perror("reboot poweroff");
                      return 1;
                  }
                  return 0;
              }
              POWEROFF_C
              cc "$guest_root/poweroff.c" -o "$guest_root/sbin/poweroff"
              rm "$guest_root/poweroff.c"

              cat > "$guest_root/init" <<'INIT'
              #!${buildBash}/bin/bash
              set -eu

              export PATH="/bin:/sbin:${fullUpstreamTestGuestPath}"
              export HOME=/tmp

              mount -t proc proc /proc
              mount -t sysfs sysfs /sys
              mount -t devtmpfs devtmpfs /dev
              # I/O tests use Bash process substitution through /dev/fd.
              ln -s /proc/self/fd /dev/fd
              mkdir -p /dev/pts /dev/shm
              mount -t devpts devpts /dev/pts
              mount -t tmpfs -o mode=1777 tmpfs /dev/shm
              mount -t tmpfs tmpfs /run
              # Migration and VNC tests use guest-local TCP sockets.
              ${iproute2}/sbin/ip link set lo up
              modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null
              test -c /dev/kvm
              mkdir -p /results
              mount -t ext4 /dev/vdb /results

              test_status=0
              /qemu-full-test-suite || test_status=$?
              printf '%s\n' "$test_status" > /results/guest-test-status
              sync
              umount /results

              if [ "$test_status" -eq 0 ]; then
                  echo 'QEMU_FULL_TEST_VM_RESULT:PASS'
              else
                  echo "QEMU_FULL_TEST_VM_RESULT:FAIL:$test_status"
              fi
              sleep 1
              /sbin/poweroff
              INIT
              chmod 0555 "$guest_root/init"

              kernel_config=${linux}/boot/config-${linux.version}
              test -f "$kernel_config"
              for required_kernel_option in \
                CONFIG_DEVTMPFS=y \
                CONFIG_DEVTMPFS_MOUNT=y \
                CONFIG_EXT4_FS=y \
                CONFIG_EXT4_FS_POSIX_ACL=y \
                CONFIG_EXT4_FS_SECURITY=y \
                CONFIG_TMPFS=y \
                CONFIG_TMPFS_POSIX_ACL=y \
                CONFIG_TMPFS_XATTR=y \
                CONFIG_UNIX98_PTYS=y \
                CONFIG_VIRTIO_BLK=y \
                CONFIG_VIRTIO_PCI=y; do
                grep -F -x -q "$required_kernel_option" "$kernel_config"
              done
              grep -E -x -q 'CONFIG_KVM=(y|m)' "$kernel_config"
              grep -E -x -q 'CONFIG_KVM_(INTEL|AMD)=(y|m)' "$kernel_config"

              # mkfs.ext4 materializes sparse inputs, so size from apparent
              # bytes rather than the host filesystem's allocated blocks.
              root_used_kib=$(du -sk --apparent-size "$guest_root" | cut -f 1)
              root_image_mib=$((root_used_kib / 1024 + 10240))
              if [ "$root_image_mib" -lt 12288 ]; then
                root_image_mib=12288
              fi
              if [ "$root_image_mib" -gt 24576 ]; then
                echo "QEMU full-test root image exceeds 24 GiB bound: $root_image_mib MiB" >&2
                exit 1
              fi

              root_image="$TMPDIR/qemu-full-test-root.ext4"
              results_image="$TMPDIR/qemu-full-test-results.ext4"
              ${fakeroot}/bin/fakeroot -- \
                ${e2fsprogs}/sbin/mkfs.ext4 -F -d "$guest_root" \
                -L qemu-full-test-root -m 0 -q \
                "$root_image" "''${root_image_mib}M"
              mkdir -p "$TMPDIR/qemu-full-test-results"
              ${fakeroot}/bin/fakeroot -- \
                ${e2fsprogs}/sbin/mkfs.ext4 -F \
                -d "$TMPDIR/qemu-full-test-results" \
                -L qemu-full-test-results -m 0 -q "$results_image" 1024M

              runner_identity=${qemuTestRunner}/share/aos/crucible/qemu-build-identity.env
              test -f "$runner_identity"
              grep -F -x -q 'qemu_crucible_atomic_patch_applied=false' "$runner_identity"
              grep -F -x -q 'qemu_sim_capability=none' "$runner_identity"
              ! grep -F -x -q 'qemu_build_id=${qemuBuildIdentity}' "$runner_identity"
              test -x ${qemuTestRunner}/bin/qemu-system-x86_64
              test -c /dev/kvm

              kernel_image=${linux}/boot/vmlinuz-${linux.version}
              test -f "$kernel_image"
              serial_log="$TMPDIR/qemu-full-test-vm.serial.log"
              qemu_log="$TMPDIR/qemu-full-test-vm.qemu.log"
              # Bound the whole guest if a test or shutdown stalls.
              if ${coreutils}/bin/timeout -k 30 3600 \
                ${qemuTestRunner}/bin/qemu-system-x86_64 \
                -machine q35,accel=kvm \
                -cpu host \
                -m 16384 \
                -smp 8 \
                -nographic \
                -kernel "$kernel_image" \
                -append 'console=ttyS0 reboot=k panic=1 root=/dev/vda rw rootwait init=/init' \
                -drive file="$root_image",format=raw,if=virtio,cache=unsafe \
                -drive file="$results_image",format=raw,if=virtio,cache=unsafe \
                -no-reboot \
                > "$serial_log" 2> "$qemu_log"; then
                vm_status=0
              else
                vm_status=$?
              fi
              cat -v "$serial_log"
              # Failed guests also carry useful reports. Extract those before
              # status checks, and retain the VM envelope beside the reports.
              mkdir -p "$out" "$TMPDIR/qemu-full-test-retained"
              ${e2fsprogs}/sbin/debugfs \
                -R "rdump /output $TMPDIR/qemu-full-test-retained" "$results_image" >/dev/null
              if [ -d "$TMPDIR/qemu-full-test-retained/output" ]; then
                cp -a "$TMPDIR/qemu-full-test-retained/output/." "$out/"
              fi
              cp "$serial_log" "$qemu_log" "$out/"
              cp "$runner_identity" "$out/qemu-test-vm-runner-identity.env"
              if [ "$vm_status" -ne 0 ]; then
                cat "$qemu_log" >&2
                echo "generic QEMU test VM failed with status $vm_status" >&2
                exit "$vm_status"
              fi
              grep -F -q 'QEMU_FULL_TEST_VM_RESULT:PASS' "$serial_log"
              ! grep -F -q 'QEMU_FULL_TEST_VM_RESULT:FAIL:' "$serial_log"

              guest_test_status=$(${e2fsprogs}/sbin/debugfs \
                -R 'cat /guest-test-status' "$results_image" 2>/dev/null)
              test "$guest_test_status" = 0
              ${lib.optionalString (focusedUpstreamTest != null) ''
                test -s "$out/diagnostic.json"
                grep -F -x -q DIAGNOSTIC "$out/result"
                grep -F -x -q 'qualification=false' "$out/result"
                exit 0
              ''}
              test -s "$out/result"
              grep -F -x -q PASS "$out/result"
              ${buildPython}/bin/python3 ${testInventoryValidator} executed \
                ${thoroughTestInventory} \
                "$out/share/aos/crucible/full-upstream-test-suite.meson-log.json" \
                > "$out/executed-test-coverage"
              grep -F -x -q 'tests=${toString thoroughTestCount}' "$out/result"
              grep -F -x -q 'failed=0' "$out/result"
              grep -F -x -q 'errors=0' "$out/result"
              grep -F -x -q 'skipped=459' "$out/result"
              grep -F -x -q \
                'skip_inventory_sha256=8e7cdfe49aaa3e59335e541af1d6305cd39fea662d04b212c302d42b191d8222' \
                "$out/result"
              grep -F -x -q 'filesystem=ext4' "$out/result"
              grep -F -x -q 'execution_environment=qemu-kvm-vm' "$out/result"
              (
                cd "$out"
                sha256sum -c result-artifacts.sha256
              )

              evidence_dir="$out/share/aos/crucible"
              cp "$serial_log" \
                "$evidence_dir/full-upstream-test-suite.vm-serial.log"
              cp "$qemu_log" \
                "$evidence_dir/full-upstream-test-suite.vm-qemu.log"
              cp "$runner_identity" \
                "$evidence_dir/full-upstream-test-suite.outer-qemu-identity.env"
              (
                cd "$out"
                sha256sum \
                  share/aos/crucible/full-upstream-test-suite.vm-serial.log \
                  share/aos/crucible/full-upstream-test-suite.vm-qemu.log \
                  share/aos/crucible/full-upstream-test-suite.outer-qemu-identity.env \
                  executed-test-coverage \
                  > share/aos/crucible/full-upstream-test-suite.vm-envelope.sha256
                sha256sum -c \
                  share/aos/crucible/full-upstream-test-suite.vm-envelope.sha256
              )
            ''
            else ''
              true
            '';
        }
        {
          name = "check";
          script =
            if runCrucibleChecks
            then ''
              build/tests/unit/test-rcu-list --tap -p /rcu/hot-fork/barrier
              build/tests/unit/test-coroutine --tap -p /locking/co-sleep
              build/tests/unit/test-nested-aio-poll --tap
              build/tests/unit/test-crucible-vfio-timer --tap
              build/tests/unit/test-crucible-vga-blink --tap
              build/tests/unit/test-crucible-rtc-calendar --tap
              build/tests/unit/test-crucible-nvme-phase --tap
              build/tests/unit/test-crucible-cxl-timestamp --tap
              build/tests/unit/test-crucible-xhci-microframe --tap
              build/tests/unit/test-crucible-hpet-phase --tap
              build/tests/unit/test-crucible-ptimer-wide-clock --tap
              build/tests/unit/test-crucible-arm-timer-wide-clock --tap
              build/tests/unit/test-crucible-ich9-aux-wide-clock --tap
              # A nested poll must retain the active BH until callback accounting ends.
              build/tests/unit/test-aio --tap -p /aio/bh/callback-delete/nested
              build/tests/unit/test-aio --tap -p /aio/bh/callback-delete/nested-oneshot
              build/tests/unit/test-aio --tap \
                -p /aio/hot-fork/async-worker-barrier \
                > aio-hot-fork-tests.tap
              cat aio-hot-fork-tests.tap
              # Keep the exact native fixture output with the package; a
              # separate certificate checks named cases, not a boot proxy.
              # Pin GLib's seed so the installed transcript is reproducible.
              timeout -k 5 60 build/tests/unit/test-block-backend --tap \
                --seed=R02S00000000000000000000000000000000 \
                > block-backend-tests.raw.tap
              cat block-backend-tests.raw.tap
              # GLib adds wall-time comments for the bounded negative fork
              # probe. Keep every TAP verdict, but do not put elapsed host
              # time into the reproducible installed evidence.
              sed '/^# slow test .* executed in [0-9.]* secs$/d' \
                block-backend-tests.raw.tap > block-backend-tests.tap
              build/tests/unit/test-crucible-hot-fork-child --tap
              build/tests/unit/test-crucible-hot-fork-coordinator --tap
              # Select exactly one bare-metal system guest. This exercises real
              # TB invalidation, including physical page order and current-TB
              # writes; the extracted page-table provider cannot establish it.
              make -rR -C build/tests/tcg/x86_64-softmmu \
                -f "$PWD/tests/tcg/Makefile.target" SRC_PATH="$PWD" V=1 TIMEOUT=60 \
                QEMU="$PWD/build/qemu-system-x86_64 -L $PWD/pc-bios -accel tcg,thread=single -smp 1" \
                run-self-modifying-code > self-modifying-code.build-run.log 2>&1
              cat self-modifying-code.build-run.log
              cp build/tests/tcg/x86_64-softmmu/self-modifying-code.out \
                self-modifying-code.result
              grep -Fxq 'self-modifying code: passed' self-modifying-code.result
              build/tests/unit/test-vmstate --tap \
                -p /vmstate/subsection/prefix-boundary
              QTEST_QEMU_BINARY="$PWD/build/qemu-system-x86_64" \
                timeout -k 5 60 build/tests/qtest/qmp-cmd-test --tap \
                -p /x86_64/qmp/crucible-adopt-launch-fdsets \
                -p /x86_64/qmp/crucible-reject-replaced-launch-image \
                -p /x86_64/qmp/crucible-reject-extra-launch-fdset \
                -p /x86_64/qmp/crucible-reject-unopened-launch-image \
                -p /x86_64/qmp/crucible-reject-missing-overlay-mode \
                -p /x86_64/qmp/crucible-reject-wrong-overlay-mode \
                -p /x86_64/qmp/crucible-reject-mixed-overlay-images \
                > launch-fdset-qtests.tap
              cat launch-fdset-qtests.tap
              test "$(grep -E -c '^ok [0-9]+ /x86_64/qmp/crucible-' \
                launch-fdset-qtests.tap)" -eq 7
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-adopt-launch-fdsets$' \
                launch-fdset-qtests.tap
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-reject-replaced-launch-image$' \
                launch-fdset-qtests.tap
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-reject-extra-launch-fdset$' \
                launch-fdset-qtests.tap
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-reject-unopened-launch-image$' \
                launch-fdset-qtests.tap
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-reject-missing-overlay-mode$' \
                launch-fdset-qtests.tap
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-reject-wrong-overlay-mode$' \
                launch-fdset-qtests.tap
              grep -E -q '^ok [0-9]+ /x86_64/qmp/crucible-reject-mixed-overlay-images$' \
                launch-fdset-qtests.tap
              build/tests/unit/test-crucible-x86-fingerprint --tap \
                -p /crucible/x86/mmx-empty-tag
              build/tests/unit/test-crucible-acpi-piix-fingerprint --tap \
                --seed=R02S00000000000000000000000000000000 \
                > acpi-fingerprint-tests.tap
              cat acpi-fingerprint-tests.tap
              build/tests/unit/test-crucible-vga-fingerprint --tap \
                --seed=R02S00000000000000000000000000000000 \
                > vga-fingerprint-tests.tap
              cat vga-fingerprint-tests.tap
              build/tests/unit/test-crucible-parallel-fingerprint --tap \
                --seed=R02S00000000000000000000000000000000 \
                > parallel-fingerprint-tests.tap
              cat parallel-fingerprint-tests.tap
              build/tests/unit/test-crucible-fdc-fingerprint --tap \
                --seed=R02S00000000000000000000000000000000 \
                > fdc-fingerprint-tests.tap
              cat fdc-fingerprint-tests.tap
              build/tests/unit/test-crucible-e1000-fingerprint --tap \
                --seed=R02S00000000000000000000000000000000 \
                > e1000-fingerprint-tests.tap
              cat e1000-fingerprint-tests.tap
              test "$(grep -F -x -c \
                '    .crucible_fingerprint_projection = &pci_vga_fingerprint,' \
                hw/display/vga-pci.c)" -eq 1
              test "$(grep -F -x -c \
                '    dc->vmsd = &vmstate_vga_pci;' \
                hw/display/vga-pci.c)" -eq 1
              test "$(grep -F -x -c \
                '    .crucible_fingerprint_projection = &parallel_isa_fingerprint,' \
                hw/char/parallel.c)" -eq 1
              test "$(grep -F -x -c \
                '    dc->vmsd = &vmstate_parallel_isa;' \
                hw/char/parallel.c)" -eq 1
              test "$(grep -F -x -c \
                '    .crucible_fingerprint_projection = &isa_fdc_fingerprint,' \
                hw/block/fdc-isa.c)" -eq 1
              test "$(grep -F -x -c \
                '    dc->vmsd = &vmstate_isa_fdc;' \
                hw/block/fdc-isa.c)" -eq 1
              test "$(grep -F -x -c \
                '    .crucible_fingerprint_projection = &sysbus_fdc_fingerprint,' \
                hw/block/fdc-sysbus.c)" -eq 1
              test "$(grep -F -x -c \
                '    dc->vmsd = &vmstate_sysbus_fdc;' \
                hw/block/fdc-sysbus.c)" -eq 1
              test "$(grep -F -x -c \
                '    .crucible_fingerprint_projection = &e1000_fingerprint,' \
                hw/net/e1000.c)" -eq 1
              test "$(grep -F -x -c \
                '    dc->vmsd = &vmstate_e1000;' \
                hw/net/e1000.c)" -eq 1
              test "$(grep -F -x -c \
                '        if (strcmp(current_accel_name(), "sim") == 0) {' \
                hw/i386/multiboot.c)" -eq 1
              test "$(grep -F -x -c \
                '            mbs.mb_buf = g_malloc0(mb_kernel_size);' \
                hw/i386/multiboot.c)" -eq 1
              test "$(grep -F -x -c \
                '            mbs.mb_buf = g_malloc(mb_kernel_size);' \
                hw/i386/multiboot.c)" -eq 1
              test "$(grep -F -x -c \
                '        !qemu_plugin_request_time_control() ||' \
                tests/tcg/plugins/crucible-fingerprint-observer.c)" -eq 1
              test "$(grep -F -x -c \
                '    qemu_plugin_register_sim_shmem_dispatch_cb(' \
                tests/tcg/plugins/crucible-fingerprint-observer.c)" -eq 1
              python3 tests/qtest/crucible-multiboot-gap.py \
                --qemu build/qemu-system-x86_64 \
                --data-dir pc-bios \
                > multiboot-gap.txt
              cat multiboot-gap.txt
              grep -F -x -q 'multiboot_sim_intersegment_gap_zero=true' \
                multiboot-gap.txt
              build/tests/unit/test-crucible-idle-wait --tap \
                --seed=R02S00000000000000000000000000000000 \
                > idle-wake-tests.tap
              cat idle-wake-tests.tap
              timer_witness_tap_line='# timer_witness generation=1 deadline_ps=500 deadline_tick=900 armed_raw_icount=100 fired_expire_ps=500 fired_virtual_ps=504 fired_raw_icount=100 completed=1 reserved=0'
              test "$(grep -F -x -c "$timer_witness_tap_line" \
                idle-wake-tests.tap)" -eq 1
              grep -F -x "$timer_witness_tap_line" idle-wake-tests.tap \
                > virtual-timer-witness.txt
              {
                printf '%s\n' \
                  'qemu_atomic_patch_hash=${atomicPatchHash}' \
                  'qemu_shmem_header_hash=${shmemHeaderHash}' \
                  'qemu_build_id=${qemuBuildIdentity}'
              } >> virtual-timer-witness.txt
              cat virtual-timer-witness.txt
              make test-plugins
              python3 - <<'PYTHON'
              bios = bytearray(65536)
              bios[-16:-12] = bytes((0xfa, 0xf4, 0xeb, 0xfd))
              with open("idle-wake-bios.bin", "wb") as output:
                  output.write(bios)
              PYTHON
              python3 tests/qtest/crucible-idle-wait-liveness.py \
                --qemu build/qemu-system-x86_64 \
                --plugin build/tests/tcg/plugins/libcrucible-idle-wait-liveness.so \
                --bios idle-wake-bios.bin \
                > idle-wake-liveness.txt
              cat idle-wake-liveness.txt
              for fact in \
                non_sim_rr_switch_quantum_inert=true \
                post_unplug_shutdown_runs=64 \
                control_boundary_runs=8 \
                time_advance_direct_reentry_runs=16 \
                time_advance_reentry_order=work,advance,park \
                time_advance_global_virtual_timer_owner=rr \
                hlt_at_ceiling_runs=16 \
                hlt_at_ceiling_dispatches=1 \
                vmstop_at_ceiling_runs=16 \
                vmstop_at_ceiling_dispatches=1 \
                vmstop_at_ceiling_paused_control_runs=16 \
                already_due_vmstop_at_ceiling_runs=16 \
                already_due_vmstop_at_ceiling_dispatches=1 \
                already_due_vmstop_at_ceiling_paused_control_runs=16 \
                late_ceiling_wake_runs=64 \
                late_ceiling_park_attestations=64 \
                late_ceiling_main_loop_progress_runs=64 \
                late_ceiling_initial_icount=4096 \
                late_ceiling_park_icount=262144 \
                late_ceiling_uncontended_quantums=63 \
                late_ceiling_resumed_icount=266240 \
                late_ceiling_resume_event_order=control,dispatch \
                guest_aio_notify_runs=16 \
                guest_aio_notify_control_icount=4096 \
                guest_aio_notify_event_order=dispatch,control \
                idle_external_ready_runs=16 \
                idle_external_ready_control_before_resume=true \
                active_host_ready_runs=16; do
                test "$(grep -F -x -c "$fact" \
                  idle-wake-liveness.txt)" -eq 1
              done
              python3 tests/qtest/crucible-exact-tb-exit.py \
                --qemu build/qemu-system-x86_64 \
                --plugin build/tests/tcg/plugins/libcrucible-exact-tb-exit.so \
                > exact-tb-exit.txt
              cat exact-tb-exit.txt
              grep -F -x -q 'PASS trap_icount=3 boundary_icount=4' \
                exact-tb-exit.txt
              python3 tests/qtest/crucible-fingerprint-projection.py \
                --qemu build/qemu-system-x86_64 \
                --plugin build/tests/tcg/plugins/libcrucible-fingerprint-observer.so \
                --architecture x86_64 \
                --plugin-quiesced-capture-only \
                > plugin-quiesced-fingerprint.txt
              cat plugin-quiesced-fingerprint.txt
              grep -F -x -q 'plugin_quiesced_capture=true' \
                plugin-quiesced-fingerprint.txt
              python3 - <<'PYTHON'
              import json
              import os
              from pathlib import Path
              import socket
              import subprocess
              import time

              socket_path = "aarch64-sim-pmu.qmp"
              try:
                  os.unlink(socket_path)
              except FileNotFoundError:
                  pass

              qemu = subprocess.Popen(
                  [
                      "build/qemu-system-aarch64",
                      "-machine", "virt",
                      "-accel", "sim",
                      "-cpu", "cortex-a57",
                      "-icount", "shift=0,align=off,sleep=off",
                      "-S",
                      "-display", "none",
                      "-monitor", "none",
                      "-serial", "none",
                      "-qmp", f"unix:{socket_path},server=on,wait=off",
                  ],
                  stdout=subprocess.PIPE,
                  stderr=subprocess.PIPE,
                  text=True,
              )
              stdout = ""
              stderr = ""
              try:
                  deadline = time.monotonic() + 10
                  while True:
                      if qemu.poll() is not None:
                          raise RuntimeError(
                              "AArch64 sim exited before its QMP socket was ready"
                          )
                      client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                      try:
                          client.connect(socket_path)
                          break
                      except (FileNotFoundError, ConnectionRefusedError):
                          client.close()
                          if time.monotonic() >= deadline:
                              raise RuntimeError(
                                  "AArch64 sim did not publish its QMP socket"
                              )
                          time.sleep(0.05)

                  client.settimeout(10)
                  stream = client.makefile("rwb", buffering=0)

                  def receive(expected_id=None):
                      while True:
                          line = stream.readline()
                          if not line:
                              raise RuntimeError("AArch64 sim closed QMP early")
                          message = json.loads(line)
                          if expected_id is None or message.get("id") == expected_id:
                              return message

                  greeting = receive()
                  if "QMP" not in greeting:
                      raise RuntimeError(f"invalid QMP greeting: {greeting!r}")

                  for request_id, command in (
                      ("capabilities", "qmp_capabilities"),
                      ("continue", "cont"),
                      ("stop", "stop"),
                      ("status", "query-status"),
                  ):
                      payload = json.dumps(
                          {"execute": command, "id": request_id}
                      ).encode()
                      client.sendall(payload + b"\r\n")
                      response = receive(request_id)
                      if "error" in response:
                          raise RuntimeError(
                              f"QMP {command} failed: {response['error']!r}"
                          )

                  status = response.get("return", {})
                  if status.get("status") != "paused" or status.get("running"):
                      raise RuntimeError(
                          f"AArch64 sim did not reach paused state: {status!r}"
                      )
              finally:
                  if qemu.poll() is None:
                      qemu.terminate()
                  try:
                      stdout, stderr = qemu.communicate(timeout=5)
                  except subprocess.TimeoutExpired:
                      qemu.kill()
                      stdout, stderr = qemu.communicate()
                  Path("aarch64-sim-pmu-acceptance.txt").write_text(
                      stdout + stderr
                  )
                  try:
                      os.unlink(socket_path)
                  except FileNotFoundError:
                      pass

              rejection = "Crucible sim requires an ARM CPU with pmu=off"
              if rejection in stdout or rejection in stderr:
                  raise RuntimeError("AArch64 sim retained the obsolete PMU ban")
              PYTHON
              for icount_options in \
                shift=1,align=off,sleep=off \
                shift=0,align=off,sleep=on; do
                set +e
                timeout -k 2 10 build/qemu-system-x86_64 \
                  -machine q35 -accel sim \
                  -icount "$icount_options" \
                  -S -display none -monitor none -serial none \
                  > sim-icount-rejection.txt 2>&1
                icount_rejection_status=$?
                set -e
                test "$icount_rejection_status" -eq 1
                grep -Fq -- \
                  '-accel sim requires -icount shift=0,align=off,sleep=off' \
                  sim-icount-rejection.txt
              done
              python3 tests/qtest/crucible-fingerprint-projection.py \
                --qemu build/qemu-system-aarch64 \
                --plugin build/tests/tcg/plugins/libcrucible-fingerprint-observer.so \
                --architecture aarch64 \
                > aarch64-fingerprint-projection.txt
              cat aarch64-fingerprint-projection.txt
              test "$(grep -F -x -c \
                'aarch64_virtio_net_bh_projection=true' \
                aarch64-fingerprint-projection.txt)" -eq 1
              test "$(grep -F -x -c \
                'virtio_net_scheduler_kind_sensitivity=true' \
                aarch64-fingerprint-projection.txt)" -eq 1
              build/tests/unit/test-char --tap -p /char/socket/server/mainloop/unix
              build/tests/unit/test-char --tap -p /char/socket/server/wait-conn/unix
            ''
            else ''
              true
            '';
        }
        {
          name = "install";
          script = ''
            ${lib.optionalString fullUpstreamTestSuiteOnly "exit 0"}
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

            plugin_header=include/plugins/qemu-plugin.h
            test -f "$plugin_header"
            mkdir -p "$out/include/qemu"
            install -m 644 "$plugin_header" "$out/include/qemu/qemu-plugin.h"
            mkdir -p "$out/include/aos/crucible"
            install -m 644 include/aos/crucible/crucible_shmem_abi.h \
              "$out/${shmemHeaderInstallPath}"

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

            mkdir -p "$out/share/aos/crucible"
            ${lib.optionalString runCrucibleChecks ''
              install -m 644 block-backend-tests.tap \
                "$out/share/aos/crucible/block-backend-tests.tap"
              install -m 644 aio-hot-fork-tests.tap \
                "$out/share/aos/crucible/aio-hot-fork-tests.tap"
              install -m 644 self-modifying-code.build-run.log self-modifying-code.result \
                "$out/share/aos/crucible/"
              install -m 644 build/tests/tcg/x86_64-softmmu/config-target.mak \
                "$out/share/aos/crucible/self-modifying-code.config-target.mak"
              install -m 644 acpi-fingerprint-tests.tap \
                "$out/share/aos/crucible/acpi-fingerprint-tests.tap"
              install -m 644 vga-fingerprint-tests.tap \
                "$out/share/aos/crucible/vga-fingerprint-tests.tap"
              install -m 644 parallel-fingerprint-tests.tap \
                "$out/share/aos/crucible/parallel-fingerprint-tests.tap"
              install -m 644 fdc-fingerprint-tests.tap \
                "$out/share/aos/crucible/fdc-fingerprint-tests.tap"
              install -m 644 e1000-fingerprint-tests.tap \
                "$out/share/aos/crucible/e1000-fingerprint-tests.tap"
              install -m 644 idle-wake-tests.tap \
                "$out/share/aos/crucible/idle-wake-tests.tap"
              install -m 644 virtual-timer-witness.txt \
                "$out/share/aos/crucible/virtual-timer-witness.txt"
              install -m 644 idle-wake-liveness.txt \
                "$out/share/aos/crucible/idle-wake-liveness.txt"
              install -m 644 exact-tb-exit.txt \
                "$out/share/aos/crucible/exact-tb-exit.txt"
              install -m 644 plugin-quiesced-fingerprint.txt \
                "$out/share/aos/crucible/plugin-quiesced-fingerprint.txt"
              install -m 644 aarch64-fingerprint-projection.txt \
                "$out/share/aos/crucible/aarch64-fingerprint-projection.txt"
              install -m 644 multiboot-gap.txt \
                "$out/share/aos/crucible/multiboot-gap.txt"
            ''}
            cat > "$out/share/aos/crucible/qemu-build-identity.env" <<'QEMU_BUILD_IDENTITY'
            qemu_package=${pname}
            qemu_version=${version}
            qemu_source_hash=${atomicPatch.qemuSourceHash}
            qemu_nix_hash=${qemuNixHash}
            qemu_configure_flags_hash=${qemuConfigureFlagsHash}
            qemu_configure_target_list=${qemuTargetList}
            qemu_atomic_patch_hash=${atomicPatchHash}
            qemu_patch_branch_ref=${atomicPatch.branchRef}
            qemu_patch_branch_model=${atomicPatch.branchModel}
            qemu_patch_branch_bundle_hash=${patchBranchBundleHash}
            qemu_patch_branch_base_commit=${atomicPatch.baseCommit}
            qemu_patch_branch_base_tree=${atomicPatch.baseTree}
            qemu_patch_branch_head_commit=${atomicPatch.commit}
            qemu_patch_branch_material_hash=${patchBranchMaterialHash}
            qemu_plugins_enabled=${
              if enablePlugins
              then "true"
              else "false"
            }
            qemu_crucible_atomic_patch_applied=${
              if applyCruciblePatch
              then "true"
              else "false"
            }
            qemu_sim_capability=${qemuSimCapability}
            qemu_shmem_abi_version=${shmemAbiVersion}
            qemu_shmem_abi=${shmemAbi}
            qemu_shmem_header=${shmemHeaderInstallPath}
            qemu_shmem_header_hash=${shmemHeaderHash}
            qemu_combined_work_license=GPL-2.0-only
            qemu_unmarked_source_default_license=GPL-2.0-or-later
            qemu_plugin_header_license=GPL-2.0-or-later
            qemu_shmem_header_license_option=MIT
            qemu_build_id=${qemuBuildIdentity}
            QEMU_BUILD_IDENTITY

            mkdir -p "$out/share/licenses/${pname}"
            install -m 644 COPYING "$out/share/licenses/${pname}/COPYING"
            install -m 644 LICENSE "$out/share/licenses/${pname}/LICENSE"
            install -m 644 ${../../LICENSES/GPL-2.0-or-later.txt} \
              "$out/share/licenses/${pname}/GPL-2.0-or-later.txt"
            install -m 644 ${../../LICENSES/MIT.txt} \
              "$out/share/licenses/${pname}/MIT.txt"
            ${lib.optionalString applyCruciblePatch ''
              install -m 644 ${./qemu-patches/LICENSES.md} \
                "$out/share/licenses/${pname}/AOS-PATCH-LICENSES.md"
            ''}
            cat > "$out/share/licenses/${pname}/AOS-MODIFICATIONS" <<'MODIFICATIONS'
            AOS package: ${pname}
            Upstream version: ${version}
            Modified QEMU: ${
              if applyCruciblePatch
              then "yes"
              else "no"
            }
            Atomic patch artifact: ${atomicPatch.file}
            Atomic patch identity: ${atomicPatchHash}
            ${
              if testOnlyNonDistributable
              then "Distribution status: non-distributable compatibility-test material"
              else "Corresponding source package: qemu-crucible-source"
            }
            QEMU combined work: GPL-2.0-only
            Unmarked QEMU source default: GPL-2.0-or-later
            Installed qemu-plugin.h: GPL-2.0-or-later
            Installed crucible_shmem_abi.h: MIT option of MIT OR Apache-2.0
            MODIFICATIONS
            ${lib.optionalString applyCruciblePatch ''
              mkdir -p "$out/nix-support"
              cat > "$out/nix-support/aos-release-policy" <<'RELEASE_POLICY'
              policy_version=1
              artifact_role=internal-component
              standalone_release=false
              release_via=${
                if testOnlyNonDistributable
                then "none-test-only"
                else "crucible"
              }
              corresponding_source_required=true
              corresponding_source_identity=${qemuBuildIdentity}
              publishable=${
                if testOnlyNonDistributable
                then "false"
                else "via-aggregate-only"
              }
              RELEASE_POLICY
            ''}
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

      passthru = {
        standaloneRelease = !applyCruciblePatch && !testOnlyNonDistributable;
        inherit testOnlyNonDistributable;
        releaseVia =
          if applyCruciblePatch && !testOnlyNonDistributable
          then "crucible"
          else null;
        inherit
          qemuBuildIdentity
          qemuBuildIdentityMaterial
          qemuSimCapability
          qemuConfigureFlags
          qemuConfigureFlagsHash
          qemuConfigureIdentityFlags
          qemuConfigureIdentityMaterial
          qemuConfigureFlagsMaterial
          normalizeSambaSmbdConfigureFlag
          sambaSmbdConfigureFlag
          sambaSmbdExecutable
          sambaSmbdRecipeHash
          sambaSmbdSourceHash
          sambaSmbdSourceHashAlgo
          sambaSmbdVersion
          fullUpstreamTestHarnessMutationHash
          fullUpstreamTestHarnessMutationMaterial
          qemuNixHash
          shmemAbi
          shmemAbiVersion
          shmemGeneratedHeader
          shmemHeaderHash
          shmemHeaderInstallPath
          patchBranchBundleHash
          atomicPatchCommit
          patchBranchMaterial
          patchBranchMaterialHash
          atomicPatch
          atomicPatchHash
          ;
      };

      checks = {
        testing,
        self,
        pkgs,
      }:
        if pname == "qemu-crucible" && !fullUpstreamTestSuiteOnly
        then let
          patchMicrotests = import ../../tests/crucible/phase2-patch-microtests.nix {
            inherit pkgs lib;
            qemuPackage = self;
            attrPath = "checks.integration.qemu-crucible-patch-microtests";
          };
        in {
          full-upstream-test-suite = pkgs.qemu-crucible-full-test-suite;
          patch-microtests = patchMicrotests;
          qemu-inert = import ../../tests/crucible/phase2-qemu-inert.nix {
            inherit pkgs lib;
            inherit patchMicrotests;
            patchedQemu = self;
            referenceQemu = pkgs.qemu-crucible-reference;
            attrPath = "checks.integration.qemu-crucible-qemu-inert";
            dependencies = [patchMicrotests];
          };
        }
        else
          lib.optionalAttrs enableLinuxUser {
            linux-user = import ../../tests/build/qemu-linux-user.nix {
              inherit pkgs;
              qemu = self;
            };
          };

      meta = {
        # Shared catalog text must agree across every published target platform;
        # stock `qemu` includes Linux user-mode emulation on Linux hosts.
        description =
          if pname == "qemu"
          then "QEMU headless system emulators (with Linux process emulation on Linux)"
          else "QEMU headless system emulators";
        homepage = "https://www.qemu.org";
        license = ["GPL-2.0-only" "GPL-2.0-or-later" "MIT"];
      };
    }
