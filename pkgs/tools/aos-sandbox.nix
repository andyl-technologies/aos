##! aos-sandbox — Local sandbox CLI, host daemon, confined PID 1, ability handler, and helpers.
{
  lib,
  stdenv,
  buildPackages,
  mkAosCargoPackage,
  aosWorkspaceVendor,
  aos-configuration-provider,
  aos-filesystem-provider,
  aos-host-policy,
  aos-kernel-tunable-provider,
  bash,
  binutils,
  cmake,
  conntrack-tools,
  coreutils,
  dnsmasq,
  gcc-libs,
  glibc,
  grep,
  iproute2,
  kmod,
  nftables,
  nix,
  remove-references-to,
  service-management,
  systemd,
  terrane,
  util-linux,
  xfsprogs,
}: let
  version = "0.1.0";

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
    ];
    target = [];
    role = "public-package";
  };

  rustTarget =
    if stdenv.hostPlatform.isAarch64
    then "aarch64-unknown-linux-gnu"
    else "x86_64-unknown-linux-gnu";
  rustTargetEnv = lib.toUpper (builtins.replaceStrings ["-"] ["_"] rustTarget);

  # Single-file statically linked PID 1 binary (`/nix/store/<hash>-aos-sbx-init-0.1.0`).
  #
  # `Unit.lean` binds only `policy.init` into each sandbox, and closure-mode
  # sandboxes start with an empty `/nix/store`. Static linking guarantees zero
  # shared-library or `/nix/store` references, and installing the ELF directly
  # at `$out` satisfies `Spec.validStorePath` (`["", "nix", "store", name]`).
  initBinary = mkAosCargoPackage {
    inherit platformSupport version;
    pname = "aos-sbx-init";
    cargoDeps = aosWorkspaceVendor;
    cargoRoot = "crates";
    cargoFlags = "-p aos-sbx-init --bin aos-sbx-init --target ${rustTarget}";
    doCheck = false;
    installBins = false;
    installLibs = false;
    dontPatchELF = true;
    allowedReferences = [];
    buildDeps = [
      buildPackages.binutils
      buildPackages.coreutils
      buildPackages.grep
      buildPackages.remove-references-to
    ];
    runtimeDeps = [];
    preBuild = ''
      mkdir -p "$TMPDIR/static-stubs"
      libgcc_dir="$(dirname "$($CC -print-libgcc-file-name)")"
      if [ -f "$libgcc_dir/libgcc_eh.a" ]; then
        ln -s "$libgcc_dir/libgcc_eh.a" "$TMPDIR/static-stubs/libgcc_eh.a"
      else
        ar rcs "$TMPDIR/static-stubs/libgcc_eh.a"
      fi
      # Split glibc outputs can retain the original libm member paths in the
      # static linker script. Rebase them to stdenv.glibc.static for static linking.
      if [ -f "${stdenv.glibc.static}/lib/libm.a" ]; then
        sed 's|${builtins.storeDir}/[^ /]*/lib/|${stdenv.glibc.static}/lib/|g' \
          "${stdenv.glibc.static}/lib/libm.a" > "$TMPDIR/static-stubs/libm.a"
      fi
      export CARGO_TARGET_${rustTargetEnv}_RUSTFLAGS="-C target-feature=+crt-static -C panic=abort -C relocation-model=static -C link-arg=-static -C link-arg=-no-pie -L native=$TMPDIR/static-stubs --remap-path-prefix=${aosWorkspaceVendor}=/vendor"
    '';
    postInstall = ''
      bin_path=""
      for candidate in \
        "''${CARGO_TARGET_DIR:-target}/${rustTarget}/release/aos-sbx-init" \
        "target/${rustTarget}/release/aos-sbx-init" \
        "crates/target/${rustTarget}/release/aos-sbx-init"; do
        if [ -f "$candidate" ]; then
          bin_path="$candidate"
          break
        fi
      done
      if [ -z "$bin_path" ]; then
        echo "ERROR: aos-sbx-init binary not found after cargo build" >&2
        exit 1
      fi
      if readelf -l "$bin_path" | grep -qE 'INTERP|DYNAMIC'; then
        echo "ERROR: aos-sbx-init must be statically linked with no PT_INTERP/PT_DYNAMIC" >&2
        readelf -l "$bin_path" >&2
        exit 1
      fi
      rm -rf "$out"
      install -m 0755 "$bin_path" "$out"
      "''${STRIP:-strip}" --strip-all "$out" || true
      remove-references-to -t ${stdenv.glibc} -t ${stdenv.glibc.static} -t ${glibc} -t ${aosWorkspaceVendor} "$out"
    '';
    meta = {
      description = "Statically linked confined PID 1 executable for AOS local sandboxes";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  };
in
  mkAosCargoPackage {
    inherit platformSupport version;
    pname = "aos-sandbox";
    cargoDeps = aosWorkspaceVendor;
    cargoRoot = "crates";
    cargoFlags = "-p aos-sandbox -p aos-build-broker -p aos-net-proxy";
    cargoTestFlags = "-p aos-sandbox -p aos-sandbox-core -p aos-build-broker -p aos-net-proxy";
    doCheck = true;
    module = ./_aos-sandbox;
    moduleDeps = [
      service-management
      systemd
      kmod
      aos-kernel-tunable-provider
      aos-configuration-provider
      aos-filesystem-provider
      nftables
      aos-host-policy
    ];
    buildDeps = [bash cmake coreutils util-linux];
    # Include `initBinary` and all runtime helper tools so pure package-module
    # evaluation can reference `dependencies.<name>` directly.
    runtimeDeps = [
      gcc-libs
      initBinary
      bash
      coreutils
      conntrack-tools
      dnsmasq
      iproute2
      kmod
      nftables
      nix
      systemd
      terrane
      util-linux
      xfsprogs
    ];
    # `initBinary` is a single-file ELF output in `runtimeDeps` so the package
    # module can reference `dependencies.aos-sbx-init`. Strip non-directory
    # entries from compiler search paths so `cc1` does not fail with ENOTDIR
    # on `${initBinary}/include` while compiling C crates (`zstd-sys`).
    preBuild = ''
      strip_non_dirs() {
        _clean=""
        _old_ifs="$IFS"
        IFS=":"
        for _entry in $1; do
          [ -d "$_entry" ] || continue
          _clean="''${_clean:+$_clean:}$_entry"
        done
        IFS="$_old_ifs"
        printf '%s' "$_clean"
      }
      C_INCLUDE_PATH="$(strip_non_dirs "''${C_INCLUDE_PATH:-}")"
      CPLUS_INCLUDE_PATH="$(strip_non_dirs "''${CPLUS_INCLUDE_PATH:-}")"
      LIBRARY_PATH="$(strip_non_dirs "''${LIBRARY_PATH:-}")"
      PKG_CONFIG_PATH="$(strip_non_dirs "''${PKG_CONFIG_PATH:-}")"
      export C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH PKG_CONFIG_PATH
    '';
    postInstall = ''
      mkdir -p "$out/libexec/aos-sandbox"
      ln -s ${initBinary} "$out/libexec/aos-sandbox/aos-sbx-init"
      for helper in "$out/bin/aos-sbx-"*; do
        [ -e "$helper" ] || continue
        base="$(basename "$helper")"
        mv "$helper" "$out/libexec/aos-sandbox/$base"
      done

      cat > "$out/libexec/aos-sandbox/aos-sbx-gateway" << 'EOF'
      #!${bash}/bin/bash
      set -eu
      export PATH="${iproute2}/sbin:${iproute2}/bin:${kmod}/sbin:${kmod}/bin:${coreutils}/bin:/usr/bin:/bin"

      gateway_ip="''${1:?aos-sbx-gateway requires a gateway IPv4 address}"
      modprobe dummy || true
      modprobe nf_conntrack_netlink || true
      if ! ip link show aos-sbx0 >/dev/null 2>&1; then
        ip link add aos-sbx0 type dummy
      fi
      ip addr replace "$gateway_ip/32" dev aos-sbx0
      ip link set aos-sbx0 up
      EOF
      chmod 0755 "$out/libexec/aos-sandbox/aos-sbx-gateway"
    '';
    passthru = {
      inherit initBinary;
    };
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-sandbox";
      entryPoint = "bin/aos-sandbox";
    };
    meta = {
      description = "Local sandbox CLI, daemon, ability handler, and privileged helpers for AOS";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-sandbox";
    };
  }
