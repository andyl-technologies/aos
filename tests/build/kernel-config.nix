# tests/build/kernel-config.nix — Resolved kernel config assertions
#
# Reads the kernel .config installed by pkgs/kernel/linux.nix and asserts that
# lockdown and module signing stay disabled, and that the key-free hardening
# symbols resolve as expected. Architecture-specific symbols are only checked
# on the architecture that defines them.
#
# Usage:
#   nix-build -A checks.build.kernel-config
{
  pkgs,
  lib,
}: let
  system = pkgs.stdenv.hostPlatform.system;
  isX86 = builtins.match "x86_64-.*" system != null;
  isAarch64 = builtins.match "aarch64-.*" system != null;

  configFile = "${pkgs.linux}/boot/config-${pkgs.linux.version}";

  # Symbols required to be enabled (CONFIG_<name>=y). Includes key-free,
  # seed-free hardening plus container substrate features common to all
  # supported architectures.
  enabledCommon = [
    "INIT_STACK_ALL_ZERO"
    "INIT_ON_ALLOC_DEFAULT_ON"
    "INIT_ON_FREE_DEFAULT_ON"
    "SLAB_FREELIST_HARDENED"
    "SLAB_FREELIST_RANDOM"
    "KMALLOC_PARTITION_CACHES"
    "KMALLOC_PARTITION_RANDOM"
    "SHUFFLE_PAGE_ALLOCATOR"
    "VMAP_STACK"
    "RANDOMIZE_KSTACK_OFFSET"
    "RANDOMIZE_KSTACK_OFFSET_DEFAULT"
    "LIST_HARDENED"
    "BUG_ON_DATA_CORRUPTION"
    "SCHED_STACK_END_CHECK"
    "DEBUG_WX"
    "STRICT_DEVMEM"
    "IO_STRICT_DEVMEM"
    "CGROUPS"
    "NAMESPACES"
    "UTS_NS"
    "IPC_NS"
    "USER_NS"
    "PID_NS"
    "NET_NS"
    "SECURITY_DMESG_RESTRICT"
    "BPF"
    "BPF_SYSCALL"
    "BPF_JIT"
    "FTRACE"
    "FUNCTION_TRACER"
    "DYNAMIC_FTRACE"
    "DYNAMIC_FTRACE_WITH_DIRECT_CALLS"
    "BPF_EVENTS"
    "CGROUP_BPF"
    "BPF_LSM"
    "SECURITY_LANDLOCK"
    "DEBUG_KERNEL"
    "DEBUG_INFO"
    "DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT"
    "DEBUG_INFO_COMPRESSED_NONE"
    "DEBUG_INFO_BTF"
    "DEBUG_INFO_BTF_MODULES"
    "EFI"
    "KEYS"
    "ASYMMETRIC_KEY_TYPE"
    "ASYMMETRIC_PUBLIC_KEY_SUBTYPE"
    "X509_CERTIFICATE_PARSER"
    "PKCS7_MESSAGE_PARSER"
    "SYSTEM_DATA_VERIFICATION"
    "SYSTEM_TRUSTED_KEYRING"
    "SECONDARY_TRUSTED_KEYRING"
    "SYSTEM_BLACKLIST_KEYRING"
    "INTEGRITY_SIGNATURE"
    "INTEGRITY_ASYMMETRIC_KEYS"
    "INTEGRITY_PLATFORM_KEYRING"
    "LOAD_UEFI_KEYS"
    "DM_VERITY"
    "DM_VERITY_VERIFY_ROOTHASH_SIG"
    "DM_VERITY_VERIFY_ROOTHASH_SIG_PLATFORM_KEYRING"
  ];

  # Symbols required to hold a specific value (CONFIG_<name>=<value>).
  valueCommon = {
    DEFAULT_MMAP_MIN_ADDR = "65536";
    GVE = "m";
    LSM = "'\"landlock,yama,integrity,selinux,bpf\"'";
    PAHOLE_VERSION = "131";
  };

  # Functional symbols required by higher-level roles.
  enabledFunctionalCommon = [
    "CGROUP_SCHED"
    "FAIR_GROUP_SCHED"
    "CFS_BANDWIDTH"
    "FS_VERITY"
    "FUSE_PASSTHROUGH"
    "NET_VENDOR_GOOGLE"
    "NETFILTER_NETLINK_ACCT"
    "NFT_COMPAT"
  ];

  # Symbols that must not be enabled. SECURITY_LOCKDOWN_LSM pulls in module
  # signing, whose default key generation is incompatible with a reproducible
  # public base; the memory symbols expose kernel memory. The wireless stack is
  # intentionally absent from the server/cloud base profile until a Wi-Fi
  # profile also ships regulatory.db in early boot.
  disabledCommon = [
    "CFG80211"
    "COMPAT_BRK"
    "DEBUG_INFO_REDUCED"
    "DEBUG_INFO_SPLIT"
    "DEVKMEM"
    "DM_VERITY_VERIFY_ROOTHASH_SIG_SECONDARY_KEYRING"
    "MAC80211"
    "MODULE_SIG"
    "MODULE_SIG_ALL"
    "MODULE_SIG_FORCE"
    "PROC_KCORE"
    "RFKILL"
    "SECURITY_LOCKDOWN_LSM"
    "SECURITY_LOCKDOWN_LSM_EARLY"
    "WIRELESS"
    "WLAN"
  ];

  enabledX86 = [
    "X86_KERNEL_IBT"
    "LEGACY_VSYSCALL_NONE"
  ];

  # ARM64_BTI_KERNEL is intentionally absent: the local Kconfig excludes GCC
  # for it, and AOS builds the kernel with GCC. It is a future clang-kernel /
  # GCC-support item.
  enabledAarch64 = [
    "STACKPROTECTOR_PER_TASK"
    "ARM64_PTR_AUTH"
    "ARM64_PTR_AUTH_KERNEL"
    "ARM64_BTI"
  ];

  enabled =
    enabledCommon
    ++ enabledFunctionalCommon
    ++ lib.optionals isX86 enabledX86
    ++ lib.optionals isAarch64 enabledAarch64;

  enabledLines = builtins.concatStringsSep "\n" (builtins.map (s: "assert_enabled ${s}") enabled);
  valueLines = builtins.concatStringsSep "\n" (
    lib.mapAttrsToList (name: value: "assert_value ${name} ${value}") valueCommon
  );
  disabledLines = builtins.concatStringsSep "\n" (builtins.map (s: "assert_disabled ${s}") disabledCommon);
in
  pkgs.buildPackages.mkDerivation {
    pname = "kernel-config-check";
    version = "0";
    src = null;
    # Inspect the target kernel's installed config and module tree on the build
    # host so this check works identically for native and cross-compiled kernels.
    buildDeps = [];
    phases = [
      {
        name = "check";
        script =
          builtins.replaceStrings
          ["@ENABLED_CHECKS@" "@VALUE_CHECKS@" "@DISABLED_CHECKS@"]
          [enabledLines valueLines disabledLines]
          (
            ''
              cfg=${lib.escapeShellArg configFile}
              module_root=${lib.escapeShellArg "${pkgs.linux}/lib/modules/${pkgs.linux.version}"}
              system=${lib.escapeShellArg system}
            ''
            + builtins.readFile ./_kernel-config-check.sh
          );
      }
    ];
  }
