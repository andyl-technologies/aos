{
  lib,
  mkDerivation,
  k3s,
  aos-kubernetes-provider,
  kubernetes-interface,
  service-management,
  aos-kernel-tunable-provider,
  nftables,
  containerd,
  runc,
  cni-plugins,
  iptables,
  ipset,
  conntrack-tools,
  socat,
  ethtool,
  iproute2,
  util-linux,
  kmod,
  coreutils,
  writeShellScriptBin,
}: let
  mkK3sRolePackage = import ./_k3s-role-package.nix {
    inherit
      lib
      mkDerivation
      k3s
      aos-kubernetes-provider
      kubernetes-interface
      service-management
      aos-kernel-tunable-provider
      nftables
      containerd
      runc
      cni-plugins
      iptables
      ipset
      conntrack-tools
      socat
      ethtool
      iproute2
      util-linux
      kmod
      coreutils
      writeShellScriptBin
      ;
  };
in
  mkK3sRolePackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "k3s-combined";
    evidenceSources = [./k3s-combined.nix];
  }
