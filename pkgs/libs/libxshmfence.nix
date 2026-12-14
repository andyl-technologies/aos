##! Shared-memory X11 synchronization fences
{
  mkAutotoolsPackage,
  lib,
  fetchurl,
  buildPackages,
  xorgproto,
}: let
  mkXorgPackage = import ./_xorg-package.nix {
    inherit lib mkAutotoolsPackage fetchurl buildPackages;
  };
in
  mkXorgPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "libxshmfence";
    version = "1.3.3";
    hash = "sha256-1KTfCWq6lv6gLAKe46ROEaR+t/chPBpym+g+hew/3hA=";

    runtimeDeps = [xorgproto];
    propagatedDeps = [xorgproto];

    description = "Shared-memory X11 synchronization fences";
  }
