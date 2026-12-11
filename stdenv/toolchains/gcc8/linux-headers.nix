# stdenv/toolchains/gcc8/linux-headers.nix — Linux 4.18 headers (RHEL 8)
#
# Kernel headers installed via headers_install. Required by glibc 2.28.
#
{
  prev,
  gcc,
  binutils,
  buildPlatform,
  hostPlatform,
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  # Reuse the source filter so emulated builds do not fork for every kernel file.
  filterSourceScripts = hostPlatform.constraints.cpu != "x86_64";
  sourceScriptFilterSetup =
    if filterSourceScripts
    then ''
      source_runtime_inputs="$TMPDIR/kernel-runtime-scripts"
      mkdir -p "$source_runtime_inputs"
      ${prev.perl}/bin/perl ${../../filter-runtime-scripts.pl} . "$source_runtime_inputs"
    ''
    else "";
  sourceScriptRoot =
    if filterSourceScripts
    then ''"$source_runtime_inputs"''
    else ".";
  sourceScriptFilterCleanup =
    if filterSourceScripts
    then ''

      rm -rf "$source_runtime_inputs"
    ''
    else "";

  src = fetchSrc {
    url = "https://git.kernel.org/torvalds/t/linux-4.18.tar.gz";
    hash = "sha256-wkkupEH9lRcbTe+bWgRUibKCWRMAZqro8HkAIxsnUbc=";
  };
in
  builtins.derivation {
    name = "linux-headers-4.18";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"

        cd "$TMPDIR"
        ${unpack {
          src = src;
          dest = "linux-4.18";
        }}
        cd linux-4.18
        chmod -R u+w .

        # Pin source helpers that configure or make can execute directly.
        ${sourceScriptFilterSetup}AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
          "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} ${sourceScriptRoot}${sourceScriptFilterCleanup}

        make SHELL="${prev.bash}/bin/bash" ARCH=${hostPlatform.linuxArch} INSTALL_HDR_PATH="$out" headers_install

        echo "Linux 4.18 headers installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "Linux kernel headers, version 4.18";
      homepage = "https://www.kernel.org/";
      license = "GPL-2.0-only";
      build = {
        os = "linux";
      };
      execute = {
        os = "linux";
      };
    };
  }
