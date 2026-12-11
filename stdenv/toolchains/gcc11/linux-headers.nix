# stdenv/toolchains/gcc11/linux-headers.nix — Linux 5.14 headers (RHEL 9)
#
# Kernel headers installed via headers_install. Required by glibc 2.34.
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
  # Header installation has independent per-file targets; avoid serial emulation.
  headerJobs =
    if hostPlatform.constraints.cpu == "aarch64"
    then " -j\"$NIX_BUILD_CORES\""
    else "";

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
    url = "https://cdn.kernel.org/pub/linux/kernel/v5.x/linux-5.14.tar.xz";
    hash = "sha256-fgaLXg0mpisQ5TILJdzldYjLvG94HAkEQhOMnJwycbI=";
  };
in
  builtins.derivation {
    name = "linux-headers-5.14";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
              set -eu
              export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.xz}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"

              # Linux 5.3+ uses rsync for headers_install. Provide a minimal replacement.
              mkdir -p "$TMPDIR/fakebin"
              cat > "$TMPDIR/fakebin/rsync" << 'RSYNC_EOF'
        #!${prev.bash}/bin/bash
        # Minimal rsync replacement for kernel headers_install.
        # Handles: rsync -mrl --include='*.h' --exclude='*' src/ dst/
        shift_flags() { while [ $# -gt 0 ]; do case "$1" in -*) shift ;; *) break ;; esac; done; echo "$@"; }
        src="" dst=""
        for arg; do
          case "$arg" in -*) ;; *) if [ -z "$src" ]; then src="$arg"; else dst="$arg"; fi ;; esac
        done
        if [ -d "$src" ]; then
          cd "$src"
          find . -name '*.h' | while read f; do
            d="$(dirname "$f")"
            mkdir -p "$dst/$d"
            cp "$f" "$dst/$d/"
          done
        fi
        RSYNC_EOF
              chmod +x "$TMPDIR/fakebin/rsync"
              export PATH="$TMPDIR/fakebin:$PATH"

              cd "$TMPDIR"
              ${unpack {
          src = src;
          dest = "linux-5.14";
        }}
              cd linux-5.14
              chmod -R u+w .

              # Pin source helpers that configure or make can execute directly.
              ${sourceScriptFilterSetup}AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
                "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} ${sourceScriptRoot}${sourceScriptFilterCleanup}

              make${headerJobs} SHELL="${prev.bash}/bin/bash" ARCH=${hostPlatform.linuxArch} INSTALL_HDR_PATH="$out" headers_install

              echo "Linux 5.14 headers installed to $out"
      ''
    ];
  }
  // {
    meta = {
      build = {
        os = "linux";
      };
      execute = {
        os = "linux";
      };
    };
  }
