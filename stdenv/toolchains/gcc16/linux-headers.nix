# stdenv/toolchains/gcc16/linux-headers.nix — Linux 6.12 headers (RHEL 10)
#
# Kernel headers installed via headers_install. Required by glibc 2.39.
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
    if hostPlatform.constraints.cpu != "x86_64"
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
    # Canonical kernel.org CDN: builtin:fetchurl takes a single
    # URL with no fallback, and independent mirrors prune old
    # releases from v6.x (csclub.uwaterloo.ca dropped 6.12 and began
    # returning 404 for this pin), while kernel.org retains every
    # release permanently. Same bytes, so the hash pin
    # is unchanged.
    url = "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz";
    hash = "sha256-saJWK+VuQq+z+EidTCp6xHKsIwmPHvHB5A2mAfVGJes=";
  };
in
  builtins.derivation {
    name = "linux-headers-6.12";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
              set -eu
              export PATH="${prev.coreutils}/bin:${gcc}/bin:${binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.xz}/bin:${prev.diffutils}/bin:${prev.bash}/bin:${prev.patch}/bin"

              # GCC 16 defaults to PIE, but Scrt1.o isn't in the specs dir.
              # Wrap gcc to disable PIE for the kernel host tools (fixdep etc.).
              # -idirafter supplies stdio.h etc.: gccRaw's specs file no longer
              # embeds the prev.glibc/prev.linuxHeaders include paths (scrubbed to
              # keep gccRaw's $out free of the pre-tier chain), so this build must
              # supply them itself at build time.
              mkdir -p "$TMPDIR/fakebin"
              printf '#!${prev.bash}/bin/bash\nexec ${gcc}/bin/gcc -static -no-pie -L${prev.glibc}/lib -idirafter ${prev.glibc}/include -idirafter ${prev.linuxHeaders} "$@"\n' > "$TMPDIR/fakebin/gcc"
              chmod +x "$TMPDIR/fakebin/gcc"

              # Linux 5.3+ uses rsync for headers_install. Provide a minimal replacement.
              cat > "$TMPDIR/fakebin/rsync" << 'RSYNC_EOF'
        #!${prev.bash}/bin/bash
        # Minimal rsync replacement for kernel headers_install.
        # Handles: rsync -mrl --include='*.h' --exclude='*' src/ dst/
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
          dest = "linux-6.12";
        }}
              cd linux-6.12
              chmod -R u+w .

              # Pin source helpers that configure or make can execute directly.
              ${sourceScriptFilterSetup}AOS_RUNTIME_SHELL="${prev.bash}/bin/bash" \
                "${prev.bash}/bin/bash" ${../../runtime-scripts.sh} ${sourceScriptRoot}${sourceScriptFilterCleanup}

              make${headerJobs} SHELL="${prev.bash}/bin/bash" ARCH=${hostPlatform.linuxArch} INSTALL_HDR_PATH="$out" headers_install

              echo "Linux 6.12 headers installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "Linux 6.12 kernel headers";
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
