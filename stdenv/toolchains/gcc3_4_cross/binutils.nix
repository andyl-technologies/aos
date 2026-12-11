# stdenv/toolchains/gcc3_4_cross/binutils.nix — Phase 6a
#
# Native x86_64 binutils 2.15, cross-compiled from i686.
#
{
  prev,
  crossGccStage2,
  crossBinutils,
  crossGlibc,
  buildPlatform,
  hostPlatform,
  ...
}: let
  fetchSrc = import ../../fetch-src.nix {system = buildPlatform.system;};
  unpack = import ../lib/unpack.nix;
  src = fetchSrc {
    url = "https://mirrors.kernel.org/gnu/binutils/binutils-2.15.tar.bz2";
    hash = "sha256-e5ne66eeNityTbkj1bev1GpNOOkiraQFTq6ZuA3JqpM=";
  };
in
  builtins.derivation {
    name = "binutils-2.15";
    system = buildPlatform.system;
    builder = "${prev.bash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${prev.coreutils}/bin:${crossGccStage2}/bin:${crossBinutils}/bin:${prev.gcc}/bin:${prev.binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.patch}/bin:${prev.bash}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        # Dummy lex/flex/makeinfo for configure and install
        mkdir -p "$TMPDIR/fakebin"
        printf '#!${prev.bash}/bin/bash\nprintf "int main(){return 0;}\nint yywrap(){return 1;}\n" > lex.yy.c\n' > "$TMPDIR/fakebin/lex"
        printf '#!${prev.bash}/bin/bash\nprintf "int main(){return 0;}\nint yywrap(){return 1;}\n" > lex.yy.c\n' > "$TMPDIR/fakebin/flex"
        printf '#!${prev.bash}/bin/bash\nexit 0\n' > "$TMPDIR/fakebin/makeinfo"
        chmod +x "$TMPDIR/fakebin/lex" "$TMPDIR/fakebin/flex" "$TMPDIR/fakebin/makeinfo"
        export PATH="$TMPDIR/fakebin:$PATH"

        ${unpack {
          src = src;
          dest = "$TMPDIR/src";
        }}
        chmod -R u+w "$TMPDIR/src"

        # Configure and make execute helpers from this writable source tree.
        AOS_RUNTIME_SHELL="$CONFIG_SHELL" \
          "$CONFIG_SHELL" ${../../runtime-scripts.sh} "$TMPDIR/src"

        mkdir -p "$TMPDIR/build"
        cd "$TMPDIR/build"

        CC="${crossGccStage2}/bin/${hostPlatform.config}-gcc" \
        AR="${crossBinutils}/bin/${hostPlatform.config}-ar" \
        RANLIB="${crossBinutils}/bin/${hostPlatform.config}-ranlib" \
        CFLAGS="-O2 -isystem ${crossGlibc}/include" \
        LDFLAGS="-L${crossGlibc}/lib -static" \
        "${prev.bash}/bin/bash" "$TMPDIR/src/configure" \
          --prefix="$out" \
          --build=${buildPlatform.config} \
          --host=${hostPlatform.config} \
          --target=${hostPlatform.config} \
          --disable-shared --disable-nls \
          --disable-gdb --disable-gdbserver --disable-libdecnumber --disable-readline --disable-sim \
          --with-sysroot=/ \
          --program-transform-name=

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES"
        make SHELL="${prev.bash}/bin/bash" install

        echo "Native binutils 2.15 (${hostPlatform.config}) installed to $out"
      ''
    ];
  }
