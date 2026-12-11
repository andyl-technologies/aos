# stdenv/toolchains/gcc3_4/binutils.nix — binutils 2.15 (RHEL 4)
#
# Built with the tier's own GCC 3.4.6.
# All i686-linux.
#
{
  prev,
  buildPlatform,
  hostPlatform,
  this,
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
        export PATH="${prev.coreutils}/bin:${this.gcc}/bin:${prev.binutils}/bin:${prev.gnumake}/bin:${prev.sed}/bin:${prev.grep}/bin:${prev.gawk}/bin:${prev.findutils}/bin:${prev.tar}/bin:${prev.gzip}/bin:${prev.bzip2}/bin:${prev.diffutils}/bin:${prev.patch}/bin:${prev.bash}/bin"
        export CONFIG_SHELL="${prev.bash}/bin/bash"

        # Dummy lex/flex to satisfy configure checks — the actual build
        # uses pre-generated parser files and never invokes lex.
        mkdir -p "$TMPDIR/fakebin"
        printf '#!${prev.bash}/bin/bash\nprintf "int main(){return 0;}\nint yywrap(){return 1;}\n" > lex.yy.c\n' > "$TMPDIR/fakebin/lex"
        printf '#!${prev.bash}/bin/bash\nprintf "int main(){return 0;}\nint yywrap(){return 1;}\n" > lex.yy.c\n' > "$TMPDIR/fakebin/flex"
        chmod +x "$TMPDIR/fakebin/lex" "$TMPDIR/fakebin/flex"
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

        CC="${this.gcc}/bin/gcc" \
        CFLAGS="-O2 -I${prev.glibc}/include" \
        LDFLAGS="-L${prev.glibc}/lib -static" \
        "${prev.bash}/bin/bash" "$TMPDIR/src/configure" \
          --prefix="$out" \
          --build=${buildPlatform.config} --host=${hostPlatform.config} --target=${hostPlatform.config} \
          --disable-shared --disable-nls \
          --disable-gdb --disable-gdbserver --disable-libdecnumber --disable-readline --disable-sim \
          --with-sysroot=/ \
          --program-transform-name=

        make SHELL="${prev.bash}/bin/bash" -j"$NIX_BUILD_CORES"
        make SHELL="${prev.bash}/bin/bash" install

        echo "binutils 2.15 installed to $out"
      ''
    ];
  }
  // {
    meta = {
      description = "GNU tools for manipulating binaries (linker, assembler, etc.), version 2.15";
      homepage = "https://www.gnu.org/software/binutils/";
      license = "GPL-2.0-or-later";
      build = {
        os = "linux";
        cpu = [
          "x86_64"
          "i686"
        ];
      };
      execute = {
        os = "linux";
        cpu = [
          "x86_64"
          "i686"
        ];
      };
    };
  }
