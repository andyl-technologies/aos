##! elfutils — ELF utilities and libelf
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
  pkg-config,
  zlib,
  m4,
  xz,
  bzip2,
  zstd,
}: let
  version = "0.196";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "elfutils";
    smokeTest = lib.qualification.cCompileProbe {
      compileFlags = ["-I@out@/include" "-L@out@/lib" "-Wl,-rpath,@out@/lib" "-lelf"];
      compileStderr = "";
      primary = {
        input = "A complete in-memory ELF64 file header.";
        operation = "Open the bytes with elf_memory and verify that libelf recognizes an ELF object.";
        expected = "The API returns the expected value and the consumer prints the fixed success line.";
        source = "#include <stdio.h>\n#include <string.h>\n#include <elf.h>\n#include <libelf.h>\n\nint main(void) {\n    Elf64_Ehdr header = {0};\n    memcpy(header.e_ident, ELFMAG, SELFMAG);\n    header.e_ident[EI_CLASS] = ELFCLASS64;\n    header.e_ident[EI_DATA] = ELFDATA2LSB;\n    header.e_ident[EI_VERSION] = EV_CURRENT;\n    header.e_version = EV_CURRENT;\n    header.e_ehsize = sizeof(header);\n    if (elf_version(EV_CURRENT) == EV_NONE) {\n        return 2;\n    }\n    Elf *object = elf_memory((char *)&header, sizeof(header));\n    if (object == NULL || elf_kind(object) != ELF_K_ELF) {\n        if (object != NULL) elf_end(object);\n        return 3;\n    }\n    elf_end(object);\n    return puts(\"elfutils api passed\") == EOF;\n}\n";
        output = "primary-consumer";
        stdout = "elfutils api passed\n";
      };
      badInput = {
        input = "A byte buffer without the ELF magic number.";
        operation = "Open the malformed bytes with elf_memory and inspect their object kind.";
        expected = "The API reports rejection and the consumer emits the fixed diagnostic and rejection status.";
        source = "#include <stdio.h>\n#include <libelf.h>\n\nint main(void) {\n    char invalid[64] = \"not an ELF object\";\n    if (elf_version(EV_CURRENT) == EV_NONE) {\n        return 2;\n    }\n    Elf *object = elf_memory(invalid, sizeof(invalid));\n    if (object == NULL) {\n        fputs(\"elfutils rejected invalid input\\n\", stderr);\n        return 7;\n    }\n    Elf_Kind kind = elf_kind(object);\n    elf_end(object);\n    if (kind != ELF_K_NONE) {\n        return 3;\n    }\n    fputs(\"elfutils rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
        output = "bad-input-consumer";
        stderr = "elfutils rejected invalid input\n";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://sourceware.org/elfutils/ftp/${version}/elfutils-${version}.tar.bz2"
      ];
      hash = "sha256-/VzGt3rWdzysk8s/QV+TGKw7NFXuz4Afa0p0LE9scgk=";
    };

    buildDeps = [
      gnumake
      pkg-config
      m4
    ];
    runtimeDeps = [
      zlib
      xz
      bzip2
      zstd
    ];
    # Installed libelf/libdw pkg-config metadata exposes compression libraries.
    propagatedDeps = [zlib xz bzip2 zstd];

    # elfutils still uses flexible-array idioms incompatible with
    # -fstrict-flex-arrays=3; step down to level 1 (keeps fortify3 and the
    # rest, but lets [0]/[1] trailing arrays stay flexible).
    hardeningDisable = ["strictflexarrays3"];
    hardeningEnable = ["strictflexarrays1"];

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd elfutils-${version}
        '';
      }
      {
        name = "configure";
        script = ''
          ./configure \
            --prefix=$out \
            --program-prefix=eu- \
            --disable-debuginfod \
            --disable-libdebuginfod \
            --disable-demangler \
            --with-lzma \
            --with-bzlib \
            --with-zstd
        '';
      }
      {
        name = "build";
        script = ''
          make -j$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script = ''
          make install
        '';
      }
    ];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      link = testing.mkLinkCheck {
        pname = "lib-elfutils";
        library = self;
        libs = ["-lelf"];
        testSource = ''
          #include <libelf.h>
          #include <stdio.h>
          int main() {
            if (elf_version(EV_CURRENT) == EV_NONE) return 1;
            printf("elfutils libelf: PASS\n");
            return 0;
          }
        '';
      };
    };

    meta = {
      description = "elfutils — ELF utilities and libelf library";
      homepage = "https://sourceware.org/elfutils/";
      license = "GPL-3.0-or-later";
    };
  }
