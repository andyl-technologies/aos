##! dwarves - DWARF/BTF inspection tools including pahole
{
  lib,
  mkCmakePackage,
  fetchurl,
  pkg-config,
  patch,
  elfutils,
  zlib,
  xz,
  bzip2,
  zstd,
  libbpf,
}: let
  version = "1.31";
in
  mkCmakePackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "dwarves";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "Pahole finds and decodes the requested DWARF type.";
        "files" = {
          "layout.c" = "struct ProbeLayout {\n    char tag;\n    long value;\n};\n\nstruct ProbeLayout qualification_layout;\n";
        };
        "input" = "A C object containing debug information for a named structure.";
        "operation" = "Compile the object and inspect the structure layout with pahole.";
        "steps" = [
          {
            "argv" = [
              "@cc@"
              "-g"
              "-c"
              "layout.c"
              "-o"
              "layout.o"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "";
            };
          }
          {
            "argv" = [
              "@out@/bin/pahole"
              "--class_name=ProbeLayout"
              "layout.o"
            ];
            "exit_code" = 0;
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "Pahole rejects the file with status 1.";
        "files" = {
          "invalid.o" = "not an ELF object\n";
        };
        "input" = "A text file that is not an ELF object.";
        "operation" = "Inspect the malformed object with pahole.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/pahole"
              "invalid.o"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
          }
        ];
      };
    };

    inherit version;
    cacheCCompilers = true;

    src = fetchurl {
      urls = [
        "https://github.com/acmel/dwarves/archive/refs/tags/v${version}.tar.gz"
      ];
      hash = "sha256-K2URaRvaKzrjKJhwkpAtMP0HPvfIdUiU9KaScaZmhvI=";
    };

    buildDeps = [
      pkg-config
      patch
    ];
    runtimeDeps = [
      elfutils
      zlib
      xz
      bzip2
      zstd
      libbpf
    ];
    propagatedDeps = [];

    # These trailing allocations are flexible arrays. Zero-length arrays
    # have no writable elements under strict flex-array hardening.
    patches = [./dwarves-flexible-arrays.patch];

    cmakeGenerator = "Ninja";
    cmakeFlags = [
      "-DLIB_INSTALL_DIR=lib"
      "-DLIBBPF_EMBEDDED=OFF"
      "-DDWARF_INCLUDE_DIR=${elfutils}/include"
      "-DLIBDW_INCLUDE_DIR=${elfutils}/include"
      "-DDWARF_LIBRARY=${elfutils}/lib/libdw.so"
      "-DELF_LIBRARY=${elfutils}/lib/libelf.so"
      "-DZLIB_LIBRARY=${zlib}/lib/libz.so"
      "-DZLIB_INCLUDE_DIR=${zlib}/include"
    ];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      version = testing.mkToolCheck {
        pname = "tool-dwarves-pahole";
        tool = self;
        command = "pahole --version";
      };
    };

    meta = {
      description = "dwarves - DWARF/BTF inspection tools including pahole";
      homepage = "https://github.com/acmel/dwarves";
      license = "GPL-2.0-only";
    };
  }
