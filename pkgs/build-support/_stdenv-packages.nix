##! pkgs/build-support/_stdenv-packages.nix — Stdenv-linked toolchain, Darwin/cross, and QEMU package overlays.
{
  lib,
  stdenv,
  self,
  buildPackages,
  resolvedBuildPackages,
  discoveredPackages,
  callPackage,
  mkDerivation,
  rawMkDerivation,
  fetchurl,
  withQualification,
  withDistributionMeta,
  withDefaultMaintainers,
  withPlatformSupport,
  withBootstrapPublication,
}: let
  linuxDarwinToolchainSupport = {
    build = [
      {
        abi = ["gnu"];
        os = ["linux"];
      }
    ];
    host = [
      {
        abi = ["gnu"];
        cpu = ["x86_64" "aarch64"];
        os = ["linux"];
      }
      {
        abi = ["darwin"];
        cpu = ["x86_64" "aarch64"];
        os = ["darwin"];
      }
    ];
    target = [
      {
        abi = ["gnu"];
        cpu = ["x86_64" "aarch64"];
        os = ["linux"];
      }
      {
        abi = ["darwin"];
        cpu = ["x86_64" "aarch64"];
        os = ["darwin"];
      }
    ];
    role = "public-package";
  };

  linuxOnlyPublicSupport = {
    build = [
      {
        abi = ["gnu"];
        os = ["linux"];
      }
    ];
    host = [
      {
        abi = ["gnu"];
        cpu = ["x86_64" "aarch64"];
        os = ["linux"];
      }
    ];
    target = [];
    role = "public-package";
  };

  darwinRuntimePlatformSupport = lib.packagePlatform.normalize "package 'darwin-runtimes' platformSupport" {
    build = [
      {
        abi = ["gnu"];
        os = ["linux"];
      }
    ];
    host = [
      {
        abi = ["darwin"];
        cpu = ["x86_64" "aarch64"];
        os = ["darwin"];
      }
    ];
    target = [];
    role = "public-package";
  };

  cCompilerProbe = tool:
    lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The compiler succeeds and the binary prints the fixed result.";
        "files" = {
          "valid.c" = "#include <stdio.h>\n\nint main(void) {\n    int values[] = {19, 23};\n    return printf(\"compiler result: %d\\n\", values[0] + values[1]) < 0;\n}\n";
        };
        "input" = "A C program that computes and prints an integer result.";
        "operation" = "Compile the program with ${tool}, then execute the generated binary.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/${tool}"
              "valid.c"
              "-o"
              "compiled-program"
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
              "@work@/primary/compiled-program"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "compiler result: 42\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "The compiler rejects the syntax error with status 1.";
        "files" = {
          "invalid.c" = "int main(void) { int answer = ; return answer; }\n";
        };
        "input" = "A C translation unit with an incomplete initializer.";
        "operation" = "Ask ${tool} to compile the malformed source.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/${tool}"
              "invalid.c"
              "-o"
              "invalid-program"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

  qemuCompareProbe = lib.qualification.commandProbe {
    "primary" = {
      "artifacts" = [];
      "expected" = "qemu-img reports the two images as identical.";
      "files" = {
        "left.raw" = "AOS raw image payload\n";
        "right.raw" = "AOS raw image payload\n";
      };
      "input" = "Two raw disk-image byte streams with identical contents.";
      "operation" = "Compare the images byte for byte through qemu-img's raw-image reader.";
      "steps" = [
        {
          "argv" = [
            "@out@/bin/qemu-img"
            "compare"
            "-f"
            "raw"
            "-F"
            "raw"
            "left.raw"
            "right.raw"
          ];
          "exit_code" = 0;
          "stderr" = {
            "exact" = "";
          };
          "stdout" = {
            "exact" = "Images are identical.\n";
          };
        }
      ];
    };
    "badInput" = {
      "artifacts" = [];
      "expected" = "qemu-img identifies the content mismatch and returns its comparison status.";
      "files" = {
        "left.raw" = "answer=41\n";
        "right.raw" = "answer=42\n";
      };
      "input" = "Two raw disk-image byte streams that differ in one value.";
      "operation" = "Compare the mismatched images through qemu-img.";
      "steps" = [
        {
          "argv" = [
            "@out@/bin/qemu-img"
            "compare"
            "-f"
            "raw"
            "-F"
            "raw"
            "left.raw"
            "right.raw"
          ];
          "exit_code" = 1;
          "observes_rejection" = true;
        }
      ];
    };
  };

  darwinGcc = import ../darwin/_darwin-gcc.nix {
    inherit lib mkDerivation fetchurl stdenv buildPackages;
    bash = self.bash;
    llvm = self.llvm;
    zlib = self.zlib;
  };

  darwinCc = import ../darwin/_darwin-cc.nix {
    inherit mkDerivation stdenv;
    bash = self.bash;
    llvm = self.llvm;
  };

  darwinBinutils = import ../darwin/_darwin-binutils.nix {
    inherit mkDerivation fetchurl stdenv buildPackages;
    bash = self.bash;
    zlib = self.zlib;
  };

  linuxHostedBinutils = import ../toolchain/_linux-hosted-binutils.nix {
    inherit mkDerivation fetchurl stdenv buildPackages;
    bash = self.bash;
    zlib = self.zlib;
  };

  linuxHostedGlibc = import ../toolchain/_linux-hosted-glibc.nix {
    inherit mkDerivation stdenv buildPackages;
    inherit (self) bash perl;
  };

  linuxHostedGcc = import ../toolchain/_linux-hosted-gcc.nix {
    inherit mkDerivation stdenv buildPackages;
    bash = self.bash;
    binutils = linuxHostedBinutils;
  };

  linuxHostedCc = import ../toolchain/_linux-hosted-cc.nix {
    inherit lib stdenv buildPackages;
    bash = self.bash;
    gcc = linuxHostedGcc;
    binutils = linuxHostedBinutils;
  };

  linuxTargetGccLibs = mkDerivation {
    pname = "gcc-libs";
    inherit (stdenv.gccRuntime) version;
    src = null;
    runtimeDeps = [stdenv.gccRuntime];
    propagatedDeps = [];
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          ln -s ${stdenv.gccRuntime}/lib "$out/lib"
        '';
      }
    ];
    passthru = {
      evidenceSources = stdenv.gccRuntime.passthru.evidenceSources;
      # The public package forwards these separately realized runtime libraries.
      evidenceRuntimePackages = [
        (stdenv.gccRuntime
          // {
            pname = "gcc-runtime";
            meta.license = "GPL-3.0-or-later WITH GCC-exception-3.1";
          })
      ];
    };
    meta = {
      description = "GCC runtime shared libraries (libstdc++.so, libgcc_s.so)";
      homepage = "https://gcc.gnu.org/";
      license = "GPL-3.0-or-later WITH GCC-exception-3.1";
    };
  };

  darwinDtraceCompiler = import ../darwin/_darwin-dtrace-compiler.nix {
    inherit mkDerivation fetchurl;
    llvm = resolvedBuildPackages.llvm;
    gcc = resolvedBuildPackages.gcc;
    glibc = resolvedBuildPackages.glibc;
    zlib = resolvedBuildPackages.zlib;
  };

  appleLibTapi = import ../darwin/_apple-libtapi.nix {
    inherit mkDerivation fetchurl;
    cmake = resolvedBuildPackages.cmake;
    ninja = resolvedBuildPackages.ninja;
    python3 = resolvedBuildPackages.python3;
  };

  darwinCctoolsLinker = import ../darwin/_darwin-cctools-linker.nix {
    inherit mkDerivation fetchurl;
    gnumake = resolvedBuildPackages.gnumake;
    llvm = resolvedBuildPackages.llvm;
    gcc = resolvedBuildPackages.gcc;
    glibc = resolvedBuildPackages.glibc;
    appleLibTapi = resolvedBuildPackages.appleLibTapi;
    darwinDtraceCompiler = resolvedBuildPackages.darwinDtraceCompiler;
    libbsd = resolvedBuildPackages.libbsd;
    util-linux = resolvedBuildPackages.util-linux;
  };

  # All Linux QEMU variants enable compressed disk-image support when bzip2 is
  # found. Retain that target library through runtime-reference scrubbing.
  mkQemuPackage = args: let
    package = callPackage ../emulation/qemu.nix args;
  in
    if stdenv.isCross && stdenv.hostPlatform.isLinux
    then package.overrideAttrs (previous: {runtimeDeps = previous.runtimeDeps ++ [self.bzip2];})
    else package;

  bootstrapToolNames = [
    "coreutils"
    "gnumake"
    "sed"
    "grep"
    "findutils"
    "gawk"
    "diffutils"
    "tar"
    "gzip"
    "patch"
  ];
in
  {
    # nuke-references uses rawMkDerivation so it cannot depend on itself.
    nuke-references =
      withQualification {
        packageName = "nuke-references";
        platformSupport = {
          build = [
            {
              abi = ["gnu"];
              os = ["linux"];
            }
          ];
          host = [
            {
              abi = ["gnu"];
              cpu = ["x86_64" "aarch64"];
              os = ["linux"];
            }
          ];
          target = [];
          role = "build-input";
        };
        version = "0";
        packageProbe = lib.qualification.commandProbe {
          "primary" = {
            "artifacts" = [
              {
                "path" = "reference.txt";
                "text" = "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-package/data\n";
              }
            ];
            "expected" = "The hash is replaced by 32 e characters while surrounding bytes remain unchanged.";
            "files" = {
              "reference.txt" = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-package/data\n";
            };
            "input" = "Text containing one syntactically valid Nix store reference.";
            "operation" = "Rewrite the store hash through nuke-refs.";
            "steps" = [
              {
                "argv" = [
                  "@out@/bin/nuke-refs"
                  "reference.txt"
                ];
                "exit_code" = 0;
                "stderr" = {
                  "exact" = "";
                };
                "stdout" = {
                  "exact" = "";
                };
              }
            ];
          };
          "badInput" = {
            "artifacts" = [];
            "expected" = "nuke-refs rejects the exclusion with status 1.";
            "files" = {
              "reference.txt" = "unchanged\n";
            };
            "input" = "An exclusion value that is not a complete Nix store path.";
            "operation" = "Parse the malformed exclusion through nuke-refs.";
            "steps" = [
              {
                "argv" = [
                  "@out@/bin/nuke-refs"
                  "-e"
                  "not-a-store-path"
                  "reference.txt"
                ];
                "exit_code" = 1;
                "observes_rejection" = true;
                "stderr" = {
                  "exact" = "nuke-refs: -e needs a store path\n";
                };
                "stdout" = {
                  "exact" = "";
                };
              }
            ];
          };
        };
      } (import ../../lib/build-support/nuke-references {
        mkDerivation = args:
          withDefaultMaintainers (rawMkDerivation args);
        # Build-time scrubbing must not depend on the interactive Bash it
        # scrubs. The completed bootstrap shell remains the builder shell.
        inherit (stdenv) bash;
        inherit (self) coreutils grep sed;
      });

    qemu = let
      package = mkQemuPackage {};
    in
      if stdenv.isCross && stdenv.hostPlatform.isLinux
      then
        package.overrideAttrs (previous: {
          phases = map (phase:
            if phase.name == "configure"
            then
              phase
              // {
                script =
                  ''
                    export C_INCLUDE_PATH="${stdenv.linuxHeaders}/include''${C_INCLUDE_PATH:+:$C_INCLUDE_PATH}"
                  ''
                  + phase.script;
              }
            else phase)
          previous.phases;
        })
      else package;

    qemu-crucible = mkQemuPackage {
      pname = "qemu-crucible";
      smokeTest = qemuCompareProbe;
      enablePlugins = true;
      applyCruciblePatch = true;
    };

    qemu-crucible-reference = mkQemuPackage {
      pname = "qemu-crucible-reference";
      smokeTest = qemuCompareProbe;
      enablePlugins = true;
      applyCruciblePatch = false;
    };

    # The cross stdenv keeps a native-built SDK internally for bootstrapping.
    # The public package is rebuilt through the host package set so APR sees
    # the selected Darwin target marker rather than the Linux scheduler.
    darwin-sdk = discoveredPackages.darwin-sdk;
    darwinSdk = self.darwin-sdk;

    darwin-runtimes =
      if stdenv.hostPlatform.isDarwin
      then
        withQualification {
          packageName = "darwin-runtimes";
          platformSupport = darwinRuntimePlatformSupport;
          version = stdenv.darwinRuntimes.version or "0";
          packageProbe = lib.qualification.commandProbe {
            "primary" = {
              "artifacts" = [];
              "expected" = "All three public runtime libraries resolve to Mach-O binaries.";
              "files" = {};
              "input" = "The installed Darwin libc++, libc++abi, and libunwind libraries.";
              "operation" = "Resolve their dylinks and inspect the Mach-O library magic.";
              "steps" = [
                {
                  "argv" = [
                    "@python@"
                    "-c"
                    "import pathlib\nroot = pathlib.Path(\"@out@\")\nmacho_magic = {bytes.fromhex(\"cffaedfe\"), bytes.fromhex(\"feedfacf\")}\nlibraries = [next(root.rglob(name)).resolve() for name in [\"libc++.dylib\", \"libc++abi.dylib\", \"libunwind.dylib\"]]\nassert all(library.read_bytes()[:4] in macho_magic for library in libraries)\nprint(\"darwin-runtimes data passed\")\n"
                  ];
                  "exit_code" = 0;
                  "stderr" = {
                    "exact" = "";
                  };
                  "stdout" = {
                    "exact" = "darwin-runtimes data passed\n";
                  };
                }
              ];
            };
            "badInput" = {
              "artifacts" = [];
              "expected" = "The runtime set rejects the disabled sanitizer artifact.";
              "files" = {};
              "input" = "A request for the disabled AddressSanitizer Darwin runtime.";
              "operation" = "Resolve an undeclared sanitizer dynamic library.";
              "steps" = [
                {
                  "argv" = [
                    "@python@"
                    "-c"
                    "import pathlib, sys\nif pathlib.Path(\"@out@/lib/libclang_rt.asan_osx_dynamic.dylib\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"darwin-runtimes rejected invalid input\\n\")\nraise SystemExit(7)\n"
                  ];
                  "exit_code" = 7;
                  "observes_rejection" = true;
                  "stderr" = {
                    "exact" = "darwin-runtimes rejected invalid input\n";
                  };
                  "stdout" = {
                    "exact" = "";
                  };
                }
              ];
            };
          };
        }
        (withDistributionMeta {
            description = "LLVM runtime libraries for Darwin";
            homepage = "https://llvm.org/";
            license = "Apache-2.0 WITH LLVM-exception";
          }
          stdenv.darwinRuntimes)
      else {
        pname = "darwin-runtimes";
        platformSupport = darwinRuntimePlatformSupport;
        unavailable = true;
      };
    darwinRuntimes = self.darwin-runtimes;

    java-native-foundation =
      if stdenv.hostPlatform.isDarwin
      then discoveredPackages.java-native-foundation
      else callPackage ../toolchain/java/java-native-foundation.nix {declarationOnly = true;};

    # --- stdenv packages (linked, not rebuilt) ---
    gcc =
      withQualification {
        packageName = "gcc";
        platformSupport = linuxDarwinToolchainSupport;
        version = "16.2.0";
        packageProbe = cCompilerProbe "gcc";
      } (
        (withDistributionMeta {
            description = "GNU Compiler Collection with AOS target and runtime defaults";
            homepage = "https://gcc.gnu.org/";
            license = "GPL-3.0-or-later WITH GCC-exception-3.1";
          }
          (
            if stdenv.hostPlatform.isDarwin
            then darwinGcc
            else if stdenv.isCross && stdenv.hostPlatform.isLinux
            # Preserve the public package identity so build dependencies
            # resolve to native GCC rather than the target-hosted wrapper.
            then linuxHostedCc // {pname = "gcc";}
            else stdenv.gcc
          ))
        // {version = "16.2.0";}
      );

    glibc =
      withQualification {
        packageName = "glibc";
        platformSupport = linuxOnlyPublicSupport;
        # Public module compatibility stays at this release pending review.
        version = "=2.39.0";
        packageProbe = lib.qualification.commandProbe {
          "primary" = {
            "artifacts" = [];
            "expected" = "The AOS libc sorts the vector into the exact ascending sequence.";
            "files" = {
              "primary.c" = "#include <stdio.h>\n#include <stdlib.h>\n\nstatic int compare(const void *left, const void *right) {\n    int a = *(const int *)left;\n    int b = *(const int *)right;\n    return (a > b) - (a < b);\n}\n\nint main(void) {\n    int values[] = {23, 5, 42, 17};\n    qsort(values, 4, sizeof(values[0]), compare);\n    return printf(\"%d,%d,%d,%d\\n\", values[0], values[1], values[2], values[3]) < 0;\n}\n";
            };
            "input" = "A C program sorting a fixed integer vector with libc qsort.";
            "operation" = "Compile it and execute it through the packaged dynamic loader and libc.";
            "steps" = [
              {
                "argv" = [
                  "@cc@"
                  "primary.c"
                  "-o"
                  "primary"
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
                  "@python@"
                  "-c"
                  "import pathlib, subprocess\nloader = next(pathlib.Path(\"@out@/lib\").glob(\"ld-linux*.so*\"))\nresult = subprocess.run([str(loader), \"--library-path\", \"@out@/lib\", \"@work@/primary/primary\"], capture_output=True, text=True)\nassert result.returncode == 0 and result.stderr == \"\"\nprint(result.stdout, end=\"\")\n"
                ];
                "exit_code" = 0;
                "stderr" = {
                  "exact" = "";
                };
                "stdout" = {
                  "exact" = "5,17,23,42\n";
                };
              }
            ];
          };
          "badInput" = {
            "artifacts" = [];
            "expected" = "Glibc rejects the unknown conversion and sets EINVAL.";
            "files" = {
              "bad-input.c" = "#include <errno.h>\n#include <iconv.h>\n#include <stdio.h>\n\nint main(void) {\n    errno = 0;\n    iconv_t conversion = iconv_open(\"AOS-NOT-A-CHARSET\", \"UTF-8\");\n    if (conversion != (iconv_t)-1 || errno != EINVAL) {\n        if (conversion != (iconv_t)-1) {\n            iconv_close(conversion);\n        }\n        return 2;\n    }\n    fputs(\"glibc rejected invalid input\\n\", stderr);\n    return 7;\n}\n";
            };
            "input" = "A request for a character-set conversion name that does not exist.";
            "operation" = "Call iconv_open through a program loaded by the packaged libc.";
            "steps" = [
              {
                "argv" = [
                  "@cc@"
                  "bad-input.c"
                  "-o"
                  "bad-input"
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
                  "@python@"
                  "-c"
                  "import pathlib, subprocess, sys\nloader = next(pathlib.Path(\"@out@/lib\").glob(\"ld-linux*.so*\"))\nresult = subprocess.run([str(loader), \"--library-path\", \"@out@/lib\", \"@work@/bad-input/bad-input\"], capture_output=True)\nif result.returncode != 7 or result.stderr != b\"glibc rejected invalid input\\n\":\n    raise SystemExit(2)\nsys.stderr.write(\"glibc rejected invalid input\\n\")\nraise SystemExit(7)\n"
                ];
                "exit_code" = 7;
                "observes_rejection" = true;
                "stderr" = {
                  "exact" = "glibc rejected invalid input\n";
                };
                "stdout" = {
                  "exact" = "";
                };
              }
            ];
          };
        };
      } (
        (withDistributionMeta {
            description = "GNU C Library for the AOS target runtime";
            homepage = "https://www.gnu.org/software/libc/";
            license = "LGPL-2.1-or-later";
          }
          (
            (
              if stdenv.isCross && stdenv.hostPlatform.isLinux
              then linuxHostedGlibc
              else stdenv.glibc
            )
            // lib.optionalAttrs stdenv.hostPlatform.isDarwin {
              dev = stdenv.glibc;
              static = stdenv.glibc;
            }
          ))
        // {version = "2.39.0";}
      );

    binutils =
      withQualification {
        packageName = "binutils";
        platformSupport = linuxDarwinToolchainSupport;
        # No broader interface guarantee is assumed for the tool suite.
        version = "=2.41.0";
        packageProbe = lib.qualification.commandProbe {
          "primary" = {
            "artifacts" = [];
            "expected" = "Strings emits exactly the two qualifying runs.";
            "files" = {
              "sample.bin" = "alpha\nxy\nbravo\n";
            };
            "input" = "Data containing printable runs above and below a five-byte threshold.";
            "operation" = "Extract printable runs of at least five bytes with GNU strings.";
            "steps" = [
              {
                "argv" = [
                  "@out@/bin/strings"
                  "--bytes=5"
                  "@work@/primary/sample.bin"
                ];
                "exit_code" = 0;
                "stderr" = {
                  "exact" = "";
                };
                "stdout" = {
                  "exact" = "alpha\nbravo\n";
                };
              }
            ];
          };
          "badInput" = {
            "artifacts" = [];
            "expected" = "Strings rejects the bound with status 1.";
            "files" = {
              "sample.bin" = "alpha\n";
            };
            "input" = "A minimum string length of zero, outside the accepted positive range.";
            "operation" = "Invoke strings with the invalid length bound.";
            "steps" = [
              {
                "argv" = [
                  "@out@/bin/strings"
                  "--bytes=0"
                  "@work@/bad-input/sample.bin"
                ];
                "exit_code" = 1;
                "observes_rejection" = true;
                "stdout" = {
                  "exact" = "";
                };
              }
            ];
          };
        };
      } (
        (withDistributionMeta {
            description = "GNU binary utilities for the AOS target toolchain";
            license = "GPL-3.0-or-later";
          }
          (
            if stdenv.hostPlatform.isDarwin
            then darwinBinutils
            else if stdenv.isCross && stdenv.hostPlatform.isLinux
            then linuxHostedBinutils
            else stdenv.binutils
          ))
        // {version = "2.41.0";}
      );

    inherit darwinDtraceCompiler appleLibTapi darwinCctoolsLinker;

    cc =
      withQualification {
        packageName = "cc";
        platformSupport = linuxDarwinToolchainSupport;
        version = "0.1.0";
        packageProbe = cCompilerProbe "cc";
      } (
        (withDistributionMeta {
            description = "AOS C and C++ compiler wrapper toolchain";
            homepage = null;
            license = "GPL-3.0-or-later WITH GCC-exception-3.1";
          }
          (
            if stdenv.hostPlatform.isDarwin
            then darwinCc
            else if stdenv.isCross && stdenv.hostPlatform.isLinux
            then linuxHostedCc
            else stdenv.cc
          ))
        // {version = "0.1.0";}
      );

    # The unwrapped gcc-16.2.0-stage2. `pkgs.gcc` is the wrapped
    # gcc-16.2.0-wrapped; the perl Config scrub needs to substitute and block
    # the unwrapped one, since that's what Configure records via specs/PATH.
    gccUnwrapped =
      withQualification {
        packageName = "gccUnwrapped";
        platformSupport = linuxDarwinToolchainSupport;
        version =
          if stdenv.hostPlatform.isDarwin
          then darwinGcc.version
          else "16.2.0";
        packageProbe = cCompilerProbe "gcc";
      } (
        (withDistributionMeta {
            description = "Unwrapped GNU Compiler Collection for the AOS target toolchain";
            homepage = "https://gcc.gnu.org/";
            license = "GPL-3.0-or-later WITH GCC-exception-3.1";
          }
          (
            if stdenv.hostPlatform.isDarwin
            then darwinGcc
            else if stdenv.isCross && stdenv.hostPlatform.isLinux
            then linuxHostedGcc
            else if stdenv ? gccStage2
            then stdenv.gccStage2
            else stdenv.gcc
          ))
        // {
          version =
            if stdenv.hostPlatform.isDarwin
            then darwinGcc.version
            else "16.2.0";
        }
      );

    gcc-libs = withPlatformSupport discoveredPackages.gcc-libs (withDistributionMeta {
        description = "GCC runtime libraries";
        homepage = "https://gcc.gnu.org/";
        license = "GPL-3.0-or-later WITH GCC-exception-3.1";
      } (
        if stdenv.hostPlatform.isDarwin
        then darwinGcc
        else if stdenv.isCross && stdenv.hostPlatform.isLinux
        then linuxTargetGccLibs
        else discoveredPackages.gcc-libs
      ));

    getent =
      withQualification {
        packageName = "getent";
        platformSupport = linuxOnlyPublicSupport;
        # The selected libc output inherits its owning package policy.
        version = self.glibc.versionRequirement;
        packageProbe = lib.qualification.commandProbe {
          "primary" = {
            "artifacts" = [];
            "expected" = "Getent returns the protocol number 6 record for TCP.";
            "files" = {};
            "input" = "The TCP protocol key in the files-backed protocols database.";
            "operation" = "Resolve the key through getent with the files service selected explicitly.";
            "steps" = [
              {
                "argv" = [
                  "@python@"
                  "-c"
                  "import subprocess\nresult = subprocess.run([\"@out@/bin/getent\", \"--service=files\", \"protocols\", \"tcp\"], capture_output=True, text=True)\nassert result.returncode == 0, result.stderr\nfields = result.stdout.split()\nassert fields[0] == \"tcp\" and fields[1] == \"6\"\nprint(\"getent operation passed\")\n"
                ];
                "exit_code" = 0;
                "stderr" = {
                  "exact" = "";
                };
                "stdout" = {
                  "exact" = "getent operation passed\n";
                };
              }
            ];
          };
          "badInput" = {
            "artifacts" = [];
            "expected" = "Getent rejects the unknown database name.";
            "files" = {};
            "input" = "A database name that getent does not support.";
            "operation" = "Resolve a key through the unknown database.";
            "steps" = [
              {
                "argv" = [
                  "@python@"
                  "-c"
                  "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/getent\", \"aos-unknown-database\", \"key\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"getent rejected invalid input\\n\")\nraise SystemExit(7)\n"
                ];
                "exit_code" = 7;
                "observes_rejection" = true;
                "stderr" = {
                  "exact" = "getent rejected invalid input\n";
                };
                "stdout" = {
                  "exact" = "";
                };
              }
            ];
          };
        };
      } (
        (withDistributionMeta {
            description = "Name service database lookup utility from GNU C Library";
            homepage = "https://www.gnu.org/software/libc/";
            license = "LGPL-2.1-or-later";
          }
          (lib.getOutput "getent" stdenv.glibc))
        // {
          version = "2.39.0";
          passthru.evidenceSources = stdenv.glibc.passthru.evidenceSources;
        }
      );

    # The bootstrap shell serves builders; interactive shells use the public
    # recipe with ncurses terminal support on both native and cross targets.
    bash = let
      publicBash = withDefaultMaintainers discoveredPackages.bash;
    in
      publicBash
      // lib.optionalAttrs (!stdenv.isCross && stdenv ? bash) {
        passthru =
          (publicBash.passthru or {})
          // {
            # Native bootstrap tools retain shebang references to stdenv.bash.
            evidenceRuntimePackages =
              (publicBash.passthru.evidenceRuntimePackages or [])
              ++ [stdenv.bash];
          };
      };
  }
  // lib.genAttrs bootstrapToolNames (name:
    withPlatformSupport discoveredPackages.${name} (withDefaultMaintainers (
      if stdenv.isCross
      then discoveredPackages.${name}
      else withBootstrapPublication name
    )))
  # The full patched-QEMU suite boots its build under KVM, so it exists only
  # in native package sets. Cross image assembly freezes every exposed package
  # path; an attribute that refuses cross evaluation would abort it.
  // lib.optionalAttrs (!stdenv.isCross) {
    qemu-crucible-full-test-suite = callPackage ../emulation/qemu.nix {
      pname = "qemu-crucible";
      enablePlugins = true;
      applyCruciblePatch = true;
      testOnlyNonDistributable = true;
      fullUpstreamTestSuiteOnly = true;
      # The outer VM is deliberately the generic, unpatched package.
      qemuTestRunner = self.qemu;
    };
  }
