# lib/testing/integration.nix — Higher-level integration test wrappers
#
# Provides convenience functions built on top of mkVMTest (headless mode)
# for common integration test patterns:
#
#   mkLinkCheck       — Compile, link, and run a C program against a library
#   mkToolCheck       — Run a CLI tool and optionally verify output
#   mkCompileCheck    — Compile-only (no run) to verify headers/linkage
#   mkCxxCompileCheck — Compile and run a C++ program
#   mkSONAMECheck     — Verify SONAME exists on shared libraries
#   mkRPATHCheck      — Verify RPATH entries point to valid dirs
#   mkSymbolCheck     — Verify symbols are exported from a shared library
#   mkVersionCheck    — Compare header version macros to runtime version
#   mkDynLinkerCheck  — Verify ELF interpreter exists
#
# All tests run in headless microVMs with no systemd and no agent.
# The test script IS the init process (PID 1).
{
  pkgs,
  lib,
  mkVMTest,
}: let
  compileChecks = import ./_integration-compile.nix {inherit pkgs mkVMTest;};
  elfChecks = import ./_integration-elf.nix {inherit pkgs mkVMTest;};
in {
  inherit
    (compileChecks)
    mkLinkCheck
    mkToolCheck
    mkCompileCheck
    mkCxxCompileCheck
    mkVersionCheck
    ;
  inherit
    (elfChecks)
    mkSONAMECheck
    mkRPATHCheck
    mkSymbolCheck
    mkDynLinkerCheck
    ;
}
