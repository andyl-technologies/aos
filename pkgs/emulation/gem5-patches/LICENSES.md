# gem5 native patch license inventory

Upstream revision: `f5c5a6e390f55dd5984977815bf9d0bd05da6945`
(gem5 25.1.0.1). Every modified upstream file retains its complete original
copyright and license notice. No upstream source file is added or removed.

| Patch | Modified upstream files | Preserved license |
| --- | --- | --- |
| `compiler-target-query.patch` | `SConstruct` | BSD three-clause notice, including upstream hardware intellectual-property scope statement |
| `reproducible-build-environment.patch` | `site_scons/gem5_scons/defaults.py` | BSD three-clause notice, including upstream hardware intellectual-property scope statement |
| `nondraining-event-boundary.patch` | `src/sim/simulate.hh`, `src/sim/simulate.cc`, `src/python/pybind11/event.cc`, `src/python/m5/simulate.py` | Each file's BSD three-clause notice and copyright holders |
| `time-buffer-value-initialization.patch` | `src/cpu/timebuf.hh` | Original BSD three-clause notice and copyright holders |
| `aarch64-pmull64.patch` | `src/arch/arm/isa/formats/neon64.isa`, `src/arch/arm/isa/insts/neon64.isa` | Original BSD three-clause notices retained, including Arm's hardware intellectual-property scope statement |
| `x86-cpuid-subleaf-bounds.patch` | `src/arch/x86/cpuid.cc` | Original BSD three-clause notice and copyright holders |
| `terminal-output-publication.patch` | `src/sim/simulate.hh`, `src/sim/simulate.cc`, `src/dev/serial/Terminal.py`, `src/dev/serial/terminal.hh`, `src/dev/serial/terminal.cc` | Original BSD three-clause notices and copyright holders retained, including Arm's hardware intellectual-property scope statement |

The installed gem5 package retains upstream `LICENSE` and bundled dependency
license/notice files. The source manifest binds the exact upstream revision,
recipe, and patch digests. It does not relicense upstream or qualify a Crucible
profile. The GCC-16 pipeline buffer reproducer (`../_gem5/time-buffer-check.cc`)
is separately marked MIT; Nix recipes follow the repository's applicable file
license.
