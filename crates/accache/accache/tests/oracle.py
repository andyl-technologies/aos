"""Compare compiler behavior with direct execution and pinned sccache.

Every fixture uses identical compiler paths, arguments, environment, working
and output directories for all three implementations. Output inventories are
observed independently of accache's declarations, so a missing side artifact
cannot make the test pass. Warm runs remove every generated artifact first.
The private sccache server is bounded by this process and stopped in finally.
"""

from dataclasses import dataclass, field
import fnmatch
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import struct
import sys
import tempfile


@dataclass
class Fixture:
    """Describe a deterministic invocation and optional input mutation."""

    name: str
    compiler: str
    arguments: list[str]
    sources: dict[str, str]
    changes: dict[str, str] = field(default_factory=dict)
    cacheable: bool = True
    exit_code: int = 0
    precompile: list[str] = field(default_factory=list)
    nondeterministic_outputs: set[str] = field(default_factory=set)
    direct_exit_code: int | None = None
    oracle_input_invalidation: bool = False
    oracle_bypass: bool = False
    stdin: bytes | None = None


def fixtures(gcc, clang, rustc):
    """Exercise parser families, artifact families, and unchanged bypasses."""
    c_sources = {
        "source.c": '#include "value.h"\nint answer(void) { return VALUE; }\n',
        "value.h": "#define VALUE 42\n",
    }
    for name, compiler in [("gcc", gcc), ("clang", clang)]:
        base = ["-c", "source.c", "-o", "source.o"]
        for suffix, flags in [
            ("ordinary", []),
            ("optimization", ["-O3", "-march=x86-64", "-mtune=generic", "-fno-math-errno"]),
            ("debug", ["-g", "-gdwarf-4", "-fdebug-prefix-map=/build=/source"]),
            ("split-debug", ["-g", "-gsplit-dwarf"]),
            ("optional-split-debug", ["-gsplit-dwarf"]),
            ("coverage", ["--coverage"]),
            ("test-coverage", ["-ftest-coverage"]),
            ("profile-arcs", ["-fprofile-arcs"]),
            ("profile-generation", ["-fprofile-generate"]),
            ("depfile", ["-MD", "-MF", "source.d", "-MT", "custom-target"]),
            ("quoted-dep-target", ["-MD", "-MF", "source.d", "-MQ", "custom target"]),
            ("default-depfile", ["-MMD", "-MP"]),
            ("include", ["-include", "value.h", "-I.", "-isystem", "."]),
            ("defines", ["-DUNUSED=123", "-UUNUSED", "-fPIC", "-fvisibility=hidden"]),
            ("lto", ["-flto"]),
            ("address-sanitizer", ["-fsanitize=address"]),
            ("openmp", ["-fopenmp"]),
            ("stack-protector", ["-fstack-protector-strong"]),
        ]:
            # Give independent cases distinct compiler identities. Otherwise
            # sccache can reuse an earlier object-only entry for a depfile case,
            # then fall back on its next direct-mode lookup (no stored .d).
            yield Fixture(name + "-" + suffix, compiler,
                          base + flags + ["-frandom-seed=" + name + "-" + suffix], c_sources,
                          {"value.h": "#define VALUE 73\n"})

        # These accepted frontend options do not create extra artifacts, but
        # their spelling and argument shape still have to reach the compiler.
        # Edit the included header to test the dependency probe as well.
        for suffix, flags in [
            ("pedantic", ["-pedantic"]),
            ("w-pedantic", ["-Wpedantic"]),
            ("werror-pedantic", ["-Werror=pedantic"]),
            ("pedantic-errors", ["-pedantic-errors"]),
            ("trigraphs", ["-trigraphs"]),
            ("nostdinc", ["-nostdinc"]),
            ("nostdinc-cxx", ["-nostdinc++"]),
            ("no-diagnostics-color", ["-fno-diagnostics-color"]),
            ("assertion", ["-AFOO=BAR"]),
        ]:
            fixture = name + "-frontend-" + suffix
            yield Fixture(fixture, compiler,
                          base + flags + ["-frandom-seed=" + fixture], c_sources,
                          {"value.h": "#define VALUE 73\n"})

        if name == "gcc":
            frontend_options = [
                ("param", ["--param", "max-inline-insns-single=30"]),
                ("working-directory", ["-fworking-directory"]),
                ("no-working-directory", ["-fno-working-directory"]),
                ("isysroot", ["-isysroot", "."]),
                ("imultilib", ["-imultilib", "."]),
                ("xlinker", ["-Xlinker", "-z"]),
                ("linker-option", ["-z", "now"]),
                ("long-sysroot", ["--sysroot", "."]),
                ("separated-assertion", ["-A", "FOO=BAR"]),
                ("framework-search", ["-F", "."]),
                ("library-search", ["-L", "."]),
                ("remap", ["-remap"]),
            ]
        else:
            frontend_options = [
                ("color-diagnostics", ["-fcolor-diagnostics"]),
                ("no-color-diagnostics", ["-fno-color-diagnostics"]),
                ("integrated-assembler", ["-fintegrated-as"]),
                ("relax-all", ["-mrelax-all"]),
                ("optimization-record-passes", ["-foptimization-record-passes=inline"]),
                ("save-optimization-record", ["-fsave-optimization-record"]),
                ("suppressed-optimization-record", ["-foptimization-record-passes=inline",
                                                     "-fno-save-optimization-record"]),
                ("debug-compilation-dir", ["-fdebug-compilation-dir=."]),
                ("iframework", ["-iframework", "."]),
                ("stdlib", ["-stdlib=libstdc++"]),
                ("install-name", ["-install_name", "name"]),
                ("unknown-cuda-warning", ["-Wno-unknown-cuda-version"]),
                ("debug-info-kind", ["-debug-info-kind=limited"]),
                ("codeview", ["-gcodeview"]),
                ("constructor-aliases", ["-mconstructor-aliases"]),
                ("mlir", ["-mmlir", "test"]),
                ("external-assembler-spelling", ["-no-integrated-as"]),
                ("xlinker", ["-Xlinker", "-z"]),
                ("unused-parameter-warning", ["-Wno-unused-parameter"]),
                ("separated-debug-compilation-dir", ["-fdebug-compilation-dir", "."]),
                ("integrated-assembler-spelling", ["-integrated-as"]),
                ("separated-target", ["-target", "x86_64-unknown-linux-gnu"]),
            ]
        for suffix, flags in frontend_options:
            fixture = name + "-frontend-" + suffix
            yield Fixture(fixture, compiler,
                          base + flags + ["-frandom-seed=" + fixture,
                                          "-fdiagnostics-color=always"], c_sources,
                          {"value.h": "#define VALUE 73\n"},
                          cacheable=suffix != "save-optimization-record")

        bypass_modes = [
            ("syntax-only", ["-fsyntax-only"]),
            ("save-temps", ["-save-temps=obj"]),
        ]
        if name == "clang":
            bypass_modes.append(("long-save-temps", ["--save-temps=obj"]))
        for suffix, flags in bypass_modes:
            # These accepted driver modes have no ordinary single-object
            # cache contract. Both wrappers must leave every side file intact.
            yield Fixture(name + "-" + suffix, compiler,
                          base + flags, c_sources, cacheable=False)

        # A dependency request forwarded directly to CPP writes a second
        # output. The cache's own dependency probe must not write that output
        # before the compile, and a warm hit must restore it with the object.
        for suffix, flag in [("wp-md", "-Wp,-MD,forwarded.d"),
                             ("wp-mmd", "-Wp,-MMD,forwarded.d")]:
            yield Fixture(name + "-" + suffix, compiler, base + [flag], c_sources,
                          {"value.h": "#define VALUE 73\n"})
        if name == "gcc":
            yield Fixture("gcc-callgraph-info", compiler,
                          base + ["-fcallgraph-info=su"], c_sources,
                          cacheable=False)
            yield Fixture("gcc-wp-mixed-md", compiler,
                          base + ["-Wp,-DUNUSED=1,-MD,forwarded.d"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-xpreprocessor-md", compiler,
                          base + ["-Xpreprocessor", "-MD", "-Xpreprocessor", "forwarded.d"],
                          c_sources, {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-xpreprocessor-mmd", compiler,
                          base + ["-Xpreprocessor", "-MMD", "-Xpreprocessor", "forwarded.d"],
                          c_sources, {"value.h": "#define VALUE 73\n"})
            for suffix, flags in [
                ("wa-depfile", ["-Wa,--MD,asm.d"]),
                ("wa-mixed-depfile", ["-Wa,--noexecstack,--MD,asm.d"]),
                ("xassembler-depfile", ["-Xassembler", "--MD", "-Xassembler", "asm.d"]),
                ("wa-listing", ["-Wa,-al=listing.lst"]),
                ("xassembler-listing", ["-Xassembler", "-al=listing.lst"]),
                ("wa-listing-and-depfile", ["-Wa,-al=listing.lst,--MD,asm.d"]),
            ]:
                yield Fixture("gcc-" + suffix, compiler,
                              base + ["-pipe", *flags, "-frandom-seed=" + suffix], c_sources,
                              {"value.h": "#define VALUE 73\n"})
        else:
            yield Fixture("clang-compilation-database", compiler,
                          base + ["-MJ", "compile.json"], c_sources,
                          cacheable=False)
            for suffix, flags in [
                ("md", ["-Wp,-MD,forwarded.d,-DUNUSED=1"]),
                ("mmd", ["-Wp,-MMD,forwarded.d,-DUNUSED=1"]),
                ("mf", ["-Wp,-MD,forwarded.d,-DUNUSED=1", "-MF", "driver.d"]),
                ("mf-before", ["-MF", "driver.d", "-Wp,-MD,forwarded.d,-DUNUSED=1"]),
            ]:
                fixture = "clang-wp-mixed-" + suffix
                yield Fixture(fixture, compiler,
                              base + flags + ["-frandom-seed=" + fixture], c_sources,
                              {"value.h": "#define VALUE 73\n"})
            yield Fixture("clang-external-assembler-depfile", compiler,
                          base + ["-pipe", "-fno-integrated-as", "-Wa,--MD,asm.d",
                                  "-frandom-seed=external-assembler-depfile"], c_sources,
                          {"value.h": "#define VALUE 73\n"},
                          nondeterministic_outputs={"asm.d"})
            yield Fixture("clang-external-assembler-listing", compiler,
                          base + ["-pipe", "-fno-integrated-as", "-Wa,-al=listing.lst",
                                  "-frandom-seed=external-assembler-listing"], c_sources,
                          {"value.h": "#define VALUE 73\n"},
                          nondeterministic_outputs={"listing.lst"})
        yield Fixture(name + "-imacros", compiler,
                      base + ["-imacros", "macros.h"],
                      {"source.c": "int answer(void) { return VALUE; }\n",
                       "macros.h": "#define VALUE 42\n"},
                      {"macros.h": "#define VALUE 73\n"})
        yield Fixture(name + "-iquote", compiler,
                      base + ["-iquote", "headers"],
                      {"source.c": c_sources["source.c"],
                       "headers/value.h": c_sources["value.h"]},
                      {"headers/value.h": "#define VALUE 73\n"})

        if name == "gcc":
            # These search modes put the header at different points in GCC's
            # include order. The header edit must invalidate all four actions.
            for suffix, flags in [
                ("idirafter", ["-idirafter", "headers"]),
                ("iwithprefix", ["-iprefix", "headers/", "-iwithprefix", "."]),
                ("iwithprefixbefore", ["-iprefix", "headers/",
                                       "-iwithprefixbefore", "."]),
                ("nostdinc", ["-nostdinc", "-Iheaders"]),
            ]:
                yield Fixture("gcc-" + suffix, compiler,
                              base + flags + ["-frandom-seed=gcc-" + suffix],
                              {"source.c": "#include <value.h>\n"
                                           "int answer(void) { return VALUE; }\n",
                               "headers/value.h": "#define VALUE 42\n"},
                              {"headers/value.h": "#define VALUE 73\n"})

        yield Fixture(name + "-stack-usage", compiler,
                      base + ["-fstack-usage"], c_sources,
                      {"value.h": "#define VALUE 73\n"}, cacheable=False)
        if name == "gcc":
            yield Fixture("gcc-aux-info", compiler,
                          base + ["-aux-info", "source.aux"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-aux-info-joined", compiler,
                          base + ["-aux-info=source.aux"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-tree-dump", compiler,
                          base + ["-fdump-tree-original"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-multiple-dumps", compiler,
                          base + ["-fdump-tree-original", "-fdump-rtl-expand"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-tree-all-dumps", compiler,
                          base + ["-O2", "-fdump-tree-all"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-statistics-dump", compiler,
                          base + ["-O2", "-fdump-statistics-stats"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            analyzer_sources = {
                "source.c": '#include "value.h"\nint answer(int *p) { return *p + VALUE; }\n',
                "value.h": "#define VALUE 42\n",
            }
            for suffix, flag, nondeterministic in [
                ("text", "-fdump-analyzer", {"source.c.analyzer.txt"}),
                ("exploded-graph", "-fdump-analyzer-exploded-graph", {"source.c.eg.dot"}),
                ("exploded-nodes-2", "-fdump-analyzer-exploded-nodes-2", {"source.c.eg.txt"}),
                ("exploded-nodes-3", "-fdump-analyzer-exploded-nodes-3", {"source.c.en-*.txt"}),
                ("state-purge", "-fdump-analyzer-state-purge", set()),
                ("supergraph", "-fdump-analyzer-supergraph", set()),
                ("json", "-fdump-analyzer-json", set()),
            ]:
                yield Fixture("gcc-analyzer-" + suffix, compiler,
                              base + ["-fanalyzer", flag], analyzer_sources,
                              {"value.h": "#define VALUE 73\n"},
                              nondeterministic_outputs=nondeterministic)
            diagnostic_sources = {
                "source.c": ('#include "value.h"\n'
                             'int answer(void) { int *p = 0; return *p + VALUE; }\n'),
                "value.h": "#define VALUE 42\n",
            }
            for suffix, flag in [
                ("exploded-paths", "-fdump-analyzer-exploded-paths"),
                ("feasibility", "-fdump-analyzer-feasibility"),
            ]:
                # These dumps only appear when the analyzer finds a path to a
                # diagnostic. A null dereference supplies a stable path.
                yield Fixture("gcc-analyzer-" + suffix, compiler,
                              base + ["-fanalyzer", flag], diagnostic_sources,
                              {"value.h": "#define VALUE 73\n"})
            infinite_loop_sources = {
                "source.c": ('#include "value.h"\n'
                             'void answer(void) { for (;;) { volatile int x = VALUE; (void)x; } }\n'),
                "value.h": "#define VALUE 42\n",
            }
            yield Fixture("gcc-analyzer-infinite-loop", compiler,
                          base + ["-fanalyzer", "-fdump-analyzer-infinite-loop"],
                          infinite_loop_sources, {"value.h": "#define VALUE 73\n"})
            for suffix in ["debug", "earlydebug"]:
                yield Fixture("gcc-" + suffix + "-dump", compiler,
                              base + ["-g", "-fdump-" + suffix], c_sources,
                              {"value.h": "#define VALUE 73\n"},
                              nondeterministic_outputs={"source.c.*." + suffix})
            for suffix in ["noaddr", "unnumbered", "unnumbered-links",
                           "internal-locations", "passes"]:
                yield Fixture("gcc-dump-" + suffix, compiler,
                              base + ["-g", "-fdump-" + suffix], c_sources,
                              {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-debug-dumps", compiler,
                          base + ["-da"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-joined-debug-dumps", compiler,
                          base + ["-dumpbase=custom"], c_sources)
            yield Fixture("gcc-debug-assembly", compiler,
                          base + ["-dA"], c_sources)
            for stream in ["stdout", "stderr"]:
                yield Fixture(f"gcc-tree-dump-{stream}", compiler,
                              base + [f"-fdump-tree-original={stream}"], c_sources,
                              {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-explicit-tree-dump", compiler,
                          base + ["-fdump-tree-original=report.txt"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-go-spec", compiler,
                          base + ["-fdump-go-spec=spec.go"],
                          {"source.c": '#include "value.h"\n'
                                       'struct point { int x; };\n'
                                       'int answer(void) { return VALUE; }\n',
                           "value.h": "#define VALUE 42\n"},
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-optimization-record", compiler,
                          base + ["-O2", "-fsave-optimization-record"], c_sources,
                          {"value.h": "#define VALUE 73\n"},
                          nondeterministic_outputs={"source.c.opt-record.json.gz"})
            for suffix, option in [
                ("default", "-fdump-final-insns"),
                ("dot", "-fdump-final-insns=."),
                ("explicit", "-fdump-final-insns=final.gkd"),
            ]:
                yield Fixture("gcc-final-insns-" + suffix, compiler,
                              base + ["-O2", option], c_sources,
                              {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-opt-report", compiler,
                          base + ["-O2", "-fopt-info-optimized=report.txt"],
                          {"source.c": ('#include "value.h"\n'
                                        'static inline int square(int x) { return x * x; }\n'
                                        'int answer(void) { return square(VALUE); }\n'),
                           "value.h": "#define VALUE 42\n"},
                          {"value.h": "#define VALUE 73\n"})
            yield Fixture("gcc-sarif-report", compiler,
                          base + ["-fdiagnostics-format=sarif-file"], c_sources,
                          {"value.h": "#define VALUE 73\n"},
                          nondeterministic_outputs={"source.c.sarif"})
            yield Fixture("gcc-sarif-nested-output", compiler,
                          ["-c", "source.c", "-o", "objects/source.c.o",
                           "-fdiagnostics-format=sarif-file"],
                          c_sources | {"objects/.keep": ""},
                          nondeterministic_outputs={"objects/source.c.c.sarif"})
            yield Fixture("gcc-add-sarif-output", compiler,
                          base + ["-fdiagnostics-add-output=sarif:file=added.sarif"],
                          c_sources, {"value.h": "#define VALUE 73\n"},
                          nondeterministic_outputs={"added.sarif"})
            yield Fixture("gcc-add-default-sarif", compiler,
                          base + ["-fdiagnostics-add-output=sarif"], c_sources,
                          {"value.h": "#define VALUE 73\n"},
                          nondeterministic_outputs={"source.c.sarif"})
            yield Fixture("gcc-set-sarif-output", compiler,
                          base + ["-fdiagnostics-set-output=sarif:file=set.sarif"],
                          c_sources, nondeterministic_outputs={"set.sarif"})
            yield Fixture("gcc-sarif-output-parameters", compiler,
                          base + ["-fdiagnostics-set-output=sarif:version=2.1,file=parameters.sarif"],
                          c_sources, nondeterministic_outputs={"parameters.sarif"})
            yield Fixture("gcc-multiple-sarif-outputs", compiler,
                          base + ["-fdiagnostics-add-output=sarif:file=added.sarif",
                                  "-fdiagnostics-set-output=sarif:file=set.sarif"],
                          c_sources, nondeterministic_outputs={"added.sarif", "set.sarif"})
            yield Fixture("gcc-sarif-then-text", compiler,
                          base + ["-fdiagnostics-format=sarif-file",
                                  "-fdiagnostics-format=text"],
                          c_sources, nondeterministic_outputs={"source.c.sarif"})
            yield Fixture("gcc-html-output", compiler,
                          base + ["-fdiagnostics-add-output=experimental-html"],
                          c_sources, nondeterministic_outputs={"source.c.html"})
            yield Fixture("gcc-html-output-options", compiler,
                          base + ["-fdiagnostics-set-output=experimental-html:css=no,javascript=no,file=report.html"],
                          c_sources, nondeterministic_outputs={"report.html"})
            diagram_sources = {
                "source.c": '#include "value.h"\n'
                            'int answer(void) { int *p = 0; return *p + VALUE; }\n',
                "value.h": "#define VALUE 42\n",
            }
            for suffix, options, report in [
                ("cfgs", "cfgs=yes", "cfgs.html"),
                ("state-diagrams", "show-state-diagrams=yes", "state.html"),
                ("graph-details", "show-state-diagrams=yes,show-graph-dot-src=yes,show-graph-sarif=yes",
                 "details.html"),
            ]:
                yield Fixture("gcc-html-" + suffix, compiler,
                              base + ["-fanalyzer", "-fdiagnostics-add-output=experimental-html:"
                                      + options + ",file=" + report], diagram_sources,
                              {"value.h": "#define VALUE 73\n"},
                              nondeterministic_outputs={report})
            yield Fixture("gcc-text-output-options", compiler,
                          base + ["-Wall", "-fdiagnostics-add-output=text:color=no,show-nesting=no,cfgs=no"],
                          {"source.c": "int answer(void) { int unused = 1; return 42; }\n"})
        else:
            yield Fixture("clang-serialized-diagnostics", compiler,
                          base + ["--serialize-diagnostics", "source.dia"], c_sources,
                          {"value.h": "#define VALUE 73\n"})
            for suffix, flag in [
                ("extract-api-ignores", "--extract-api-ignores=extra.txt"),
                ("embed-offload-object", "-fembed-offload-object=extra.txt"),
                ("sanitize-system-ignorelist", "-fsanitize-system-ignorelist=extra.txt"),
                ("ms-hotpatch-functions", "-fms-secure-hotpatch-functions-file=extra.txt"),
            ]:
                fixture = "clang-frontend-file-" + suffix
                yield Fixture(fixture, compiler,
                              base + [flag, "-frandom-seed=" + fixture],
                              c_sources | {"extra.txt": "first\n"},
                              {"extra.txt": "second\n"},
                              oracle_input_invalidation=True)
        yield Fixture(name + "-default-output", compiler, ["-c", "source.c"], c_sources)
        yield Fixture(name + "-joined-output", compiler, ["-c", "source.c", "-osource.o"], c_sources)
        yield Fixture(name + "-response", compiler, ["@arguments.rsp"], c_sources | {
            "arguments.rsp": '-c source.c @nested.rsp -o "source output.o"\n',
            "nested.rsp": '-O2 -D"UNUSED=7"\n',
        }, {"nested.rsp": "-O3 -DUNUSED=8\n"})
        yield Fixture(name + "-spaced-dependencies", compiler,
                      ["-c", "source with space.c", "-MMD", "-MF", "source.d",
                       "-o", "source.o"],
                      {"source with space.c": '#include "header with space.h"\nint answer(void) { return VALUE; }\n',
                       "header with space.h": "#define VALUE 42\n"},
                      {"header with space.h": "#define VALUE 73\n"})
        yield Fixture(name + "-cplusplus", compiler,
                      ["-c", "source.cc", "-std=c++20", "-O2", "-o", "source.o"],
                      {"source.cc": "template<int N> struct V { static constexpr int value = N; }; int answer() { return V<42>::value; }\n"})
        yield Fixture(name + "-warnings", compiler, base + ["-Wall", "-Wextra", "-fdiagnostics-color=always"],
                      {"source.c": "int answer(int unused) { return 42; }\n"})
        yield Fixture(name + "-preprocessed", compiler, ["-c", "source.i", "-o", "source.o"],
                      {"source.i": "int answer(void) { return 42; }\n"})
        # sccache forces this color option internally; supplying it explicitly
        # makes Clang's unused-option diagnostic identical in all three runs.
        yield Fixture(name + "-assembly", compiler,
                      ["-c", "source.s", "-o", "source.o", "-fdiagnostics-color=always"],
                      {"source.s": ".text\n.globl answer\nanswer:\n.byte 0xc3\n"})
        yield Fixture(name + "-assembly-cpp", compiler, ["-c", "source.S", "-o", "source.o"],
                      {"source.S": '#include "value.h"\n.text\n.globl answer\nanswer:\n.byte VALUE\n',
                       "value.h": "#define VALUE 0xc3\n"})
        yield Fixture(name + "-assembly-include", compiler,
                      ["-c", "source.S", "-I.", "-o", "source.o"],
                      {"source.S": '.text\n.globl answer\nanswer:\n.include "fragment.inc"\n',
                       "fragment.inc": ".byte 0xc3\n"})
        yield Fixture(name + "-failed", compiler, base,
                      {"source.c": "#error intentional oracle failure\n"}, cacheable=False, exit_code=1)
        yield Fixture(name + "-preprocess-only", compiler, ["-E", "source.c"], c_sources, cacheable=False)
        yield Fixture(name + "-unknown-invalid", compiler, base + ["-faccache-intentionally-invalid"],
                      c_sources, cacheable=False, exit_code=1)
        if name == "gcc":
            yield Fixture("gcc-frontend-unsupported-vfs-stat-cache", compiler,
                          base + ["-ivfsstatcache", "."], c_sources,
                          cacheable=False, exit_code=1)
            yield Fixture("gcc-stdin-source", compiler,
                          ["-x", "c", "-c", "-", "-o", "source.o"], {},
                          cacheable=False, oracle_bypass=True,
                          stdin=b"int answer(void) { return 42; }\n")
            for suffix, flags, exit_code in [
                ("long-save-temps-cwd", ["--save-temps=cwd"], 1),
                ("short-save-temps-cwd", ["-save-temps=cwd"], 0),
                ("no-line-markers", ["-P"], 0),
                ("modules-ts", ["-fmodules-ts"], 0),
                ("modules", ["-fmodules"], 0),
                ("no-profile-generate", ["-fno-profile-generate"], 0),
                ("no-profile-use", ["-fno-profile-use"], 0),
                ("repository", ["-frepo"], 0),
                ("index-store-path", ["-index-store-path", "index"], 1),
                ("separated-g", ["-G", "0"], 1),
                ("separated-version", ["-V", "16"], 1),
                ("arch", ["-arch", "x86_64"], 1),
                ("binary-format", ["-b", "x86_64"], 1),
                ("long-save-temps", ["--save-temps"], 0),
                ("short-save-temps", ["-save-temps"], 0),
                ("make-dependencies", ["-MM"], 0),
                ("make-all-dependencies", ["-M"], 0),
            ]:
                yield Fixture("gcc-frontend-bypass-" + suffix, compiler,
                              base + flags + (["-fdiagnostics-color=always"]
                                              if exit_code == 0 else []), c_sources,
                              {"value.h": "#define VALUE 73\n"},
                              cacheable=False, exit_code=exit_code,
                              oracle_bypass=True)
        else:
            for suffix, flags in [
                ("dependent-lib", ["--dependent-lib=unused"]),
                ("reduced-bmi-precompile", ["--precompile-reduced-bmi"]),
                ("cuda-variadic", ["-fcuda-allow-variadic-functions"]),
                ("assignment-tracking", ["-fexperimental-assignment-tracking=1"]),
                ("no-pch-timestamp", ["-fno-pch-timestamp"]),
                ("ctor-homing", ["-fuse-ctor-homing"]),
                ("no-opaque-pointers", ["-no-opaque-pointers"]),
                ("verify", ["-verify"]),
                ("gcc-toolchain", ["-gcc-toolchain", "."]),
                ("plugin-arg", ["-plugin-arg-test=unused"]),
                ("verify-pch", ["-verify-pch"]),
                ("winsysroot", ["/winsysroot", "."]),
                ("long-target", ["--target", "x86_64-unknown-linux-gnu"]),
                ("arch", ["-arch", "x86_64"]),
            ]:
                yield Fixture("clang-frontend-unsupported-" + suffix, compiler,
                              base + flags, c_sources, cacheable=False, exit_code=1)
            for suffix, flags in [
                ("embed-dir", ["--embed-dir=."]),
                ("symbol-graph-dir", ["--symbol-graph-dir=out"]),
                ("dependency-dot", ["-dependency-dot", "out.dot"]),
                ("dsym-dir", ["-dsym-dir", "out"]),
                ("builtin-module-map", ["-fbuiltin-module-map"]),
                ("codegen-data", ["-fcodegen-data-generate=out"]),
                ("cxx-modules", ["-fcxx-modules"]),
                ("implicit-modules", ["-fimplicit-modules"]),
                ("memory-profile", ["-fmemory-profile=out"]),
                ("memory-profile-default", ["-fmemory-profile"]),
                ("modules-cache-path", ["-fmodules-cache-path=out"]),
                ("modules-user-build-path", ["-fmodules-user-build-path", "out"]),
                ("no-profile-instr-generate", ["-fno-profile-instr-generate"]),
                ("no-profile-instr-use", ["-fno-profile-instr-use"]),
                ("prebuilt-implicit-modules", ["-fprebuilt-implicit-modules"]),
                ("prebuilt-module-path", ["-fprebuilt-module-path=out"]),
                ("thin-link-bitcode", ["-fthin-link-bitcode=out"]),
                ("module-dependency-dir", ["-module-dependency-dir", "out"]),
                ("dumpdir", ["-dumpdir", "out"]),
                ("working-directory", ["-working-directory", "."]),
                ("save-stats-joined", ["--save-stats=obj"]),
                ("optimization-record-format", ["-fsave-optimization-record=yaml"]),
            ]:
                yield Fixture("clang-frontend-bypass-" + suffix, compiler,
                              base + flags + ["-fdiagnostics-color=always"], c_sources,
                              {"value.h": "#define VALUE 73\n"},
                              cacheable=False, oracle_bypass=True)
            yield Fixture("clang-frontend-bypass-config", compiler,
                          base + ["--config=./compiler.cfg", "-fdiagnostics-color=always"],
                          c_sources | {"compiler.cfg": "-O0\n"},
                          {"compiler.cfg": "-O3\n"},
                          cacheable=False, oracle_bypass=True)
            for suffix, flags in [
                ("analyze", ["--analyze"]),
                ("analyzer-output", ["--analyze", "--analyzer-output", "text"]),
            ]:
                yield Fixture("clang-frontend-bypass-" + suffix, compiler,
                              base + flags + ["-fdiagnostics-color=always"],
                              {"source.c": "int answer(void) { int *p = 0; return *p; }\n"},
                              cacheable=False, oracle_bypass=True)
            yield Fixture("clang-frontend-bypass-module-header", compiler,
                          ["-std=c++20", "-x", "c++-header", "-c",
                           "-fmodule-header=user", "source.hpp", "-o", "source.pcm",
                           "-fdiagnostics-color=always"],
                          {"source.hpp": "inline int answer() { return 42; }\n"},
                          {"source.hpp": "inline int answer() { return 73; }\n"},
                          cacheable=False, oracle_bypass=True)

    # The AOS Clang supports host-only CUDA and HIP without an SDK. These
    # modes use separate driver paths but still need header invalidation and
    # complete object and depfile restoration.
    for language, extension, flags in [
        ("cuda", "cu", ["--cuda-host-only", "-nocudainc", "-nocudalib"]),
        ("hip", "hip", ["--offload-host-only", "-nogpuinc", "-nogpulib",
                        "-fuse-cuid=none"]),
    ]:
        yield Fixture("clang-" + language + "-host", clang,
                      ["-x", language, *flags, "-c", "source." + extension,
                       "-o", "source.o", "-MD", "-MF", "source.d",
                       "-fdiagnostics-color=always"],
                      {"source." + extension: '#include "value.h"\n'
                                               'int answer(void) { return VALUE; }\n',
                       "value.h": "#define VALUE 42\n"},
                      {"value.h": "#define VALUE 73\n"})
    for suffix, flag in [
        ("hip-path", "--hip-path=."),
        ("rocm-path", "--rocm-path=."),
        ("hip-device-lib-path", "--hip-device-lib-path=."),
    ]:
        yield Fixture("clang-hip-host-" + suffix, clang,
                      ["-x", "hip", "--offload-host-only", "-nogpuinc", "-nogpulib",
                       "-fuse-cuid=none", flag, "-c", "source.hip", "-o", "source.o",
                       "-MD", "-MF", "source.d", "-fdiagnostics-color=always"],
                      {"source.hip": '#include "value.h"\n'
                                     'int answer(void) { return VALUE; }\n',
                       "value.h": "#define VALUE 42\n"},
                      {"value.h": "#define VALUE 73\n"})

    for option, spelling in [("hot-cold-split", "separated"),
                             ("enable-merge-functions", "joined")]:
        forwarded = (["-mllvm", "-" + option] if spelling == "separated"
                     else ["-mllvm=-" + option])
        yield Fixture("clang-llvm-" + option + "-boolean", clang,
                      ["-O2", "-c", "source.c", "-o", "source.o",
                       "-MD", "-MF", "source.d", *forwarded],
                      c_sources, {"value.h": "#define VALUE 73\n"})

    for extension, language in [("m", "objc"), ("mm", "objcxx"),
                                ("mi", "objc-preprocessed"), ("mii", "objcxx-preprocessed")]:
        yield Fixture("clang-" + language, clang,
                      ["-c", "source." + extension, "-o", "source.o"],
                      {"source." + extension: "int answer(void) { return 42; }\n"},
                      {"source." + extension: "int answer(void) { return 73; }\n"})

    # PCH/PCM serialize diagnostic configuration. Use sccache's forced color
    # setting explicitly so the reference compiler serializes the same options.
    yield Fixture("clang-pch", clang, ["-x", "c-header", "-c", "header.h", "-o", "header.pch", "-fdiagnostics-color=always"],
                  {"header.h": "#define VALUE 42\n"})
    yield Fixture("clang-xclang-pch", clang,
                  ["-x", "c-header", "-Xclang", "-emit-pch", "-c", "header.h",
                   "-o", "header.pch", "-fdiagnostics-color=always"],
                  {"header.h": "#define VALUE 42\n"},
                  {"header.h": "#define VALUE 73\n"})
    for name, compiler, precompiled, include in [
        ("gcc", gcc, "header.h.gch", []),
        ("clang", clang, "header.pch", ["-include-pch", "header.pch"]),
    ]:
        yield Fixture(name + "-pch-consumer", compiler,
                      ["-c", "consumer.c", "-o", "consumer.o", *include,
                       "-fdiagnostics-color=always"],
                      {"header.h": "#define VALUE 42\n",
                       "consumer.c": '#include "header.h"\nint answer(void) { return VALUE + 1; }\n'},
                      {"consumer.c": '#include "header.h"\nint answer(void) { return VALUE + 2; }\n'},
                      precompile=["-x", "c-header", "-c", "header.h", "-o", precompiled,
                                  "-fdiagnostics-color=always"])
    yield Fixture("gcc-pch", gcc,
                  ["-x", "c-header", "-c", "header.h", "-o", "header.h.gch",
                   "-fdiagnostics-color=always"],
                  {"header.h": "#define VALUE 42\n"},
                  nondeterministic_outputs={"header.h.gch"})
    yield Fixture("clang-module", clang,
                  ["-std=c++20", "-c", "--precompile", "module.cppm", "-o", "example.pcm", "-fdiagnostics-color=always"],
                  {"module.cppm": "export module example; export int answer() { return 42; }\n"})
    yield Fixture("clang-module-side-output", clang,
                  ["-std=c++20", "-c", "module.cppm", "-fmodule-output=example.pcm", "-o", "module.o", "-fdiagnostics-color=always"],
                  {"module.cppm": "export module example; export int answer() { return 42; }\n"})
    yield Fixture("clang-module-reduced-bmi", clang,
                  ["-std=c++20", "-c", "module.cppm", "-fmodule-output=example.pcm",
                   "-fmodules-reduced-bmi", "-o", "module.o",
                   "-fdiagnostics-color=always"],
                  {"module.cppm": "export module example; export int answer() { return 42; }\n"},
                  {"module.cppm": "export module example; export int answer() { return 73; }\n"})

    rust_sources = {"library.rs": 'pub fn answer() -> &\'static str { include_str!("value.txt") }\n', "value.txt": "first"}
    for name, flags in [
        ("rlib", ["--emit=link,dep-info"]),
        ("metadata", ["--emit=metadata,dep-info"]),
        ("all-outputs", ["--emit=link,metadata,dep-info"]),
        ("optimized", ["--emit=link,dep-info", "-Copt-level=3", "--codegen=target-cpu=x86-64", "-Ctarget-feature=+sse2"]),
        ("debug", ["--emit=link,dep-info", "-Cdebuginfo=2", "-Csplit-debuginfo=packed"]),
        ("diagnostics", ["--emit=link,dep-info", "--error-format=json", "--json=diagnostic-rendered-ansi,artifacts"]),
        ("extra-filename", ["--emit=link,dep-info", "-Cextra-filename=-abc123"]),
        ("metadata-disambiguator", ["--emit=link,dep-info", "-C", "metadata=oracle123"]),
        ("panic-abort", ["--emit=link,dep-info", "-Cpanic=abort"]),
        ("multiple-codegen-units", ["--emit=link,dep-info", "-C", "codegen-units=4"]),
        ("cfg-check", ["--emit=link,dep-info", '--cfg=feature="oracle"',
                       '--check-cfg=cfg(feature, values("oracle"))']),
        ("llvm-hot-cold-split", ["--emit=link,dep-info", "-Copt-level=2",
                                 "-Cllvm-args=-hot-cold-split"]),
        ("llvm-enable-merge-functions", ["--emit=link,dep-info", "-Copt-level=2",
                                         "-Cllvm-args=-enable-merge-functions"]),
        ("remap-path-prefix", ["--emit=link,dep-info", "-Cdebuginfo=2",
                               "--remap-path-prefix=library.rs=/virtual/library.rs"]),
        ("remap-path-prefix-separated", ["--emit=link,dep-info", "-Cdebuginfo=2",
                                         "--remap-path-prefix",
                                         "library.rs=/virtual/library.rs"]),
    ]:
        yield Fixture("rust-" + name, rustc,
                      ["--crate-name=example", "--crate-type=rlib", "--out-dir=target", "library.rs", *flags],
                      rust_sources, {"value.txt": "second"})
    lint_sources = {
        "library.rs": ('fn unused() {}\n'
                       'pub fn answer() -> &\'static str { include_str!("value.txt") }\n'),
        "value.txt": "first",
    }
    for name, flags in [
        ("allow-lint", ["--allow=dead_code"]),
        ("short-allow-lint", ["-Adead_code"]),
        ("warn-lint", ["--warn=dead_code"]),
        ("short-warn-lint", ["-Wdead_code"]),
        ("cap-lints", ["--warn=dead_code", "--cap-lints=allow"]),
        ("diagnostic-width", ["--warn=dead_code", "--diagnostic-width=40"]),
        ("color-always", ["--warn=dead_code", "--color=always"]),
        ("color-never", ["--warn=dead_code", "--color=never"]),
    ]:
        yield Fixture("rust-frontend-" + name, rustc,
                      ["--crate-name=lint_example", "--crate-type=rlib",
                       "--emit=link,dep-info", "--out-dir=target", "library.rs", *flags],
                      lint_sources, {"value.txt": "second"})
    for name, flags in [
        ("deny-lint", ["--deny=dead_code"]),
        ("short-deny-lint", ["-Ddead_code"]),
        ("forbid-lint", ["--forbid=dead_code"]),
        ("short-forbid-lint", ["-Fdead_code"]),
    ]:
        # Failed compilations must keep their diagnostics live on repetition.
        yield Fixture("rust-frontend-" + name, rustc,
                      ["--crate-name=lint_example", "--crate-type=rlib",
                       "--emit=link,dep-info", "--out-dir=target", "library.rs", *flags],
                      lint_sources, {"value.txt": "second"},
                      cacheable=False, exit_code=1)
    yield Fixture("rust-staticlib", rustc,
                  ["--crate-name=example", "--crate-type=staticlib", "--emit=link,dep-info", "--out-dir=target", "library.rs"],
                  rust_sources)
    binary_sources = {
        "main.rs": 'fn main() { println!("{}", include_str!("value.txt")); }\n',
        "value.txt": "first",
    }
    for suffix, crate_type in [("explicit", ["--crate-type=bin"]),
                               ("inferred", [])]:
        yield Fixture("rust-bin-" + suffix, rustc,
                      ["--crate-name=example", *crate_type, "--emit=link,dep-info",
                       "--out-dir=target", "-C", "linker=" + gcc, "main.rs"],
                      binary_sources, {"value.txt": "second"}, cacheable=False)
    other_rust_sources = {
        "dylib": 'pub fn answer() -> usize { include_str!("value.txt").len() }\n',
        "cdylib": '#[no_mangle] pub extern "C" fn answer() -> usize { include_str!("value.txt").len() }\n',
        "proc-macro": ('extern crate proc_macro; use proc_macro::TokenStream; '
                       '#[proc_macro] pub fn answer(_: TokenStream) -> TokenStream '
                       '{ include_str!("value.txt").parse().unwrap() }\n'),
    }
    for crate_type in ["dylib", "cdylib", "proc-macro", "rlib,cdylib"]:
        source = other_rust_sources["cdylib" if crate_type == "rlib,cdylib" else crate_type]
        yield Fixture("rust-other-crate-" + crate_type.replace(",", "-"), rustc,
                      ["--crate-name=example", "--crate-type=" + crate_type,
                       "--emit=link,dep-info", "--out-dir=target",
                       "-C", "linker=" + gcc, "library.rs"],
                      {"library.rs": source, "value.txt": "42"},
                      {"value.txt": "434"}, cacheable=False)
    for name, crate_type, emits in [
        ("rlib-metadata-only", "rlib", "metadata,dep-info"),
        ("staticlib-metadata-only", "staticlib", "metadata,dep-info"),
        ("staticlib-all-outputs", "staticlib", "link,metadata,dep-info"),
        ("rlib-staticlib", "rlib,staticlib", "link,metadata,dep-info"),
        ("rlib-link-only", "rlib", "link"),
    ]:
        yield Fixture("rust-" + name, rustc,
                      ["--crate-name=example", "--crate-type=" + crate_type,
                       "--out-dir=target", "library.rs", "--emit=" + emits],
                      rust_sources, {"value.txt": "second"})
    for name, emits in [
        ("named-link", "link=target/custom.rlib"),
        ("named-dep-info", "link,dep-info=target/custom.d"),
        ("named-link-and-metadata", "link=target/custom.rlib,metadata"),
    ]:
        # The pinned Rust frontend treats per-emission paths as noncacheable.
        # Passthrough still preserves rustc's explicitly named output files.
        yield Fixture("rust-" + name, rustc,
                      ["--crate-name=example", "--crate-type=rlib",
                       "--out-dir=target", "library.rs", "--emit=" + emits],
                      rust_sources, {"value.txt": "second"}, cacheable=False)
    yield Fixture("rust-response", rustc, ["@arguments.rsp"], rust_sources | {
        "arguments.rsp": "--crate-name=example\n--crate-type=rlib\n--emit=link,dep-info\n--out-dir=target\nlibrary.rs\n",
    })
    yield Fixture("rust-nested-response", rustc, ["@outer.rsp"], rust_sources | {
        "outer.rsp": "--crate-name=example\n--crate-type=rlib\n--emit=link,dep-info\n--out-dir=target\n@inner.rsp\nlibrary.rs\n",
        "inner.rsp": "-Copt-level=0\n",
    }, {"inner.rsp": "-Copt-level=3\n"}, direct_exit_code=1)
    yield Fixture("rust-failed", rustc,
                  ["--crate-type=rlib", "--emit=link,dep-info", "--out-dir=target", "library.rs"],
                  {"library.rs": 'compile_error!("intentional oracle failure");\n'}, cacheable=False, exit_code=1)
    yield Fixture("rust-proc-macro-consumer", rustc,
                  ["--crate-name=macro_user", "--crate-type=rlib", "--emit=link,dep-info",
                   "--out-dir=target", "--extern", "numbers=libnumbers.so", "library.rs"],
                  {"macro.rs": 'extern crate proc_macro; use proc_macro::TokenStream; #[proc_macro] pub fn number(_: TokenStream) -> TokenStream { "42".parse().unwrap() }\n',
                   "library.rs": "extern crate numbers; pub const ANSWER: u32 = numbers::number!();\n"},
                  precompile=["--crate-name=numbers", "--crate-type=proc-macro", "macro.rs",
                              "-o", "libnumbers.so"])
    yield Fixture("rust-query", rustc, ["--version", "--verbose"], {}, cacheable=False)
    yield Fixture("rust-frontend-sysroot", rustc,
                  ["--crate-name=example", "--crate-type=rlib", "--emit=link",
                   "--out-dir=target", "--sysroot", str(Path(rustc).parent.parent),
                   "library.rs"], rust_sources, {"value.txt": "second"},
                  cacheable=False, oracle_bypass=True)
    yield Fixture("rust-frontend-output", rustc,
                  ["--crate-name=example", "--crate-type=rlib", "--emit=link",
                   "-o", "target/custom.rlib", "library.rs"], rust_sources,
                  {"value.txt": "second"}, cacheable=False, oracle_bypass=True)
    yield Fixture("rust-stdin-source", rustc,
                  ["--crate-name=stdin", "--crate-type=rlib", "--emit=link",
                   "-o", "target/libstdin.rlib", "-"], {},
                  cacheable=False, oracle_bypass=True,
                  stdin=b"pub fn answer() -> u32 { 42 }\n")
    for name, arguments in [
        ("help", ["--help"]),
        ("short-version", ["-V"]),
        ("explain", ["--explain", "E0308"]),
        ("print-cfg", ["--print", "cfg"]),
    ]:
        yield Fixture("rust-query-" + name, rustc, arguments, {}, cacheable=False)
    for name, arguments in [
        ("removed-pretty", ["--pretty", "expanded"]),
        ("removed-unpretty", ["--unpretty", "expanded"]),
    ]:
        yield Fixture("rust-query-" + name, rustc, arguments, {},
                      cacheable=False, exit_code=1)


def snapshot(work):
    """Observe file contents and executable bits without relying on a parser."""
    return {str(path.relative_to(work)): (path.read_bytes(), bool(path.stat().st_mode & 0o111))
            for path in work.rglob("*") if path.is_file()}


class OracleRunner:
    """Shared execution, sccache comparison, and accache explain assertions."""

    def __init__(self, root, env, accache, sccache, hits):
        self.root = root
        self.env = env
        self.accache = accache
        self.sccache = sccache
        self.hits = hits

    def explain(self, env=None):
        return json.loads(subprocess.check_output([self.accache, "explain"], env=env or self.env))

    def make_work(self, name, files=None, dirs=()):
        work = self.root / name
        work.mkdir()
        for rel in dirs:
            (work / rel).mkdir(parents=True, exist_ok=True)
        for rel, content in (files or {}).items():
            target = work / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content)
        return work

    def make_compiler(self, work, args, outputs, *, env=None, fixture=""):
        run_env = env or self.env
        paths = [work / name for name in outputs]

        def compile_fn(wrapper, extra_args=()):
            for path in paths:
                path.unlink(missing_ok=True)
            completed = subprocess.run(
                [*wrapper, *args, *extra_args],
                cwd=work, env=run_env, capture_output=True, timeout=120,
            )
            assert completed.returncode == 0, (fixture, wrapper, completed.stderr)
            return (completed.stdout, completed.stderr, *(path.read_bytes() for path in paths))

        return compile_fn

    def accache_miss_hit(self, compile_fn, direct, fixture, *, revision=None,
                         change=None, env=None):
        assert compile_fn([self.accache]) == direct, (fixture, revision, "cold")
        cold = self.explain(env)
        assert cold["outcome"] == "miss", (fixture, revision, cold)
        if change is not None and revision:
            if callable(change):
                assert any(change(item) for item in cold["changes"]), cold
            else:
                assert any(change in item for item in cold["changes"]), cold
        assert compile_fn([self.accache]) == direct, (fixture, revision, "warm")
        warm = self.explain(env)
        assert warm["outcome"] == "hit", (fixture, revision, warm)
        return cold, warm

    def accache_bypass(self, compile_fn, direct, fixture, *, reason=None,
                       attempts=2, env=None, check_output=None):
        for attempt in range(attempts):
            actual = compile_fn([self.accache])
            if check_output is not None:
                check_output(actual, direct, attempt)
            else:
                assert actual == direct, (fixture, attempt, actual)
            event = self.explain(env)
            assert event["outcome"] == "bypass", (fixture, attempt, event)
            if reason is not None:
                assert reason in event["reason"], (fixture, attempt, event)

    def sccache_track(self, compile_fn, direct, fixture, *, revision=None):
        before = self.hits()
        assert compile_fn([self.sccache]) == direct, (fixture, revision, "oracle cold")
        assert self.hits() == before, (fixture, revision, "sccache ignored input change")
        before = self.hits()
        assert compile_fn([self.sccache]) == direct, (fixture, revision, "oracle warm")
        assert self.hits() > before, (fixture, revision, "sccache did not warm-hit")

    def sccache_no_cache(self, compile_fn, direct, fixture, *, repeats=2):
        before = self.hits()
        for _ in range(repeats):
            assert compile_fn([self.sccache]) == direct, (fixture, "sccache")
        assert self.hits() == before, (fixture, "sccache unexpectedly cached")

    def sccache_stale(self, compile_fn, direct, fixture, revision, first_artifact,
                      *, idx=2, check_full_first=False, first_direct=None):
        before = self.hits()
        oracle = compile_fn([self.sccache])
        if revision == 0:
            assert oracle == direct, (fixture, "oracle cold")
            assert self.hits() == before, (fixture, "unexpected initial sccache hit")
        else:
            assert self.hits() > before, (fixture, "oracle did not reuse stale object")
            if check_full_first:
                assert oracle == first_direct, (fixture, revision, "oracle defect changed")
            else:
                assert oracle[idx] == first_artifact, (fixture, "oracle defect changed")
        before = self.hits()
        assert compile_fn([self.sccache]) == oracle, (fixture, "oracle warm")
        assert self.hits() > before, (fixture, "oracle did not warm-hit")
        return oracle

    def sccache_optional_stale(self, compile_fn, direct, fixture, revision, first_artifact,
                               *, idx=2):
        before = self.hits()
        oracle_cold = compile_fn([self.sccache])
        oracle_hit = self.hits() > before
        if oracle_cold != direct:
            assert (revision > 0 and oracle_hit and oracle_cold[idx] == first_artifact), (
                fixture, revision, "unexpected sccache difference")
        before = self.hits()
        assert compile_fn([self.sccache]) == oracle_cold, (fixture, "oracle warm")
        assert self.hits() > before, (fixture, "sccache did not warm-hit")
        return oracle_cold

    def run_revisions(self, fixture, work, args, outputs, revisions, mutate, *,
                      sccache_mode="track", change=None, env=None,
                      expect_diff=True, check_direct=None, pass_label="invalidation",
                      result_extra=None, artifacts=None):
        compile_fn = self.make_compiler(work, args, outputs, env=env, fixture=fixture)
        artifact_names = list(outputs) if artifacts is None else list(artifacts)
        results = []
        first_artifact = None
        for revision, value in enumerate(revisions):
            mutate(revision, value)
            direct = compile_fn([])
            if check_direct is not None:
                check_direct(revision, value, direct, first_artifact)
            if first_artifact is None:
                first_artifact = direct[2]
            elif expect_diff:
                assert direct[2] != first_artifact, (fixture, "edit had no effect")

            extra = {}
            if sccache_mode == "track":
                self.sccache_track(compile_fn, direct, fixture, revision=revision)
                oracle_hit = True
            elif sccache_mode == "stale":
                self.sccache_stale(compile_fn, direct, fixture, revision, first_artifact)
                oracle_hit = True
                extra["oracle_stale_artifact"] = bool(revision)
            elif sccache_mode == "stale_object":
                self.sccache_stale(compile_fn, direct, fixture, revision, first_artifact)
                oracle_hit = True
                extra["oracle_stale_object"] = bool(revision)
            elif sccache_mode == "optional_stale":
                oracle_cold = self.sccache_optional_stale(
                    compile_fn, direct, fixture, revision, first_artifact)
                oracle_hit = True
                extra["oracle_stale_artifact"] = oracle_cold != direct
            elif sccache_mode == "best_effort":
                oracle_cold = compile_fn([self.sccache])
                before = self.hits()
                assert compile_fn([self.sccache]) == oracle_cold
                oracle_hit = self.hits() > before
                assert oracle_hit or oracle_cold == direct, (fixture, revision, oracle_cold)
                extra["oracle_stale_artifact"] = oracle_cold[2] != direct[2]
            elif sccache_mode == "warm_any":
                oracle_cold = compile_fn([self.sccache])
                before = self.hits()
                assert compile_fn([self.sccache]) == oracle_cold
                assert self.hits() > before, (fixture, revision, "sccache did not hit")
                oracle_hit = True
                extra["oracle_stale_artifact"] = oracle_cold != direct
            elif sccache_mode == "outputs_warm":
                assert compile_fn([self.sccache])[2:] == direct[2:]
                before = self.hits()
                assert compile_fn([self.sccache])[2:] == direct[2:]
                oracle_hit = self.hits() > before
            elif sccache_mode == "exact_warm":
                assert compile_fn([self.sccache]) == direct, (fixture, revision, "oracle cold")
                before = self.hits()
                assert compile_fn([self.sccache]) == direct, (fixture, revision, "oracle warm")
                assert self.hits() > before, (fixture, revision, "oracle did not hit")
                oracle_hit = True
            else:
                raise ValueError(sccache_mode)

            self.accache_miss_hit(compile_fn, direct, fixture,
                                  revision=revision, change=change, env=env)
            record = {"fixture": fixture, "revision": revision,
                      "oracle_hit": oracle_hit, "accache": "hit",
                      "artifacts": artifact_names} | extra
            if result_extra is not None:
                record.update(result_extra(revision))
            results.append(record)

        print("PASS oracle", fixture, pass_label, flush=True)
        return results


def _assert(cond, detail=None):
    assert cond, detail


def check_clang_hip_default_cuid(ctx, clang):
    """Keep direct HIP bytes when sccache changes Clang's generated CUID."""
    fixture = "clang-hip-default-cuid"
    work = ctx.make_work(fixture, {"source.hip": "int answer(int x) { return x + 1; }\n"})
    args = [clang, "-x", "hip", "--offload-host-only", "-nogpuinc", "-nogpulib",
            "-c", "source.hip", "-o", "source.o", "-MD", "-MF", "source.d",
            "-fdiagnostics-color=always"]
    compile_fn = ctx.make_compiler(work, args, ["source.o", "source.d"], fixture=fixture)

    direct = compile_fn([])
    oracle_cold = compile_fn([ctx.sccache])
    assert direct[:2] == oracle_cold[:2] and direct[3] == oracle_cold[3], (fixture, "sccache mismatch")
    direct_cuid = re.search(rb"__hip_cuid_[0-9a-f]+", direct[2])
    oracle_cuid = re.search(rb"__hip_cuid_[0-9a-f]+", oracle_cold[2])
    assert direct_cuid and oracle_cuid and direct_cuid.group() != oracle_cuid.group(), (
        fixture, "expected a different sccache-generated HIP CUID")

    before = ctx.hits()
    assert compile_fn([ctx.sccache]) == oracle_cold
    assert ctx.hits() > before, (fixture, "sccache did not warm-hit")
    ctx.accache_miss_hit(compile_fn, direct, fixture)

    print("PASS oracle", fixture, "direct CUID and cache hit", flush=True)
    return [{"fixture": fixture, "revision": 0, "oracle_hit": True,
             "oracle_cold_difference": "HIP CUID", "accache": "hit",
             "artifacts": ["source.o", "source.d"]}]


def check_clang_driver_dependency_file(ctx, clang):
    """Bypass a driver-ignored cc1 option that makes pinned sccache fail."""
    fixture = "clang-driver-dependency-file"
    work = ctx.make_work(fixture, {
        "source.c": '#include "value.h"\nint answer(void) { return VALUE; }\n',
    })
    args = [clang, "-c", "source.c", "-o", "source.o", "-MD",
            "-dependency-file", "unused.d", "-frandom-seed=" + fixture]
    sources = {"source.c", "value.h"}
    results = []

    def compile_object(wrapper):
        for name in ["source.o", "source.d", "unused.d"]:
            (work / name).unlink(missing_ok=True)
        completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                   capture_output=True, timeout=120)
        artifacts = {k: v for k, v in snapshot(work).items() if k not in sources}
        return completed.returncode, completed.stdout, completed.stderr, artifacts

    for revision, value in enumerate([42, 73]):
        (work / "value.h").write_text(f"#define VALUE {value}\n")
        direct = compile_object([])
        assert direct[0] == 0 and set(direct[3]) == {"source.o", "source.d"}, (revision, direct)
        oracle = compile_object([ctx.sccache])
        assert oracle[0] != 0 and b"failed to zip up compiler outputs" in oracle[2], (revision, oracle)
        ctx.accache_bypass(compile_object, direct, fixture,
                           reason="Clang driver ignores -dependency-file")
        results.append({"fixture": fixture, "revision": revision,
                        "oracle_hit": False, "accache": "bypass",
                        "oracle_error": "failed to zip up compiler outputs",
                        "artifacts": sorted(direct[3])})

    print("PASS oracle clang-driver-dependency-file passthrough", flush=True)
    return results


def check_clang_separated_linker_option(ctx, clang):
    """Keep Clang's accepted -z spelling distinct from sccache's rewrite."""
    fixture = "clang-separated-linker-option"
    work = ctx.make_work(fixture, {
        "source.c": '#include "value.h"\nint answer(void) { return VALUE; }\n',
    })
    args = [clang, "-c", "source.c", "-o", "source.o", "-z", "now",
            "-fdiagnostics-color=always", "-frandom-seed=" + fixture]
    results = []

    def compile_object(wrapper, arguments=args):
        (work / "source.o").unlink(missing_ok=True)
        completed = subprocess.run([*wrapper, *arguments], cwd=work, env=ctx.env,
                                   capture_output=True, timeout=120)
        artifact = (work / "source.o").read_bytes() if (work / "source.o").exists() else None
        return completed.returncode, completed.stdout, completed.stderr, artifact

    for revision, value in enumerate([42, 73]):
        (work / "value.h").write_text(f"#define VALUE {value}\n")
        direct = compile_object([])
        assert direct[0] == 0 and direct[3], (fixture, revision, direct[2])
        oracle = compile_object([ctx.sccache])
        assert (oracle[0] == 1 and oracle[3] is None
                and b"unknown argument: '-znow'" in oracle[2]), (fixture, revision, oracle)
        ctx.accache_miss_hit(compile_object, direct, fixture, revision=revision)

        joined = [arg for arg in args if arg not in {"-z", "now"}]
        joined.insert(5, "-znow")
        rejected = compile_object([ctx.accache], joined)
        assert (rejected[0] == 1 and rejected[3] is None
                and b"unknown argument: '-znow'" in rejected[2]), (fixture, revision, rejected)
        assert ctx.explain()["outcome"] != "hit", (fixture, revision)
        results.append({"fixture": fixture, "revision": revision,
                        "oracle_hit": False, "accache": "hit",
                        "oracle_error": "unknown argument: '-znow'",
                        "artifacts": ["source.o"]})

    print("PASS oracle", fixture, "direct output and key separation", flush=True)
    return results


def check_clang_cc1_dependency_file(ctx, clang):
    """Cache the cc1 depfile that overrides the driver's requested path."""
    results = []
    for fixture, dependency_args in [
        ("clang-cc1-dependency-file", ["-MD", "-MF", "source.d"]),
        ("clang-cc1-dependency-file-md", ["-MD"]),
        ("clang-cc1-dependency-file-mmd", ["-MMD"]),
    ]:
        work = ctx.make_work(fixture, {
            "source.c": '#include "value.h"\nint answer(void) { return VALUE; }\n',
        })
        args = [clang, "-c", "source.c", "-o", "source.o", *dependency_args,
                "-Xclang", "-dependency-file", "-Xclang", "side.d",
                "-frandom-seed=" + fixture]

        def compile_object(wrapper):
            for name in ["source.o", "source.d", "side.d"]:
                (work / name).unlink(missing_ok=True)
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                       capture_output=True, timeout=120)
            artifacts = {k: v for k, v in snapshot(work).items()
                         if k not in {"source.c", "value.h"}}
            return completed.returncode, completed.stdout, completed.stderr, artifacts

        for revision, value in enumerate([42, 73]):
            (work / "value.h").write_text(f"#define VALUE {value}\n")
            direct = compile_object([])
            assert direct[0] == 0 and set(direct[3]) == {"source.o", "side.d"}, (fixture, revision, direct)

            oracle_errors, oracle_hits, oracle_missing = 0, 0, set()
            for _ in range(2):
                before = ctx.hits()
                oracle = compile_object([ctx.sccache])
                oracle_hits += ctx.hits() > before
                if oracle[0] == 0:
                    assert (oracle[1], oracle[2], oracle[3].get("source.o")) == (
                        direct[1], direct[2], direct[3]["source.o"]), (fixture, revision)
                    missing = set(direct[3]) - set(oracle[3])
                    assert not (set(oracle[3]) - set(direct[3])) and missing <= {"side.d"}
                    oracle_missing.update(missing)
                else:
                    assert (oracle[0] == 254
                            and b"failed to zip up compiler outputs" in oracle[2]
                            and b"source.d" in oracle[2]), (fixture, revision, oracle)
                    oracle_errors += 1
            if "-MF" in dependency_args:
                assert oracle_errors, (fixture, revision, "sccache unexpectedly published cc1 depfile")
            else:
                assert "side.d" in oracle_missing, (fixture, revision, "sccache retained implicit cc1 depfile")

            ctx.accache_miss_hit(compile_object, direct, fixture, revision=revision, change="value.h")
            results.append({"fixture": fixture, "revision": revision,
                            "oracle_hit": bool(oracle_hits),
                            "oracle_errors": oracle_errors,
                            "oracle_missing_artifacts": sorted(oracle_missing),
                            "accache": "hit", "artifacts": sorted(direct[3])})
        print("PASS oracle", fixture, "restoration", flush=True)
    return results


def check_assembler_general_listing_passthrough(ctx, gcc):
    """Keep assembler reports with embedded timestamps live on every call."""
    results = []
    for name, flags in [
        ("gcc-wa-general-listing", ["-Wa,-ag=listing.lst"]),
        ("gcc-xassembler-general-listing", ["-Xassembler", "-ag=listing.lst"]),
    ]:
        work = ctx.make_work(name, {"source.c": "int answer(void) { return 42; }\n"})
        args = [gcc, "-c", "source.c", "-o", "source.o", "-pipe", *flags, "-frandom-seed=" + name]

        def compile_object(wrapper):
            for f in ["source.o", "listing.lst"]:
                (work / f).unlink(missing_ok=True)
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                       capture_output=True, timeout=120)
            assert completed.returncode == 0, (name, wrapper, completed.stderr)
            listing = work / "listing.lst"
            return (completed.stdout, completed.stderr, (work / "source.o").read_bytes(),
                    listing.read_bytes() if listing.exists() else None)

        direct = compile_object([])
        assert direct[3] is not None and b"time stamp" in direct[3], name
        oracle_cold = compile_object([ctx.sccache])
        assert oracle_cold[2] == direct[2] and oracle_cold[3] is not None, name
        before = ctx.hits()
        oracle_warm = compile_object([ctx.sccache])
        assert ctx.hits() > before and oracle_warm[3] is None, (name, oracle_warm)

        ctx.accache_bypass(
            compile_object, direct, name,
            reason="assembler general listing contains a timestamp",
            check_output=lambda actual, expected, _a: _assert(
                actual[:3] == expected[:3] and actual[3] is not None
                and b"time stamp" in actual[3], (name, actual)),
        )
        results.append({"fixture": name, "revision": 0, "oracle_hit": True,
                        "accache": "bypass", "oracle_missing_artifacts": ["listing.lst"],
                        "artifacts": ["listing.lst", "source.o"]})
        print("PASS oracle", name, "passthrough", flush=True)
    return results


def check_rust_diagnostic_passthrough(ctx, rustc):
    """Keep unstable Rust profiling, traces, dumps, and timings live."""
    results = []
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    cases = [
        ("self-profile", "-Zself-profile=profiles", "profiles/*.mm_profdata"),
        ("time-passes", "-Ztime-passes", None),
        ("llvm-time-trace", "-Zllvm-time-trace", "target/*.llvm_timings.json"),
        ("dump-mir", "-Zdump-mir=SimplifyCfg", "mir_dump/*.mir"),
        ("metrics-dir", "-Zmetrics-dir=metrics", "metrics/*.json"),
        ("nll-facts", "-Znll-facts=yes", "nll-facts/*/*.facts"),
        ("dump-mono-stats", "-Zdump-mono-stats", "*.mono_items.md"),
        ("profile-closures", "-Zprofile-closures", "closure_profile_*.csv"),
        ("print-codegen-stats-json", "-Zprint-codegen-stats-json=stats.json", "stats.json"),
        ("remark-dir", ["-Zremark-dir=remarks", "-Cremark=all", "-Copt-level=3", "-Cdebuginfo=1"],
         "remarks/*.yaml"),
        ("split-dwarf-out-dir", ["-Zsplit-dwarf-out-dir=split-debug",
                                 "-Csplit-debuginfo=unpacked", "-Cdebuginfo=2"],
         "split-debug/*.dwo"),
        ("temps-dir", ["-Ztemps-dir=temporaries", "-Csave-temps=yes"], "temporaries/*.o"),
    ]
    for name, flag, side_pattern in cases:
        work = ctx.make_work(
            f"rust-{name}",
            {"library.rs": "#[inline(always)] pub fn helper(x: u32) -> u32 { x + 1 }\n"
                           "pub fn answer() -> u32 { let f = |x| helper(x); f(41) }\n"},
            dirs=("target", "profiles", "metrics", "remarks", "split-debug", "temporaries"),
        )
        flags = flag if isinstance(flag, list) else [flag]
        args = [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
                "--out-dir=target", "library.rs", "-Cmetadata=oracle-" + name, *flags]

        def compile_library(wrapper):
            for path in work.rglob("*"):
                if path.is_file() and path.name != "library.rs":
                    path.unlink()
            completed = subprocess.run([*wrapper, *args], cwd=work, env=rust_env,
                                       capture_output=True, timeout=120)
            assert completed.returncode == 0, (name, wrapper, completed.stderr)
            artifacts = {p: c for p, c in snapshot(work).items() if p != "library.rs"}
            side_files = {p for p in artifacts if side_pattern and fnmatch.fnmatchcase(p, side_pattern)}
            return completed, artifacts, side_files

        direct = compile_library([])
        assert {"target/libexample.rlib", "target/example.d"}.issubset(direct[1]), name
        if side_pattern:
            assert direct[2] and (name == "remark-dir" or any(direct[1][p][0] for p in direct[2])), (name, direct[2])
        else:
            assert b"parse_crate" in direct[0].stderr, name

        oracle_cold = compile_library([ctx.sccache])
        assert oracle_cold[1]["target/libexample.rlib"] == direct[1]["target/libexample.rlib"], name
        before = ctx.hits()
        oracle_warm = compile_library([ctx.sccache])
        assert ctx.hits() > before, (name, "pinned sccache did not hit")

        def verify_actual(actual, expected, _a):
            assert (actual[1]["target/libexample.rlib"] == expected[1]["target/libexample.rlib"]
                    and actual[1]["target/example.d"] == expected[1]["target/example.d"]), (name, actual[1])
            if side_pattern:
                assert actual[2] and (name == "remark-dir" or any(actual[1][p][0] for p in actual[2])), name
            else:
                assert b"parse_crate" in actual[0].stderr, name

        ctx.accache_bypass(
            compile_library, direct, f"rust-{name}",
            reason=f"Rust -Z{name} has invocation-specific output",
            env=rust_env, check_output=verify_actual,
        )
        results.append({"fixture": f"rust-{name}", "revision": 0, "oracle_hit": True,
                        "accache": "bypass",
                        "oracle_missing_artifacts": sorted(direct[2] - oracle_warm[2]),
                        "artifacts": sorted(direct[1])})
        print("PASS oracle rust", name, "passthrough", flush=True)
    return results


def check_rust_staged_compilation_passthrough(ctx, rustc):
    """Preserve rustc modes that replace or consume the normal library output."""
    results = []
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    for name in ["no-analysis", "no-link", "link-only", "parse-crate-root-only", "unpretty"]:
        work = ctx.make_work(f"rust-{name}", {"library.rs": "pub fn answer() -> u32 { 42 }\n"}, dirs=("target",))
        target = work / "target"
        staged_args = [rustc, "--crate-name=example", "--crate-type=rlib",
                       "--emit=link,dep-info", "--out-dir=target", "library.rs", "-Zno-link"]
        if name == "link-only":
            staged = subprocess.run(staged_args, cwd=work, env=rust_env, capture_output=True, timeout=120)
            assert staged.returncode == 0 and (target / "example.rlink").is_file(), staged.stderr
            source = "target/example.rlink"
        else:
            source = "library.rs"
        args = [rustc, "--crate-name=example", "--crate-type=rlib",
                "--emit=link,dep-info", "--out-dir=target", source,
                "-Zunpretty=hir-tree" if name == "unpretty" else "-Z" + name]

        def compile_case(wrapper):
            if name == "link-only":
                staged = subprocess.run(staged_args, cwd=work, env=rust_env, capture_output=True, timeout=120)
                assert staged.returncode == 0, staged.stderr
                (target / "libexample.rlib").unlink(missing_ok=True)
            else:
                for path in target.iterdir():
                    if path.is_file():
                        path.unlink()
            completed = subprocess.run([*wrapper, *args], cwd=work, env=rust_env,
                                       capture_output=True, timeout=120)
            artifacts = {p: c for p, c in snapshot(work).items()
                         if p.startswith("target/") and (name != "link-only" or p == "target/libexample.rlib")}
            return completed.returncode, completed.stdout, completed.stderr, artifacts

        direct = compile_case([])
        assert direct[0] == 0, (name, direct[2])
        if name == "no-link":
            assert ("target/example.rlink" in direct[3]
                    and any(p.endswith(".o") for p in direct[3])
                    and "target/libexample.rlib" not in direct[3]), direct[3]
        elif name == "link-only":
            assert "target/libexample.rlib" in direct[3], direct[3]
        elif name == "unpretty":
            assert set(direct[3]) == {"target/example.d"} and b"Hir" in direct[1]
        elif name == "no-analysis":
            assert set(direct[3]) == {"target/example.d"}, direct[3]
        else:
            assert not direct[3], direct[3]

        oracle_failure = (b"Failed to parse dep info for example"
                          if name in {"link-only", "parse-crate-root-only"}
                          else b"failed to zip up compiler outputs")
        for oracle in [compile_case([ctx.sccache]), compile_case([ctx.sccache])]:
            assert oracle[0] == 254 and oracle_failure in oracle[2] and oracle[3] == direct[3], (name, oracle[:3])

        ctx.accache_bypass(
            compile_case, direct, "rust-" + name,
            reason=f"Rust -Z{name} changes the compilation or output contract",
            env=rust_env,
        )
        results.append({"fixture": "rust-" + name, "revision": 0,
                        "oracle_exit_code": 254, "oracle_failure": oracle_failure.decode(),
                        "accache": "bypass", "artifacts": sorted(direct[3])})
        print("PASS oracle rust", name, "passthrough", flush=True)
    return results


def check_rust_no_codegen(ctx, rustc):
    """Cache metadata-only rlibs emitted by rustc's no-codegen mode."""
    work = ctx.make_work("rust-no-codegen", dirs=("target",))
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    args = [rustc, "--crate-name=example", "--crate-type=rlib",
            "--emit=link,dep-info", "--out-dir=target", "library.rs", "-Zno-codegen"]
    return ctx.run_revisions(
        "rust-no-codegen", work, args, ["target/libexample.rlib", "target/example.d"],
        [42, 73],
        lambda _r, answer: (work / "library.rs").write_text(f"pub fn answer() -> u32 {{ {answer} }}\n"),
        env=rust_env, pass_label="metadata invalidation",
    )


def check_custom_dump_passthrough(ctx, gcc):
    """Keep GCC's separate dump naming flags in the pinned frontend's bypass path."""
    results = []
    for name, flags, pattern in [
        ("dumpbase", ["-dumpbase", "custom"], "custom.*.original"),
        ("dumpdir", ["-dumpdir", "prefix-"], "prefix-source.c.*.original"),
    ]:
        fixture = f"gcc-custom-{name}"
        work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"})
        args = [gcc, "-c", "source.c", "-o", "source.o", "-fdump-tree-original", *flags]

        def compile_object(wrapper):
            for path in [work / "source.o", *work.glob(pattern)]:
                path.unlink(missing_ok=True)
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                       capture_output=True, timeout=120)
            assert completed.returncode == 0, (name, wrapper, completed.stderr)
            reports = list(work.glob(pattern))
            assert len(reports) == 1, (name, reports)
            return (work / "source.o").read_bytes(), reports[0].read_bytes()

        direct = compile_object([])
        ctx.sccache_no_cache(compile_object, direct, fixture)
        ctx.accache_bypass(compile_object, direct, fixture)
        results.append({"fixture": fixture, "revision": 0, "oracle_hit": False,
                        "accache": "bypass",
                        "artifacts": ["source.o", next(work.glob(pattern)).name]})
        print("PASS oracle GCC custom", name, "passthrough", flush=True)
    return results


def check_ada_specs(ctx, gcc):
    """Restore header-derived Ada specs omitted by pinned sccache warm hits."""
    results = []
    for name, flags in [
        ("gcc-ada-spec", ["-fdump-ada-spec"]),
        ("gcc-ada-spec-slim", ["-fdump-ada-spec-slim"]),
        ("gcc-ada-spec-parent", ["-fdump-ada-spec", "-fada-spec-parent=Bindings"]),
    ]:
        work = ctx.make_work(name, {
            "source.c": '#include "header.h"\nint answer(void) { struct point p = {1, 2}; return p.x; }\n',
        }, dirs=("objects",))
        args = [gcc, "-c", "source.c", "-o", "objects/source.o", *flags]

        def compile_object(wrapper):
            for path in work.rglob("*"):
                if path.is_file() and path.name not in {"source.c", "header.h"}:
                    path.unlink()
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                       capture_output=True, timeout=120)
            assert completed.returncode == 0, (name, wrapper, completed.stderr)
            files = snapshot(work)
            files.pop("source.c")
            files.pop("header.h")
            return completed.stdout, completed.stderr, files

        for revision, fields in enumerate(["int x;", "int x; int y;"]):
            (work / "header.h").write_text(f"struct point {{ {fields} }};\n")
            direct = compile_object([])
            ada_files = {p for p in direct[2] if p.endswith(".ads")}
            assert ada_files and "objects/source.o" in direct[2], (name, direct[2])
            assert compile_object([ctx.sccache]) == direct
            before = ctx.hits()
            oracle_warm = compile_object([ctx.sccache])
            assert ctx.hits() > before and ada_files.isdisjoint(oracle_warm[2]), (name, revision)
            ctx.accache_miss_hit(compile_object, direct, name, revision=revision)
            results.append({"fixture": name, "revision": revision, "oracle_hit": True,
                            "accache": "hit", "oracle_missing_artifacts": sorted(ada_files),
                            "artifacts": sorted(direct[2])})
        print("PASS oracle", name, flush=True)
    return results


def check_gcc_joined_depfile(ctx, gcc):
    """Restore dependency files named by GCC's joined -MF spellings."""
    results = []
    for fixture, flags, output in [
        ("gcc-mf-joined", ["-MD", "-MFdeps.d"], "deps.d"),
        ("gcc-mf-joined-equals", ["-MD", "-MF=deps.d"], "=deps.d"),
        ("gcc-mf-mmd-joined", ["-MMD", "-MFdeps.d"], "deps.d"),
        ("gcc-mf-joined-last", ["-MD", "-MF", "first.d", "-MFdeps.d"], "deps.d"),
        ("gcc-mf-separated-last", ["-MD", "-MFfirst.d", "-MF", "deps.d"], "deps.d"),
        ("gcc-mf-wp-overrides", ["-MD", "-MFdriver.d", "-Wp,-MD,wp.d"], "wp.d"),
        ("gcc-mf-xpreprocessor-overrides",
         ["-MD", "-MFdriver.d", "-Xpreprocessor", "-MD", "-Xpreprocessor", "xp.d"], "xp.d"),
        ("gcc-mf-wp-same", ["-MD", "-MFwp.d", "-Wp,-MD,wp.d"], "wp.d"),
    ]:
        work = ctx.make_work(fixture, {
            "source.c": '#include "value.h"\nint answer(void) { return VALUE; }\n',
        })
        depfile = work / output
        args = [gcc, "-c", "source.c", "-o", "source.o", *flags]

        def compile_object(wrapper):
            (work / "source.o").unlink(missing_ok=True)
            for path in work.glob("*.d"):
                path.unlink()
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                       capture_output=True, timeout=120)
            other = sorted(p.name for p in work.glob("*.d") if p != depfile)
            return (completed.returncode, completed.stdout, completed.stderr,
                    (work / "source.o").read_bytes() if (work / "source.o").exists() else None,
                    depfile.read_bytes() if depfile.exists() else None, other)

        first_object = None
        for revision, value in enumerate([42, 73]):
            (work / "value.h").write_text(f"#define VALUE {value}\n")
            direct = compile_object([])
            assert direct[0] == 0 and direct[3] and direct[4] and not direct[5], (fixture, direct)
            if first_object is None:
                first_object = direct[3]
            else:
                assert direct[3] != first_object, (fixture, "header edit had no effect")

            oracle_cold = compile_object([ctx.sccache])
            if oracle_cold[0] == 0:
                assert oracle_cold[3] == direct[3]
            before = ctx.hits()
            oracle_warm = compile_object([ctx.sccache])
            oracle_hit = ctx.hits() > before
            if oracle_warm[0] == 0:
                assert oracle_warm[3] == direct[3]

            ctx.accache_miss_hit(compile_object, direct, fixture, revision=revision)
            results.append({"fixture": fixture, "revision": revision,
                            "oracle_hit": oracle_hit, "oracle_exit_code": oracle_warm[0],
                            "oracle_missing_artifacts": [output] if oracle_warm[4] is None else [],
                            "oracle_extra_depfiles": oracle_warm[5],
                            "accache": "hit", "artifacts": ["source.o", output]})
        print("PASS oracle", fixture, "joined dependency output", flush=True)
    return results


def check_c_timing_passthrough(ctx, gcc, clang):
    """Keep per-invocation timing streams and append-only timing files live."""
    results = []
    for name, compiler, flag in [
        ("gcc-time-stderr", gcc, "-time"),
        ("gcc-time-file", gcc, "-time=timings.txt"),
        ("gcc-time-report", gcc, "-ftime-report"),
        ("clang-time-report", clang, "-ftime-report"),
        ("clang-time-report-per-pass", clang, "-ftime-report=per-pass"),
        ("clang-time-report-per-pass-run", clang, "-ftime-report=per-pass-run"),
    ]:
        work = ctx.make_work(name, {"source.c": "int answer(void) { return 42; }\n"})
        args = [compiler, "-c", "source.c", "-o", "source.o", flag]
        timing = work / "timings.txt"
        compile_fn = ctx.make_compiler(work, args, ["source.o"], fixture=name)

        direct = compile_fn([])
        assert direct[2], (name, "direct compiler produced no object")
        expected_header = b"Time variable" if name.startswith("gcc-") else b"Total"
        if "time-report" in name:
            assert expected_header in direct[1], (name, direct[1])
        assert compile_fn([ctx.sccache])[2] == direct[2]
        before = ctx.hits()
        assert compile_fn([ctx.sccache])[2] == direct[2]
        oracle_hit = ctx.hits() > before

        for _ in range(2):
            previous_size = timing.stat().st_size if timing.exists() else 0
            actual = compile_fn([ctx.accache])
            assert actual[2] == direct[2]
            if "time-report" in name:
                assert expected_header in actual[1], (name, actual[1])
            event = ctx.explain()
            assert event["outcome"] == "bypass" and "timing output" in event["reason"], event
            if timing.exists():
                assert timing.stat().st_size > previous_size, (name, "timing append was skipped")

        assert timing.exists() == (name == "gcc-time-file"), name
        results.append({"fixture": name, "revision": 0, "oracle_hit": oracle_hit,
                        "accache": "bypass", "oracle_missing_artifacts": [],
                        "artifacts": ["source.o"] + (["timings.txt"] if timing.exists() else [])})
        print("PASS oracle", name, flush=True)
    return results


def check_clang_auxiliary_file_passthrough(ctx, clang):
    """Preserve compiler side files excluded by the pinned Clang frontend."""
    results = []
    for fixture, flag, side_name in [
        ("clang-time-trace-default", "-ftime-trace", "source.json"),
        ("clang-time-trace-named", "-ftime-trace=trace.json", "trace.json"),
        ("clang-optimization-record-file", "-foptimization-record-file=remarks.yaml", "remarks.yaml"),
        ("clang-save-stats", "-save-stats", "source.stats"),
        ("clang-save-stats-obj", "-save-stats=obj", "source.stats"),
        ("clang-long-save-stats", "--save-stats", "source.stats"),
    ]:
        work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"})
        args = [clang, "-c", "source.c", "-o", "source.o", flag]
        side_file = work / side_name
        base_compile = ctx.make_compiler(work, args, ["source.o", side_name], fixture=fixture)

        def compile_object(wrapper):
            out = base_compile(wrapper)
            assert side_file.is_file() and side_file.stat().st_size > 0, (fixture, wrapper)
            return out[:3]

        direct = compile_object([])
        ctx.sccache_no_cache(compile_object, direct, fixture)
        ctx.accache_bypass(compile_object, direct, fixture)
        results.append({"fixture": fixture, "revision": 0, "oracle_hit": False,
                        "accache": "bypass", "oracle_missing_artifacts": [],
                        "artifacts": ["source.o", side_name]})
        print("PASS oracle", fixture, "side-file passthrough", flush=True)
    return results


def check_gcc_analyzer_stderr_passthrough(ctx, gcc):
    """Keep GCC analyzer traces live because they include process addresses."""
    work = ctx.make_work("gcc-analyzer-stderr", {"source.c": "int answer(int *p) { return *p; }\n"})
    args = [gcc, "-c", "source.c", "-o", "source.o", "-fanalyzer", "-fdump-analyzer-stderr"]
    base_compile = ctx.make_compiler(work, args, ["source.o"], fixture="gcc-analyzer-stderr")

    def compile_object(wrapper):
        out = base_compile(wrapper)
        assert b"entering:" in out[1], (wrapper, out[1][-400:])
        return out[1], out[2]

    direct = compile_object([])
    oracle_cold = compile_object([ctx.sccache])
    before = ctx.hits()
    oracle_warm = compile_object([ctx.sccache])
    assert ctx.hits() > before and oracle_cold[1] == oracle_warm[1] == direct[1]
    ctx.accache_bypass(
        compile_object, direct, "gcc-analyzer-stderr",
        reason="invocation-specific addresses",
        check_output=lambda actual, expected, _a: _assert(actual[1] == expected[1]),
    )
    print("PASS oracle GCC analyzer stderr passthrough", flush=True)
    return {"fixture": "gcc-analyzer-stderr", "revision": 0,
            "oracle_hit": True, "accache": "bypass", "artifacts": ["source.o"]}


def check_saved_temporaries(ctx, rustc):
    """Check that requested Rust temporary outputs survive accache invocations."""
    work = ctx.make_work("rust-save-temps", {"library.rs": "pub fn answer() -> u32 { 42 }\n"}, dirs=("target",))
    save_args = [rustc, "--crate-name=example", "--crate-type=rlib",
                 "--emit=link,dep-info", "--out-dir=target", "library.rs", "-Csave-temps=yes"]

    def compile_saved(wrapper):
        for path in (work / "target").rglob("*"):
            if path.is_file():
                path.unlink()
        completed = subprocess.run([*wrapper, *save_args], cwd=work, env=ctx.env,
                                   capture_output=True, timeout=120)
        assert completed.returncode == 0, (wrapper, completed.stderr)
        files = snapshot(work)
        files.pop("library.rs")
        return files

    def saved_bitcode(files):
        return any(name.endswith(".bc") for name in files)

    def normalized(files):
        entries = []
        for name, contents in files.items():
            parts = name.split("/")
            if len(parts) > 2 and parts[1].startswith(("rmeta", "rustc")):
                parts[1] = "rmeta*" if parts[1].startswith("rmeta") else "rustc*"
            entries.append(("/".join(parts), contents))
        return sorted(entries)

    direct = compile_saved([])
    oracle_cold = compile_saved([ctx.sccache])
    before = ctx.hits()
    oracle_warm = compile_saved([ctx.sccache])
    assert ctx.hits() > before, "sccache did not hit save-temps action"
    accache_cold = compile_saved([ctx.accache])
    cold_event = ctx.explain()
    accache_warm = compile_saved([ctx.accache])
    warm_event = ctx.explain()

    for name in ["target/example.d", "target/libexample.rlib"]:
        assert len({f[name] for f in [direct, oracle_cold, oracle_warm, accache_cold, accache_warm]}) == 1, name
    assert all(saved_bitcode(f) for f in [direct, oracle_cold, accache_cold, accache_warm])
    assert not saved_bitcode(oracle_warm), "sccache save-temps defect changed"
    assert cold_event["outcome"] == "miss" and warm_event["outcome"] == "hit"
    assert accache_cold == accache_warm and normalized(accache_cold) == normalized(direct)
    assert any("/rmeta" in p or "/rustc" in p for p in warm_event["artifacts"]), warm_event
    print("PASS oracle rust-save-temps output preservation", flush=True)
    return {"fixture": "rust-save-temps", "revision": 0, "oracle_hit": True, "accache": "hit",
            "oracle_missing_artifacts": sorted(set(oracle_cold) - set(oracle_warm)),
            "artifacts": sorted(direct)}


def check_assembler_include_invalidation(ctx, gcc):
    """Require a miss when a GNU assembler .include changes beneath .S."""
    work = ctx.make_work("gcc-assembler-include-mutation", {
        "source.S": '.text\n.globl answer\nanswer:\n.include "fragment.inc"\n',
    })
    args = [gcc, "-c", "source.S", "-I.", "-o", "source.o"]
    ctx.run_revisions(
        "gcc-assembler-include-invalidation", work, args, ["source.o"],
        [".byte 0xc3\n", ".byte 0x90\n"],
        lambda _r, body: (work / "fragment.inc").write_text(body),
        sccache_mode="stale", change="fragment.inc", pass_label="invalidation",
    )
    return {"fixture": "gcc-assembler-include-invalidation", "revision": 1,
            "oracle_hit": True, "accache": "hit",
            "oracle_stale_artifact": "source.o", "artifacts": ["source.o"]}


def check_gcc_nested_specs(ctx, gcc):
    """Track GCC specs included outside the preprocessor's dependency output."""
    work = ctx.make_work("gcc-nested-specs", {"source.S": ".globl answer\nanswer:\n .long VALUE\n"})
    specs_dir = ctx.make_work("gcc-nested-specs-files")
    top, nested = specs_dir / "top.specs", specs_dir / "nested.specs"
    top.write_text(f"%include <{nested}>\n")
    args = [gcc, "-c", "source.S", "-o", "source.o", "-specs=" + str(top)]
    preprocessed = []

    def mutate(rev, value):
        nested.write_text(f"*asm:\n--defsym=VALUE={value}\n")
        out = subprocess.run([gcc, "-E", "source.S", "-specs=" + str(top)],
                             cwd=work, env=ctx.env, capture_output=True, timeout=120)
        assert out.returncode == 0, out.stderr
        if rev == 0:
            preprocessed.append(out.stdout)
        else:
            assert out.stdout == preprocessed[0], "assembler specs changed -E output"

    return ctx.run_revisions(
        "gcc-nested-specs", work, args, ["source.o"], [1, 2], mutate,
        sccache_mode="stale", change="nested.specs", pass_label="nested specs invalidation",
    )


def build_gcc_assembler(work, env, gcc, assembler, wrapper, value):
    """Build an assembler that changes a symbol after preprocessing."""
    (work / "tool.c").write_text(
        "#include <stdlib.h>\n#include <unistd.h>\n"
        "int main(int argc, char **argv) {\n"
        "  char **next = calloc((size_t)argc + 3, sizeof(char *));\n"
        "  if (!next) return 111;\n"
        f"  next[0] = {json.dumps(assembler)};\n"
        '  next[1] = "--defsym";\n'
        f'  next[2] = "VALUE={value}";\n'
        "  for (int i = 1; i < argc; ++i) next[i + 2] = argv[i];\n"
        "  execv(next[0], next);\n"
        "  return 127;\n}\n")
    completed = subprocess.run([gcc, "tool.c", "-o", str(wrapper)],
                               cwd=work, env=env, capture_output=True, timeout=120)
    assert completed.returncode == 0, (wrapper, completed.stderr)


def check_gcc_compiler_prefix(ctx, gcc, fixture, option, directory=False, separated=False,
                              compiler_path=False, exec_prefix=False,
                              exec_prefix_target_bin=False):
    """Hash an assembler selected by a GCC option or environment prefix."""
    work = ctx.make_work(fixture, {"source.S": ".globl answer\nanswer:\n .long VALUE\n"}, dirs=("tools",))
    assembler = subprocess.check_output([gcc, "-print-prog-name=as"], cwd=work, env=ctx.env, text=True).strip()
    assert Path(assembler).is_file(), (fixture, assembler)
    wrapper = work / "tools" / ("as" if directory or compiler_path else "prefix-as")
    prefix = str(work / "tools") + "/" if directory else str(work / "tools/prefix-")
    selected = [] if compiler_path or exec_prefix else ([option, prefix] if separated else [option + prefix])
    args = [gcc, *selected, "-c", "source.S", "-o", "source.o"]
    compile_env = ctx.env
    if compiler_path:
        compile_env = ctx.env | {"COMPILER_PATH": str(work / "tools")}
    if exec_prefix:
        frontend = subprocess.check_output([gcc, "-print-prog-name=cc1"], cwd=work, env=ctx.env, text=True).strip()
        assert Path(frontend).is_file(), (fixture, frontend)
        toolchain = work / "toolchain"
        (toolchain / "lib/gcc").mkdir(parents=True)
        relative = Path(frontend).parent.relative_to(Path(gcc).parents[1] / "libexec/gcc")
        subprograms = toolchain / "libexec/gcc" / relative
        subprograms.mkdir(parents=True)
        (subprograms / "cc1").symlink_to(frontend)
        if exec_prefix_target_bin:
            target = subprocess.check_output([gcc, "-dumpmachine"], cwd=work, env=ctx.env, text=True).strip()
            version = subprocess.check_output([gcc, "-dumpfullversion"], cwd=work, env=ctx.env, text=True).strip()
            subprograms = toolchain / target / "bin" / target / version
            subprograms.mkdir(parents=True)
        wrapper = subprograms / "as"
        compile_env = ctx.env | {"GCC_EXEC_PREFIX": str(toolchain / "lib/gcc") + "/"}

    return ctx.run_revisions(
        fixture, work, args, ["source.o"], [1, 2],
        lambda _r, value: build_gcc_assembler(work, ctx.env, gcc, assembler, wrapper, value),
        sccache_mode="stale", change=str(wrapper), env=compile_env,
        pass_label="assembler invalidation",
    )


def check_gcc_search_precedence(ctx, gcc, fixture, mode):
    """Invalidate a cached action when an earlier search directory gains as."""
    work = ctx.make_work(fixture, {"source.S": ".globl answer\nanswer:\n .long VALUE\n"},
                         dirs=("preferred", "secondary"))
    preferred, secondary = work / "preferred", work / "secondary"
    assembler = subprocess.check_output([gcc, "-print-prog-name=as"], cwd=work, env=ctx.env, text=True).strip()
    assert Path(assembler).is_file(), (fixture, assembler)
    build_gcc_assembler(work, ctx.env, gcc, assembler, secondary / "as", 1)

    if mode == "compiler-path":
        selected = preferred / "as"
        args = [gcc, "-c", "source.S", "-o", "source.o"]
        compile_env = ctx.env | {"COMPILER_PATH": f"{preferred}:{secondary}"}
    else:
        selected = preferred / "prefix-as"
        args = [gcc, "-B" + str(preferred / "prefix-"), "-c", "source.S", "-o", "source.o"]
        compile_env = ctx.env | {"COMPILER_PATH": str(secondary)}

    return ctx.run_revisions(
        fixture, work, args, ["source.o"], [0, 1],
        lambda rev, _v: build_gcc_assembler(work, ctx.env, gcc, assembler, selected, 2) if rev else None,
        sccache_mode="stale", change=str(selected), env=compile_env,
        pass_label="search precedence",
    )


def check_gcc_subprogram_wrapper(ctx, gcc):
    """Preserve a GCC -wrapper program's effects on each invocation."""
    fixture = "gcc-subprogram-wrapper"
    work = ctx.make_work(fixture, {"source.S": ".globl answer\nanswer:\n .long VALUE\n"})
    wrapper = work / "wrapper"
    args = [gcc, "-wrapper", str(wrapper), "-c", "source.S", "-o", "source.o"]
    compile_fn = ctx.make_compiler(work, args, ["source.o"], fixture=fixture)

    def build_wrapper(value):
        (work / "wrapper.c").write_text(
            "#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n"
            "int main(int argc, char **argv) {\n"
            "  if (argc < 2) return 111;\n"
            "  char *name = strrchr(argv[1], '/');\n"
            "  name = name ? name + 1 : argv[1];\n"
            '  if (strcmp(name, "as") != 0) { execv(argv[1], argv + 1); return 127; }\n'
            "  char **next = calloc((size_t)argc + 3, sizeof(char *));\n"
            "  if (!next) return 111;\n"
            '  next[0] = argv[1]; next[1] = "--defsym";\n'
            f'  next[2] = "VALUE={value}";\n'
            "  for (int i = 2; i < argc; ++i) next[i + 1] = argv[i];\n"
            "  execv(next[0], next); return 127;\n}\n")
        completed = subprocess.run([gcc, "wrapper.c", "-o", str(wrapper)],
                                   cwd=work, env=ctx.env, capture_output=True, timeout=120)
        assert completed.returncode == 0, (fixture, completed.stderr)

    results, first_object = [], None
    for revision, value in enumerate([1, 2]):
        build_wrapper(value)
        direct = compile_fn([])
        if first_object is None:
            first_object = direct[2]
        else:
            assert direct[2] != first_object, (fixture, "wrapper edit had no effect")
        ctx.sccache_no_cache(compile_fn, direct, fixture)
        ctx.accache_bypass(compile_fn, direct, fixture, reason="-wrapper")
        results.append({"fixture": fixture, "revision": revision,
                        "oracle_hit": False, "accache": "bypass", "artifacts": ["source.o"]})
    print("PASS oracle", fixture, "wrapper passthrough", flush=True)
    return results


def check_gcc_profile_note_outputs(ctx, gcc):
    """Restore a GCC coverage note written to an explicit path."""
    results = []
    for name, flags, writes_note in [
        ("explicit", ["--coverage", "-fprofile-note=notes/custom.gcno"], True),
        ("last-wins", ["--coverage", "-fprofile-note=notes/old.gcno",
                       "-fprofile-note=notes/custom.gcno"], True),
        ("inactive", ["-fprofile-note=notes/custom.gcno"], False),
    ]:
        fixture = "gcc-profile-note-" + name
        work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"}, dirs=("notes",))
        args = [gcc, "-c", "source.c", "-o", "source.o",
                "-frandom-seed=profile-note-" + name, *flags]

        def compile_object(wrapper):
            for p in ["source.o", "source.gcno", "notes/custom.gcno", "notes/old.gcno"]:
                (work / p).unlink(missing_ok=True)
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env,
                                       capture_output=True, timeout=120)
            artifacts = {p: c for p, c in snapshot(work).items() if p.endswith((".o", ".gcno"))}
            return completed.returncode, completed.stdout, completed.stderr, artifacts

        direct = compile_object([])
        expected = {"source.o", "notes/custom.gcno"} if writes_note else {"source.o"}
        assert direct[0] == 0 and set(direct[3]) == expected, (name, direct[2], direct[3])

        oracle_cold = compile_object([ctx.sccache])
        before = ctx.hits()
        oracle_warm = compile_object([ctx.sccache])
        if writes_note:
            for oracle in [oracle_cold, oracle_warm]:
                assert (oracle[0] == 254 and b"failed to zip up compiler outputs" in oracle[2]
                        and oracle[3] == direct[3]), (name, oracle[:3])
            assert ctx.hits() == before
        else:
            assert oracle_cold == direct and oracle_warm == direct and ctx.hits() > before

        _, warm = ctx.accache_miss_hit(compile_object, direct, fixture)
        assert set(warm["artifacts"]) == expected, (name, warm)
        results.append({"fixture": fixture, "revision": 0,
                        "oracle_exit_code": 254 if writes_note else 0,
                        "accache": "hit", "artifacts": sorted(expected)})
        print("PASS oracle GCC profile note", name, flush=True)
    return results


def check_gcc_auto_profile_inputs(ctx, gcc):
    """Hash GCC AutoFDO profiles that do not appear in preprocessor depfiles."""
    def profile_with_count(hot_count):
        data = struct.pack("<III", 0x67636461, 3, 0)
        data += struct.pack("<I6Q", 0xa8000000, hot_count, hot_count, hot_count,
                            int(bool(hot_count)), int(bool(hot_count)), 16)
        for percentile in range(16):
            data += struct.pack("<IQQ", (percentile + 1) * 62500, hot_count, int(bool(hot_count)))
        if hot_count:
            def gcov_str(val):
                enc = val.encode() + b"\0"
                return struct.pack("<I", len(enc)) + enc
            data += struct.pack("<III", 0xaa000000, 0, 1) + gcov_str("source.c") + struct.pack("<I", 2)
            data += gcov_str("unused") + struct.pack("<I", 0) + gcov_str("answer") + struct.pack("<I", 0)
            data += struct.pack("<IIIQQIII", 0xac000000, 0, 1, hot_count, 0, 1, 0, 0)
        else:
            data += struct.pack("<IIII", 0xaa000000, 2, 0, 0) + struct.pack("<III", 0xac000000, 1, 0)
        return data + struct.pack("<III", 0xae000000, 1, 0)

    results = []
    for spelling, filename in [("explicit", "sample.afdo"), ("default", "fbdata.afdo")]:
        fixture = "gcc-auto-profile-" + spelling
        work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"})
        option = "-fauto-profile=" + filename if spelling == "explicit" else "-fauto-profile"
        args = [gcc, "-c", "source.c", "-o", "source.o", "-O2",
                "-frandom-seed=auto-profile-" + spelling, option]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["source.o"], [0, 100],
            lambda _r, count, p=work / filename: p.write_bytes(profile_with_count(count)),
            sccache_mode="stale_object", change=filename,
            result_extra=lambda _r: {"oracle_profile_input_tracked": False},
            pass_label="AutoFDO input invalidation",
        ))
    return results


def check_gcc_branch_profile_inputs(ctx, gcc):
    """Track gcda inputs for GCC's cacheable branch-probabilities mode."""
    fixture = "gcc-branch-probabilities-profile-input"
    work = ctx.make_work(fixture, {
        "source.c":
            "__attribute__((noinline)) int hot(int x) {\n"
            "  if (x > 0) return x * 3 + 1;\n  return x * 7 - 1;\n}\n"
            "int main(int argc, char **argv) {\n"
            "  volatile int sum = 0;\n"
            "  for (int i = 0; i < 10000; ++i) sum += hot(argc > 1 ? i + 1 : -i - 1);\n"
            "  return sum == 0;\n}\n",
    }, dirs=("profile",))
    profiles = []
    for name, run_args in [("negative", []), ("positive", ["positive"])]:
        generated = work / ("generated-" + name)
        generated.mkdir()
        gen_flag = "-fprofile-generate=" + str(generated)
        for cmd in [
            [gcc, "-O2", gen_flag, "-c", "source.c", "-o", "source.o"],
            [gcc, gen_flag, "source.o", "-o", "train"],
            [str(work / "train"), *run_args],
        ]:
            completed = subprocess.run(cmd, cwd=work, env=ctx.env, capture_output=True, timeout=120)
            assert completed.returncode == 0, (fixture, name, cmd, completed.stderr)
        files = list(generated.rglob("*.gcda"))
        assert len(files) == 1, (fixture, name, files)
        profiles.append((files[0].name, files[0].read_bytes()))
    assert profiles[0][0] == profiles[1][0]

    active = work / "profile"
    results = []
    for name, profile, flags in [
        ("directory", active / profiles[0][0], ["-fbranch-probabilities", "-fprofile-dir=" + str(active)]),
        ("default", work / "source.gcda", ["-fbranch-probabilities"]),
    ]:
        case = fixture + "-" + name
        args = [gcc, "-O2", *flags, "-c", "source.c", "-o", "source.o"]
        results.extend(ctx.run_revisions(
            case, work, args, ["source.o"], profiles,
            lambda _r, pair, p=profile: p.write_bytes(pair[1]),
            sccache_mode="stale_object",
            change=lambda item, p=profile: item.endswith(str(p)) or item.endswith("/" + p.name),
            pass_label="profile invalidation",
        ))

    case = "gcc-profile-use-passthrough"
    args = [gcc, "-O2", "-fprofile-use=" + str(active), "-c", "source.c", "-o", "source.o"]
    compile_fn = ctx.make_compiler(work, args, ["source.o"], fixture=case)
    first_object = None
    for revision, (_, contents) in enumerate(profiles):
        (active / profiles[0][0]).write_bytes(contents)
        direct = compile_fn([])
        if first_object is None:
            first_object = direct[2]
        else:
            assert direct[2] != first_object, (case, "profile had no effect")
        ctx.sccache_no_cache(compile_fn, direct, case)
        ctx.accache_bypass(compile_fn, direct, case, reason="-fprofile-use")
        results.append({"fixture": case, "revision": revision,
                        "oracle_hit": False, "accache": "bypass", "artifacts": ["source.o"]})
    print("PASS oracle", case, "profile passthrough", flush=True)
    return results


def check_field_named_include(ctx, gcc, clang):
    """A C field named include must not trigger an assembler dependency probe."""
    results = []
    for name, compiler in [("gcc", gcc), ("clang", clang)]:
        fixture = f"{name}-absolute-field-include"
        work = ctx.make_work(fixture, {
            "src/source.c": "struct section { int include; };\n"
                            "int answer(void) { struct section value = {42}; return value.include; }\n",
        }, dirs=("build",))
        compile_fn = ctx.make_compiler(
            work / "build", [compiler, "-g", "-c", str(work / "src/source.c"), "-o", "source.o"],
            ["source.o"], fixture=fixture,
        )
        direct = compile_fn([])
        ctx.sccache_track(compile_fn, direct, fixture)
        ctx.accache_miss_hit(compile_fn, direct, fixture)
        results.append({"fixture": fixture, "revision": 0, "oracle_hit": True,
                        "accache": "hit", "artifacts": ["build/source.o"]})
        print("PASS oracle", fixture, flush=True)
    return results


def check_absolute_inline_assembler_input(ctx, gcc):
    """Track an assembler file read from an absolute-path CMake-style source."""
    work = ctx.make_work("gcc-absolute-inline-asm", {
        "src/source.c": 'asm(".text\\n.globl embedded\\nembedded:\\n.incbin \\"fragment.bin\\"\\n");\n',
    }, dirs=("build",))
    build_dir = work / "build"
    args = [gcc, "-c", str(work / "src/source.c"), "-o", "source.o"]
    ctx.run_revisions(
        "gcc-absolute-inline-asm", build_dir, args, ["source.o"], [b"one", b"two"],
        lambda _r, data: (build_dir / "fragment.bin").write_bytes(data),
        sccache_mode="stale", change="fragment.bin",
        artifacts=["build/source.o"], pass_label="inline assembler input",
    )
    return {"fixture": "gcc-absolute-inline-asm", "revision": 1, "oracle_hit": True,
            "accache": "hit", "oracle_stale_artifact": "build/source.o",
            "artifacts": ["build/source.o"]}


def check_inline_assembler_inputs(ctx, gcc, clang):
    """Invalidate C and preprocessed C actions when inline assembly reads a file."""
    results = []
    source = 'asm(".text\\n.globl embedded\\nembedded:\\n.incbin \\"fragment.bin\\"\\n");\n'
    for compiler_name, compiler in [("gcc", gcc), ("clang", clang)]:
        for ext in ["c", "i"]:
            fixture = f"{compiler_name}-inline-asm-{ext}"
            work = ctx.make_work(fixture, {f"source.{ext}": source})
            args = [compiler, "-c", f"source.{ext}", "-o", "source.o"]
            results.extend(ctx.run_revisions(
                fixture, work, args, ["source.o"], [b"\xc3", b"\x90"],
                lambda _r, data, w=work: (w / "fragment.bin").write_bytes(data),
                sccache_mode="stale", change="fragment.bin",
                result_extra=lambda r: {"oracle_stale_artifact": "source.o" if r else None},
                pass_label="input invalidation",
            ))
    return results


def check_clang_vfs_overlays(ctx, clang):
    """Track Clang overlay mappings, including edits invisible to depfiles."""
    results = []
    for fixture, option in [
        ("clang-ivfs-overlay", ["-ivfsoverlay", "overlay.json"]),
        ("clang-ivfs-overlay-joined", ["-ivfsoverlayoverlay.json"]),
        ("clang-vfs-overlay", ["-vfsoverlay", "overlay.json"]),
        ("clang-long-vfs-overlay", ["--vfsoverlay", "overlay.json"]),
    ]:
        work = ctx.make_work(fixture, {
            "source.c": "#include <value.h>\nint answer(void) { return VALUE; }\n",
            "first.h": "#define VALUE 42\n",
            "second.h": "#define VALUE 73\n",
        })
        virtual = work / "virtual"
        args = [clang, "-c", "source.c", "-o", "source.o", "-I" + str(virtual), *option]
        compile_fn = ctx.make_compiler(work, args, ["source.o"], fixture=fixture)
        previous_object, previous_objects = None, []
        for revision, header in enumerate(["first.h", "second.h", "second.h"]):
            data = {"version": 0, "roots": [{
                "type": "directory", "name": str(virtual),
                "contents": [{"type": "file", "name": "value.h",
                              "external-contents": str(work / header)}],
            }]}
            (work / "overlay.json").write_text(json.dumps(data, indent=2 if revision == 2 else None))
            direct = compile_fn([])
            if revision == 1:
                assert direct[2] != previous_object, (fixture, "mapping changed no object bytes")
            if revision == 2:
                assert direct[2] == previous_object, (fixture, "formatting changed the object")
            previous_object = direct[2]

            before = ctx.hits()
            oracle_cold = compile_fn([ctx.sccache])
            oracle_hit = ctx.hits() > before
            if oracle_cold != direct:
                assert revision > 0 and oracle_hit and oracle_cold[2] in previous_objects, (fixture, revision)
            before = ctx.hits()
            assert compile_fn([ctx.sccache]) == oracle_cold and ctx.hits() > before

            ctx.accache_miss_hit(compile_fn, direct, fixture, revision=revision, change="overlay.json")
            results.append({"fixture": fixture, "revision": revision, "oracle_hit": True,
                            "oracle_stale_artifact": oracle_cold != direct,
                            "accache": "hit", "artifacts": ["source.o"]})
            previous_objects.append(direct[2])
        print("PASS oracle", fixture, "overlay invalidation", flush=True)
    return results


def check_clang_profile_use(ctx, clang):
    """Track the profile data consumed by a cacheable Clang action."""
    source = (
        "__attribute__((noinline)) int slow(int x) {\n"
        "    volatile int y = x; for (int i = 0; i < 3; ++i) y += i; return y;\n}\n"
        "int branch(int x) { if (x > 100) return slow(x); return x + 1; }\n"
        "int main(int argc, char **argv) { return branch(argc); }\n")
    generator = ctx.make_work("clang-profile-generator", {"source.c": source})
    subprocess.run([clang, "-O2", "-fprofile-instr-generate", "source.c", "-o", "program"],
                   cwd=generator, env=ctx.env, check=True, capture_output=True)
    profdata = str(Path(clang).with_name("llvm-profdata"))
    profiles = []
    for name, arguments in [("low", []), ("high", ["x"] * 150)]:
        raw, merged = generator / (name + ".profraw"), generator / (name + ".profdata")
        subprocess.run([str(generator / "program"), *arguments], cwd=generator,
                       env=ctx.env | {"LLVM_PROFILE_FILE": str(raw)}, capture_output=True, timeout=120)
        subprocess.run([profdata, "merge", "-o", str(merged), str(raw)],
                       cwd=generator, env=ctx.env, check=True, capture_output=True)
        profiles.append(merged.read_bytes())
    assert profiles[0] != profiles[1]

    results = []
    for fixture, option, filename in [
        ("clang-profile-use", "-fprofile-instr-use=profile.profdata", "profile.profdata"),
        ("clang-profile-instr-default", "-fprofile-instr-use", "default.profdata"),
        ("clang-profile-use-directory", "-fprofile-use=.", "default.profdata"),
        ("clang-profile-use-default", "-fprofile-use", "default.profdata"),
    ]:
        work = ctx.make_work(fixture, {"source.c": source})
        args = [clang, "-O2", "-c", "source.c", option, "-o", "source.o"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["source.o"], profiles,
            lambda _r, data, p=work / filename: p.write_bytes(data),
            change=filename, pass_label="input invalidation",
        ))
    return results


def check_clang_memory_profile_use(ctx, clang):
    """Hash indexed MemProf feedback even when it leaves object bytes unchanged."""
    fixture = "clang-memory-profile-use"
    work = ctx.make_work(fixture, {
        "source.c": "#include <stdlib.h>\n"
                    "int main(void) { volatile char *p=malloc(16); p[0]=42; "
                    "int x=p[0]; free((void*)p); return x==42?0:1; }\n",
    })
    profdata = str(Path(clang).with_name("llvm-profdata"))
    args = [clang, "-O2", "-gmlt", "-fdebug-info-for-profiling", "-c", "source.c",
            "-o", "source.o", "-MD", "-MF", "source.d", "-fmemory-profile-use=profile.memprofdata"]
    previous = []

    def mutate(_r, total_size):
        (work / "profile.yaml").write_text(
            "---\nHeapProfileRecords:\n  - GUID: 0xdb956436e78dd5fa\n    AllocSites:\n"
            "      - Callstack:\n          - { Function: 0xdb956436e78dd5fa, LineOffset: 0, "
            "Column: 35, IsInlineFrame: false }\n        MemInfoBlock:\n"
            f"          AllocCount: 1\n          TotalSize: {total_size}\n"
            "          TotalLifetime: 0\n          TotalLifetimeAccessDensity: 12000\n...\n")
        subprocess.run([profdata, "merge", "--memprof-version=4", "profile.yaml",
                        "-o", "profile.memprofdata"], cwd=work, env=ctx.env, check=True, capture_output=True)
        cur = (work / "profile.memprofdata").read_bytes()
        if previous:
            assert cur != previous[0], (fixture, "profile edit was ineffective")
        previous[:] = [cur]

    return ctx.run_revisions(
        fixture, work, args, ["source.o", "source.d"], [16, 16000], mutate,
        change="profile.memprofdata", expect_diff=False,
        check_direct=lambda _r, _v, d, _f: _assert(b"profile.memprofdata" not in d[3], (fixture, "in depfile")),
        pass_label="MemProf feedback invalidation",
    )


def check_clang_file_list_invalidations(ctx, clang):
    """Run data-driven Clang file-input invalidation checks."""
    results = []
    for fixture, option in [
        ("clang-sanitizer-ignorelist", "-fsanitize-ignorelist=ignorelist.txt"),
        ("clang-sanitizer-blacklist", "-fsanitize-blacklist=ignorelist.txt"),
    ]:
        work = ctx.make_work(fixture, {"source.c": "int checked(int a, int b) { return a + b; }\n"})
        args = [clang, "-O1", "-c", "source.c", "-fsanitize=signed-integer-overflow", option, "-o", "source.o"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["source.o"], ["# empty\n", "fun:checked\n"],
            lambda _r, c, w=work: (w / "ignorelist.txt").write_text(c),
            change="ignorelist.txt", pass_label="ignorelist invalidation",
        ))

    for fixture, option, threshold, selected in [
        ("clang-xray-always", "-fxray-always-instrument", "1000", "fun:sampled\n"),
        ("clang-xray-never", "-fxray-never-instrument", "1", "fun:sampled\n"),
        ("clang-xray-attrs", "-fxray-attr-list", "1000", "[always]\nfun:sampled\n"),
    ]:
        work = ctx.make_work(fixture, {
            "source.c": "__attribute__((noinline)) int sampled(int x) { return x + 1; }\n",
        })
        args = [clang, "-O1", "-c", "source.c", "-fxray-instrument",
                "-fxray-instruction-threshold=" + threshold,
                option + "=list.txt", "-MD", "-MF", "source.d", "-o", "source.o"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["source.o", "source.d"], ["# no entries\n", selected],
            lambda _r, c, w=work: (w / "list.txt").write_text(c),
            change="list.txt",
            check_direct=lambda _r, _v, d, _f, fx=fixture: _assert(b"list.txt" in d[3], (fx, "dep-info omitted")),
            pass_label="XRay list invalidation",
        ))

    work = ctx.make_work("clang-profile-list", {
        "source.c": "__attribute__((noinline)) int tracked(int x) { return x + 1; }\n"
                    "__attribute__((noinline)) int other(int x) { return x + 2; }\n",
    })
    results.extend(ctx.run_revisions(
        "clang-profile-list", work,
        [clang, "-O1", "-c", "source.c", "-fprofile-instr-generate",
         "-fprofile-list=list.txt", "-MD", "-MF", "source.d", "-o", "source.o"],
        ["source.o", "source.d"], ["fun:tracked\n", "fun:other\n"],
        lambda _r, c: (work / "list.txt").write_text(c),
        sccache_mode="stale", change="list.txt",
        check_direct=lambda _r, _v, d, _f: _assert(b"list.txt" in d[3], "profile list absent from dep-info"),
        pass_label="invalidation",
    ))

    work = ctx.make_work("clang-sample-profile", {
        "source.c": "int hot(int x) { return x * 7 + 3; }\nint cold(int x) { return x / 7 + 3; }\n"
                    "int answer(int x) { if (x > 0) return hot(x); return cold(x); }\n",
    })
    results.extend(ctx.run_revisions(
        "clang-sample-profile", work,
        [clang, "-O2", "-gline-tables-only", "-c", "source.c",
         "-fprofile-sample-use=sample.prof", "-MD", "-MF", "source.d", "-o", "source.o"],
        ["source.o", "source.d"], [(999999, 1), (1, 999999)],
        lambda _r, counts: (work / "sample.prof").write_text(
            f"answer:1000000:0\n 1: {counts[0]}\n 2: {counts[1]}\n"),
        sccache_mode="stale", change="sample.prof",
        check_direct=lambda _r, _v, d, _f: _assert(b"sample.prof" not in d[3], "profile in dep-info"),
        pass_label="sample profile invalidation",
    ))

    work = ctx.make_work("clang-layout-seed", {
        "source.c": "struct __attribute__((randomize_layout)) S { int a,b,c,d,e,f,g,h,i,j,k,l; };\n"
                    "int offsets(void) { return __builtin_offsetof(struct S,a)"
                    "+2*__builtin_offsetof(struct S,b)+3*__builtin_offsetof(struct S,c); }\n",
    })
    results.extend(ctx.run_revisions(
        "clang-layout-seed", work,
        [clang, "-O2", "-c", "source.c", "-frandomize-layout-seed-file=seed.txt",
         "-MD", "-MF", "source.d", "-o", "source.o"],
        ["source.o", "source.d"], ["0123456789abcdef", "fedcba9876543210"],
        lambda _r, seed: (work / "seed.txt").write_text(seed + "\n"),
        change="seed.txt",
        check_direct=lambda _r, _v, d, _f: _assert(b"seed.txt" not in d[3], "dep-info listed layout seed"),
        pass_label="input invalidation",
    ))

    work = ctx.make_work("clang-warning-mappings", {
        "source.c": "int answer(void) { int unused; return 42; }\n",
    })
    results.extend(ctx.run_revisions(
        "clang-warning-mappings", work,
        [clang, "-c", "source.c", "-o", "source.o", "-Wunused-variable",
         "--warning-suppression-mappings=mappings.txt", "-MD", "-MF", "source.d"],
        ["source.o", "source.d"], ["# no suppression\n", "[unused-variable]\nsrc:*\n"],
        lambda _r, c: (work / "mappings.txt").write_text(c),
        change="mappings.txt", expect_diff=False,
        check_direct=lambda r, _v, d, first: (
            _assert(b"mappings.txt" not in d[3] and (b"unused variable" in d[1]) == (r == 0), d[1]),
            _assert(first is None or d[2] == first, "mapping edit changed object bytes"),
        ),
        pass_label="diagnostic invalidation",
    ))
    return results


def check_clang_multilib_config(ctx, clang):
    """Track an explicit multilib YAML file and its selected header tree."""
    fixture = "clang-multilib-config"
    work = ctx.make_work(fixture, {
        "source.c": "#include <value.h>\nint answer(void) { return VALUE; }\n",
        "sysroot/variantA/include/value.h": "#define VALUE 42\n",
        "sysroot/variantB/include/value.h": "#define VALUE 73\n",
    })
    args = [clang, "--target=aarch64-none-elf", "--sysroot=" + str(work / "sysroot"),
            "-multi-lib-config=multilib.yaml", "-c", "source.c",
            "-o", "source.o", "-MD", "-MF", "source.d"]
    compile_fn = ctx.make_compiler(work, args, ["source.o", "source.d"], fixture=fixture)
    results, first_direct, previous = [], None, None
    for revision, (variant, comment) in enumerate([
        ("variantA", ""), ("variantB", ""), ("variantB", "# same selected variant\n"),
    ]):
        (work / "multilib.yaml").write_text(
            f"MultilibVersion: 1.0\nVariants:\n- Dir: {variant}\n"
            f"  Flags: [--target=aarch64-unknown-none-elf]\n" + comment)
        direct = compile_fn([])
        assert variant.encode() in direct[3] and b"multilib.yaml" not in direct[3], (fixture, revision)
        if first_direct is None:
            first_direct = direct
        elif revision == 1:
            assert direct[2] != first_direct[2]
        else:
            assert direct == previous
        ctx.sccache_stale(compile_fn, direct, fixture, revision, first_direct[2],
                          check_full_first=True, first_direct=first_direct)
        ctx.accache_miss_hit(compile_fn, direct, fixture, revision=revision, change="multilib.yaml")
        results.append({"fixture": fixture, "revision": revision, "oracle_hit": True,
                        "accache": "hit", "oracle_stale_artifact": revision > 0,
                        "artifacts": ["source.o", "source.d"]})
        previous = direct
    print("PASS oracle", fixture, "configuration invalidation", flush=True)
    return results


def check_clang_profile_remapping(ctx, clang):
    """Track C++ profile remappings even though Clang omits them from dep-info."""
    source = (
        "namespace NS { __attribute__((noinline)) int hot(int x) {\n"
        "    if (x > 100) return x * 3; return x + 7;\n} }\n"
        "int main(int argc, char **) {\n"
        "    int result = 0; for (int i = 0; i < 1000; ++i) result += NS::hot(argc + i);\n"
        "    return result & 7;\n}\n")
    generator = ctx.make_work("clang-profile-remap-generator", {"old.cc": source.replace("NS", "old")})
    subprocess.run([clang, "-O2", "-fprofile-instr-generate", "old.cc", "-o", "program"],
                   cwd=generator, env=ctx.env, check=True, capture_output=True)
    raw, profile = generator / "run.profraw", generator / "profile.profdata"
    subprocess.run([str(generator / "program")], cwd=generator,
                   env=ctx.env | {"LLVM_PROFILE_FILE": str(raw)}, capture_output=True, timeout=120)
    assert raw.is_file()
    subprocess.run([str(Path(clang).with_name("llvm-profdata")), "merge", "-o", str(profile), str(raw)],
                   cwd=generator, env=ctx.env, check=True, capture_output=True)

    work = ctx.make_work("clang-profile-remapping", {
        "new.cc": source.replace("NS", "newer"),
        "profile.profdata": profile.read_bytes(),
    })
    args = [clang, "-O2", "-c", "new.cc", "-fprofile-instr-use=profile.profdata",
            "-fprofile-remapping-file=remap.txt", "-MD", "-MF", "source.d", "-o", "source.o"]
    return ctx.run_revisions(
        "clang-profile-remapping", work, args, ["source.o", "source.d"],
        ["# no remappings\n", "name 3old 5newer\n"],
        lambda _r, c: (work / "remap.txt").write_text(c),
        change="remap.txt",
        check_direct=lambda _r, _v, d, _f: _assert(b"remap.txt" not in d[3], "remapping in dep-info"),
        pass_label="invalidation",
    )


def check_rust_native_archives(ctx, gcc, rustc):
    """Hash native archives for joined and separated Rust library flags."""
    results = []
    ar = str(Path(gcc).with_name("ar"))
    for fixture, flags in [
        ("rust-native-archive", ["-Lnative=.", "-lstatic=native"]),
        ("rust-native-archive-split-search", ["-L", "native=.", "-lstatic=native"]),
        ("rust-native-archive-split-library", ["-Lnative=.", "-l", "static=native"]),
        ("rust-native-archive-split-both", ["-L", "native=.", "-l", "static=native"]),
    ]:
        work = ctx.make_work(fixture, {
            "native.rs": 'unsafe extern "C" { pub fn native() -> i32; }\n',
        }, dirs=("target",))
        args = [rustc, "--crate-name", "native_example", "--crate-type", "rlib",
                "--emit=link,dep-info", "--out-dir", "target", *flags, "native.rs"]

        def mutate(_r, value, w=work):
            (w / "native.c").write_text(f"int native(void) {{ return {value}; }}\n")
            subprocess.run([gcc, "-c", "native.c", "-o", "native.o"], cwd=w, env=ctx.env, check=True, capture_output=True)
            subprocess.run([ar, "crs", str(w / "libnative.a"), "native.o"], cwd=w, env=ctx.env, check=True, capture_output=True)

        results.extend(ctx.run_revisions(
            fixture, work, args, ["target/libnative_example.rlib", "target/native_example.d"],
            [23, 31], mutate, sccache_mode="optional_stale", change="libnative.a",
            pass_label="archive invalidation",
        ))
    return results


def check_rust_extern_inputs(ctx, rustc):
    """Hash explicit extern crates and preserve bare-extern passthrough."""
    results = []
    for fixture, flags in [
        ("rust-extern-path", ["--extern", "dep=libdep.rlib"]),
        ("rust-extern-path-joined", ["--extern=dep=libdep.rlib"]),
        ("rust-extern-search", ["--extern", "dep", "-Lcrate=."]),
        ("rust-extern-search-split", ["--extern=dep", "-L", "crate=."]),
    ]:
        cacheable = fixture.startswith("rust-extern-path")
        work = ctx.make_work(fixture, {
            "consumer.rs": "extern crate dep; pub fn answer() -> u32 { dep::VALUE }\n",
        }, dirs=("target",))
        source_dir = ctx.make_work(fixture + "-dependency-source")
        dep_src = source_dir / "dep.rs"
        args = [rustc, "--crate-name=consumer", "--crate-type=rlib",
                "--emit=link,dep-info", "--out-dir=target", *flags, "consumer.rs"]

        def build_dep(_r, value, w=work, d=dep_src):
            d.write_text(f"pub const VALUE: u32 = {value};\n")
            subprocess.run([rustc, "--crate-name=dep", "--crate-type=rlib", str(d), "-o", "libdep.rlib"],
                           cwd=w, env=ctx.env, check=True, capture_output=True)

        if cacheable:
            results.extend(ctx.run_revisions(
                fixture, work, args, ["target/libconsumer.rlib", "target/consumer.d"],
                [42, 73], build_dep, sccache_mode="optional_stale", change="libdep.rlib",
                check_direct=lambda _r, _v, d, _f, fx=fixture: _assert(b"libdep.rlib" not in d[3], fx),
                pass_label="extern invalidation",
            ))
        else:
            compile_fn = ctx.make_compiler(work, args, ["target/libconsumer.rlib", "target/consumer.d"], fixture=fixture)
            first = None
            for revision, value in enumerate([42, 73]):
                build_dep(revision, value)
                direct = compile_fn([])
                assert b"libdep.rlib" not in direct[3]
                if first is None:
                    first = direct[2]
                else:
                    assert direct[2] != first
                ctx.sccache_no_cache(compile_fn, direct, fixture)
                ctx.accache_bypass(compile_fn, direct, fixture, reason="no path for extern")
                results.append({"fixture": fixture, "revision": revision, "oracle_hit": False,
                                "oracle_stale_artifact": False, "accache": "bypass",
                                "artifacts": ["target/libconsumer.rlib", "target/consumer.d"]})
            print("PASS oracle", fixture, "extern invalidation", flush=True)
    return results


def check_rust_proc_macro_probe_environment(ctx, rustc):
    """Keep dependency discovery aligned with a proc macro's real environment."""
    fixture = "rust-proc-macro-bootstrap-environment"
    work = ctx.make_work(fixture, {
        "selector.rs":
            'extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro]\n'
            'pub fn selected(_: TokenStream) -> TokenStream {\n'
            '    let name = if std::env::var_os("RUSTC_BOOTSTRAP").is_some() { "bootstrap.txt" } else { "regular.txt" };\n'
            '    format!("include_str!({name:?})").parse().unwrap()\n}\n',
        "selected.rs": 'pub const TEXT: &str = selector::selected!();\n',
        "bootstrap.txt": "bootstrap",
    }, dirs=("target", "macro-read-root"))

    local_env = ctx.env.copy()
    local_env.pop("RUSTC_BOOTSTRAP", None)
    manifest = json.loads(Path(ctx.env["ACCACHE_MANIFEST"]).read_text())
    manifest["read_roots"] = [str(work / "macro-read-root")]
    manifest_path = work / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    local_env["ACCACHE_MANIFEST"] = str(manifest_path)
    subprocess.run([rustc, "--edition=2024", "--crate-name=selector", "--crate-type=proc-macro",
                    "selector.rs", "-o", "target/libselector.so"],
                   cwd=work, env=local_env, check=True, capture_output=True)

    args = [rustc, "--edition=2024", "--crate-name=selected", "--crate-type=rlib",
            "--out-dir=target", "--emit=link,dep-info",
            "--extern", "selector=target/libselector.so", "-L", "dependency=target", "selected.rs"]
    compile_fn = ctx.make_compiler(work, args, ["target/libselected.rlib", "target/selected.d"],
                                   env=local_env, fixture=fixture)
    results, first = [], None
    for revision, value in enumerate(["regular-one", "regular-two"]):
        (work / "regular.txt").write_text(value)
        direct = compile_fn([])
        if first is not None:
            assert direct[2] != first
        first = direct[2]
        before = ctx.hits()
        assert compile_fn([ctx.sccache]) == direct
        oracle_hit = ctx.hits() > before
        assert compile_fn([ctx.sccache]) == direct and ctx.hits() > before
        cold, _ = ctx.accache_miss_hit(compile_fn, direct, fixture, revision=revision, env=local_env)
        assert any(p.endswith("regular.txt") for p in cold["identity"]["inputs"])
        results.append({"fixture": fixture, "revision": revision, "oracle_hit": oracle_hit,
                        "accache": "hit", "oracle_missing_artifacts": [],
                        "artifacts": ["target/libselected.rlib", "target/selected.d"]})
    print("PASS oracle", fixture, "environment-matched dependency probe", flush=True)
    return results


def check_rust_target_json(ctx, rustc):
    """Hash a custom Rust target spec absent from rustc dep-info."""
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    version = subprocess.run([rustc, "-vV"], env=rust_env, check=True, capture_output=True, text=True)
    host = next(line.removeprefix("host: ") for line in version.stdout.splitlines() if line.startswith("host: "))
    specification = json.loads(subprocess.run(
        [rustc, "-Zunstable-options", "--print", "target-spec-json", "--target", host],
        env=rust_env, check=True, capture_output=True).stdout)
    original_cpu = specification["cpu"]
    changed_cpu = "generic" if original_cpu != "generic" else "cortex-a72"
    source = (
        "#![allow(internal_features)]\n#![feature(no_core, lang_items, rustc_attrs)]\n#![no_core]\n"
        '#[lang = "pointee_sized"] #[rustc_coinductive] pub trait PointeeSized {}\n'
        '#[lang = "meta_sized"] #[rustc_coinductive] pub trait MetaSized: PointeeSized {}\n'
        '#[lang = "sized"] #[rustc_coinductive] pub trait Sized: MetaSized {}\n'
        "pub fn answer() -> u32 { 42 }\n")
    results = []
    for fixture, target_flags in [
        ("rust-target-json", ["--target", "host-target.json"]),
        ("rust-target-json-joined", ["--target=host-target.json"]),
    ]:
        work = ctx.make_work(fixture, {"library.rs": source}, dirs=("target",))
        args = [rustc, "-Zunstable-options", "--crate-name=example", "--crate-type=rlib",
                "--emit=link,dep-info", "--out-dir=target", "-Copt-level=3", *target_flags, "library.rs"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["target/libexample.rlib", "target/example.d"],
            [original_cpu, changed_cpu],
            lambda _r, cpu, w=work: (w / "host-target.json").write_text(json.dumps(specification | {"cpu": cpu})),
            sccache_mode="optional_stale", change="host-target.json", env=rust_env,
            check_direct=lambda _r, _v, d, _f, fx=fixture: _assert(b"host-target.json" not in d[3], fx),
            pass_label="target-spec invalidation",
        ))
    return results


def build_llvm_stamp_plugin(work, clang, env, stamp):
    """Build the same pass-plugin path with a different object-level stamp."""
    source = work / "stamp.cpp"
    if not source.exists():
        source.write_text('''\
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/GlobalVariable.h"
using namespace llvm;
struct StampPass : PassInfoMixin<StampPass> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    auto *Type = Type::getInt32Ty(M.getContext());
    new GlobalVariable(M, Type, true, GlobalValue::ExternalLinkage,
                       ConstantInt::get(Type, STAMP), "accache_plugin_stamp");
    return PreservedAnalyses::none();
  }
};
extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "accache-oracle", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerPipelineStartEPCallback([](ModulePassManager &MPM, OptimizationLevel) {
              MPM.addPass(StampPass());
            });
          }};
}
''')
    llvm = Path(clang).parent
    flags = subprocess.check_output([str(llvm / "llvm-config"), "--cxxflags",
                                     "--ldflags", "--libs", "core", "passes"],
                                    env=env, text=True)
    build = subprocess.run([str(llvm / "clang++"), "-shared", "-fPIC",
                            f"-DSTAMP={stamp}", *shlex.split(flags), "stamp.cpp", "-o", "plugin.so"],
                           cwd=work, env=env, capture_output=True, timeout=120)
    assert build.returncode == 0, build.stderr
    return work / "plugin.so"


def check_clang_pass_plugin(ctx, clang):
    """Invalidate a Clang object when its LLVM pass plugin changes."""
    work = ctx.make_work("clang-pass-plugin", {"source.c": "int answer(void) { return 42; }\n"})
    args = [clang, "-O2", "-c", "source.c", "-fpass-plugin=" + str(work / "plugin.so"), "-o", "source.o"]
    return ctx.run_revisions(
        "clang-pass-plugin", work, args, ["source.o"], [1, 2],
        lambda _r, stamp: build_llvm_stamp_plugin(work, clang, ctx.env, stamp),
        change="plugin.so", pass_label="input invalidation",
    )


def check_clang_frontend_plugin(ctx, clang):
    """Replay a Clang AST plugin diagnostic after its library changes."""
    llvm = Path(clang).parent
    flags = subprocess.check_output([str(llvm / "llvm-config"), "--cxxflags",
                                     "--ldflags", "--libs", "core"], env=ctx.env, text=True)
    plugin_source = '''\
#include "clang/AST/ASTConsumer.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"
#define STR2(x) #x
#define STR(x) STR2(x)
using namespace clang;
class StampConsumer : public ASTConsumer {
 public:
  void HandleTranslationUnit(ASTContext &Context) override {
    auto &Diags = Context.getDiagnostics();
    unsigned Id = Diags.getCustomDiagID(DiagnosticsEngine::Warning,
                                         "accache stamp " STR(STAMP_VALUE));
    Diags.Report(Id);
  }
};
class StampAction : public PluginASTAction {
 protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &, llvm::StringRef) override {
    return std::make_unique<StampConsumer>();
  }
  bool ParseArgs(const CompilerInstance &, const std::vector<std::string> &) override { return true; }
  ActionType getActionType() override { return AddBeforeMainAction; }
};
static FrontendPluginRegistry::Add<StampAction> X("accache-stamp", "accache test plugin");
'''
    results = []
    for fixture, plugin_flags in [
        ("clang-frontend-plugin", lambda p: ["-fplugin=" + str(p)]),
        ("clang-xclang-load", lambda p: [
            "-Xclang", "-load", "-Xclang", str(p), "-Xclang", "-add-plugin", "-Xclang", "accache-stamp"]),
    ]:
        work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n", "stamp.cpp": plugin_source})
        args = [clang, "-c", "source.c", "-o", "source.o", *plugin_flags(work / "plugin.so")]

        def compile_object(wrapper):
            (work / "source.o").unlink(missing_ok=True)
            completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env, capture_output=True, timeout=120)
            art = (work / "source.o").read_bytes() if (work / "source.o").exists() else None
            return completed.returncode, completed.stdout, completed.stderr, art

        first_object = None
        for revision, stamp in enumerate([1, 2]):
            build = subprocess.run([str(llvm / "clang++"), "-shared", "-fPIC",
                                    f"-DSTAMP_VALUE={stamp}", *shlex.split(flags), "stamp.cpp",
                                    "-L" + str(llvm.parent / "lib"), "-lclang-cpp",
                                    "-Wl,-rpath," + str(llvm.parent / "lib"), "-o", "plugin.so"],
                                   cwd=work, env=ctx.env, capture_output=True, timeout=120)
            assert build.returncode == 0, (fixture, build.stderr)
            direct = compile_object([])
            assert direct[0] == 0 and f"accache stamp {stamp}".encode() in direct[2], (fixture, direct[:3])
            if first_object is None:
                first_object = direct[3]
            else:
                assert direct[3] == first_object

            if fixture == "clang-frontend-plugin":
                for _ in range(2):
                    oracle = compile_object([ctx.sccache])
                    assert oracle[0] != 0 and oracle[3] is None and b"unknown argument: '-fplugin'" in oracle[2]
                oracle_hit, oracle_exit = False, oracle[0]
            else:
                ctx.sccache_track(compile_object, direct, fixture, revision=revision)
                oracle_hit, oracle_exit = True, 0

            ctx.accache_miss_hit(compile_object, direct, fixture, revision=revision, change="plugin.so")
            results.append({"fixture": fixture, "revision": revision, "oracle_hit": oracle_hit,
                            "accache": "hit", "oracle_exit_code": oracle_exit, "artifacts": ["source.o"]})
        print("PASS oracle", fixture, "plugin diagnostic invalidation", flush=True)
    return results


def check_clang_module_file(ctx, clang, named):
    """Invalidate a C++20 consumer for both PCM path spellings."""
    fixture = "clang-" + ("named" if named else "unnamed") + "-module-file"
    work = ctx.make_work(fixture, {"consumer.cpp": "import example;\nint answer() { return value; }\n"})
    opt = "-fmodule-file=example=example.pcm" if named else "-fmodule-file=example.pcm"
    args = [clang, "-std=c++20", "-c", "consumer.cpp", opt, "-o", "consumer.o"]

    def mutate(_r, value):
        (work / "module.cppm").write_text(f"export module example;\nexport constexpr int value = {value};\n")
        done = subprocess.run([clang, "-std=c++20", "--precompile", "module.cppm", "-o", str(work / "example.pcm")],
                              cwd=work, env=ctx.env, capture_output=True, timeout=120)
        assert done.returncode == 0, (fixture, done.stderr)

    return ctx.run_revisions(
        fixture, work, args, ["consumer.o"], [42, 73], mutate,
        change="example.pcm", pass_label="PCM invalidation",
    )


def check_clang_module_map_input(ctx, clang):
    """Track an explicit module map and preserve invalid-map errors."""
    fixture = "clang-module-map-input"
    work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"})
    args = [clang, "-c", "source.c", "-o", "source.o", "-MD", "-MF", "source.d",
            "-fmodule-map-file=module.modulemap", "-fdiagnostics-color=never"]

    def compile_object(wrapper):
        for f in ["source.o", "source.d"]:
            (work / f).unlink(missing_ok=True)
        completed = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env, capture_output=True, timeout=120)
        arts = {f: (work / f).read_bytes() for f in ["source.o", "source.d"] if (work / f).exists()}
        return completed.returncode, completed.stdout, completed.stderr, arts

    results = []
    for revision, contents in enumerate(["module Empty { }\n", "module Empty { }\n// revised\n"]):
        (work / "module.modulemap").write_text(contents)
        direct = compile_object([])
        assert direct[0] == 0 and set(direct[3]) == {"source.o", "source.d"}
        assert b"module.modulemap" in direct[3]["source.d"]
        ctx.sccache_track(compile_object, direct, fixture, revision=revision)
        ctx.accache_miss_hit(compile_object, direct, fixture, revision=revision, change="module.modulemap")
        results.append({"fixture": fixture, "revision": revision, "oracle_hit": True,
                        "accache": "hit", "artifacts": ["source.o", "source.d"]})

    (work / "module.modulemap").write_text("this is invalid\n")
    direct = compile_object([])
    assert direct[0] != 0 and "source.o" not in direct[3]
    before = ctx.hits()
    oracle = compile_object([ctx.sccache])
    assert oracle[:3] == direct[:3] and "source.o" not in oracle[3] and ctx.hits() == before
    ctx.accache_bypass(compile_object, direct, fixture, reason="dependency discovery failed", attempts=1)
    results.append({"fixture": fixture, "revision": 2, "oracle_hit": False, "accache": "bypass",
                    "oracle_missing_artifacts": sorted(set(direct[3]) - set(oracle[3])),
                    "artifacts": sorted(direct[3])})
    print("PASS oracle", fixture, "input and invalid-map passthrough", flush=True)
    return results


def check_c_unhashed_pipe(ctx, gcc, clang):
    """Reuse an object when only the frontend's unhashed -pipe flag changes."""
    results = []
    for label, compiler in [("gcc", gcc), ("clang", clang)]:
        fixture = label + "-unhashed-pipe"
        work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"})
        args = [compiler, "-c", "source.c", "-o", "source.o", "-frandom-seed=" + fixture]
        compile_fn = ctx.make_compiler(work, args, ["source.o"], fixture=fixture)

        direct = compile_fn([])
        assert compile_fn([], ["-pipe"]) == direct, (fixture, "-pipe changed output")
        before = ctx.hits()
        assert compile_fn([ctx.sccache]) == direct and ctx.hits() == before
        assert compile_fn([ctx.sccache], ["-pipe"]) == direct and ctx.hits() > before

        assert compile_fn([ctx.accache]) == direct
        cold = ctx.explain()
        assert cold["outcome"] == "miss", (fixture, cold)
        assert compile_fn([ctx.accache], ["-pipe"]) == direct
        warm = ctx.explain()
        assert (warm["outcome"] == "hit" and warm["action"] == cold["action"]
                and warm["command"][-1] == "-pipe"
                and "-pipe" not in warm["identity"]["arguments"]), (fixture, warm)
        results.extend({"fixture": fixture, "revision": r, "oracle_hit": True,
                        "accache": "hit", "artifacts": ["source.o"]} for r in range(2))
        print("PASS oracle", fixture, "unhashed -pipe equivalence", flush=True)
    return results


def check_clang_unsupported_parallel_jobs(ctx, clang):
    """Preserve AOS Clang's error for an upstream-unhashed unsupported flag."""
    fixture = "clang-unsupported-parallel-jobs"
    work = ctx.make_work(fixture, {"source.c": "int answer(void) { return 42; }\n"})
    args = [clang, "-c", "source.c", "-o", "source.o", "-frandom-seed=" + fixture]

    def compile_object(wrapper, parallel=False):
        (work / "source.o").unlink(missing_ok=True)
        cmd = [*wrapper, *args, *(["-parallel-jobs=2"] if parallel else [])]
        done = subprocess.run(cmd, cwd=work, env=ctx.env, capture_output=True, timeout=120)
        art = (work / "source.o").read_bytes() if (work / "source.o").exists() else None
        return done.returncode, done.stdout, done.stderr, art

    plain, invalid = compile_object([]), compile_object([], parallel=True)
    assert plain[0] == 0 and plain[3] is not None
    assert invalid[0] != 0 and invalid[3] is None and b"unknown argument: '-parallel-jobs=2'" in invalid[2]
    before = ctx.hits()
    assert compile_object([ctx.sccache]) == plain and ctx.hits() == before
    assert compile_object([ctx.sccache], parallel=True) == plain and ctx.hits() > before
    assert compile_object([ctx.accache]) == plain
    assert compile_object([ctx.accache], parallel=True) == invalid
    bypass = ctx.explain()
    assert bypass["outcome"] == "bypass" and bypass["command"][-1] == "-parallel-jobs=2", bypass
    print("PASS oracle", fixture, "invalid option passthrough", flush=True)
    return {"fixture": fixture, "revision": 0, "oracle_wrong_success": True,
            "accache": "bypass", "artifacts": []}


def check_rust_llvm_plugin(ctx, rustc, clang):
    """Track an LLVM pass plugin omitted from rustc dep-info."""
    work = ctx.make_work("rust-llvm-plugin", {"library.rs": "pub fn answer() -> u32 { 42 }\n"}, dirs=("target",))
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    args = [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
            "--out-dir=target", "-Copt-level=2", "-Zllvm-plugins=" + str(work / "plugin.so"), "library.rs"]
    return ctx.run_revisions(
        "rust-llvm-plugin", work, args, ["target/libexample.rlib", "target/example.d"],
        [1, 2], lambda _r, stamp: build_llvm_stamp_plugin(work, clang, ctx.env, stamp),
        sccache_mode="optional_stale", change="plugin.so", env=rust_env,
        check_direct=lambda _r, _v, d, _f: _assert(b"plugin.so" not in d[3], "dep-info listed LLVM plugin"),
        pass_label="input invalidation",
    )


def check_clang_llvm_file_inputs(ctx, clang):
    """Hash files read through Clang's LLVM option forwarding."""
    results = []
    for fixture, forwarded in [
        ("clang-llvm-attrs-separated", ["-mllvm", "-forceattrs-csv-path=attrs.csv"]),
        ("clang-llvm-attrs-joined", ["-mllvm=-forceattrs-csv-path=attrs.csv"]),
        ("clang-llvm-attrs-value-separated", ["-mllvm", "-forceattrs-csv-path", "-mllvm", "attrs.csv"]),
        ("clang-llvm-attrs-xclang", ["-Xclang", "-mllvm", "-Xclang", "-forceattrs-csv-path=attrs.csv"]),
        ("clang-llvm-attrs-xclang-value-separated",
         ["-Xclang", "-mllvm", "-Xclang", "-forceattrs-csv-path", "-Xclang", "-mllvm", "-Xclang", "attrs.csv"]),
        ("clang-llvm-attrs-xclang-joined", ["-Xclang=-mllvm", "-Xclang=-forceattrs-csv-path=attrs.csv"]),
    ]:
        work = ctx.make_work(fixture, {"source.c": "int answer(int x) { return x > 100 ? x * 3 : x + 2; }\n"})
        args = [clang, "-O2", "-c", "source.c", "-o", "source.o", "-MD", "-MF", "source.d", *forwarded]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["source.o", "source.d"],
            ["answer,noinline\n", "answer,optnone\n"],
            lambda _r, c, w=work: (w / "attrs.csv").write_text(c),
            sccache_mode="best_effort", change="attrs.csv",
            check_direct=lambda _r, _v, d, _f, fx=fixture: _assert(b"attrs.csv" not in d[3], fx),
            pass_label="LLVM file invalidation",
        ))
    return results


def check_clang_llvm_xclang_mixed_passthrough(ctx, clang):
    """Preserve Clang's accepted spelling when sccache cannot parse it."""
    fixture = "clang-llvm-attrs-xclang-mixed"
    work = ctx.make_work(fixture, {"source.c": "int answer(int x) { return x > 100 ? x * 3 : x + 2; }\n"})
    args = [clang, "-O2", "-c", "source.c", "-o", "source.o",
            "-Xclang", "-mllvm", "-Xclang=-forceattrs-csv-path=attrs.csv"]
    compile_fn = ctx.make_compiler(work, args, ["source.o"], fixture=fixture)
    results = []
    for revision, contents in enumerate(["answer,noinline\n", "answer,optnone\n"]):
        (work / "attrs.csv").write_text(contents)
        direct = compile_fn([])
        ctx.sccache_no_cache(compile_fn, direct, fixture)
        ctx.accache_bypass(compile_fn, direct, fixture, reason="argument parse")
        results.append({"fixture": fixture, "revision": revision, "oracle_hit": False,
                        "accache": "bypass", "artifacts": ["source.o"]})
    print("PASS oracle", fixture, "frontend passthrough", flush=True)
    return results


def check_llvm_manifest_contracts(ctx, clang, rustc):
    """Exercise recipe-declared LLVM effects through both compiler frontends."""
    results = []
    for language, compiler in [("clang", clang), ("rust", rustc)]:
        for kind in ["flag", "scalar", "file-input"]:
            fixture = language + "-llvm-manifest-" + kind
            ext = "c" if language == "clang" else "rs"
            src_text = ("int answer(int x) { return x * 3 + 2; }\n" if language == "clang"
                        else "pub fn answer(x: i32) -> i32 { x * 3 + 2 }\n")
            work = ctx.make_work(fixture, {f"source.{ext}": src_text}, dirs=("target",))
            outputs = (["target/source.o", "target/source.d"] if language == "clang"
                       else ["target/libexample.rlib", "target/example.d"])
            option = {
                "file-input": "--ms-secure-hotpatch-functions-file=hotpatch.txt",
                "scalar": "--inlinehint-threshold=15",
                "flag": "--enable-loopinterchange",
            }[kind]
            if language == "clang":
                args = [compiler, "-O2", "-c", f"source.{ext}", "-o", outputs[0],
                        "-MD", "-MF", outputs[1], "-mllvm", option]
            else:
                args = [compiler, "--crate-name=example", "--crate-type=rlib",
                        "--emit=link,dep-info", "--out-dir=target",
                        "-Copt-level=2", "-Cllvm-args=" + option, f"source.{ext}"]
            revisions = ["answer\n", "other\n"] if kind == "file-input" else [""]
            results.extend(ctx.run_revisions(
                fixture, work, args, outputs, revisions,
                lambda _r, c, w=work, k=kind: (w / "hotpatch.txt").write_text(c) if k == "file-input" else None,
                sccache_mode="outputs_warm",
                change="hotpatch.txt" if kind == "file-input" else None,
                expect_diff=False, pass_label="manifest contract",
            ))
    return results


def check_llvm_scalar_tuning(ctx, clang, rustc):
    """Cache pure LLVM tuning flags in both supported compiler frontends."""
    results = []
    c_src = ("static int callee(int x) { int v = x; "
             "for (int i = 0; i < 12; ++i) v = (v * 31 + i) ^ ((v << 3) + i); return v; }\n"
             "int answer(int x) { return callee(x) + callee(x + 1); }\n")
    rs_src = ("#[inline] fn callee(mut x: i32) -> i32 { "
              "for i in 0..12 { x = x.wrapping_mul(31).wrapping_add(i) ^ ((x << 3) + i); } x }\n"
              "pub fn answer(x: i32) -> i32 { callee(x) + callee(x + 1) }\n")
    for (language, compiler), (option, values, changes_object), spelling in product(
        [("clang", clang), ("rust", rustc)],
        [
            ("inline-threshold", ["0", "225"], True),
            ("preinline-threshold", ["0", "225"], False),
            ("unroll-count", ["1", "4"], True),
            ("unroll-threshold", ["1", "1000"], True),
        ],
        ["joined", "separate-value"],
    ):
        fixture = f"{language}-llvm-{option}-{spelling}"
        if language == "clang":
            work = ctx.make_work(fixture, {"source.c": c_src})
            outputs = ["source.o", "source.d"]
            base = [compiler, "-O2", "-c", "source.c", "-o", "source.o",
                    "-MD", "-MF", "source.d", "-frandom-seed=" + fixture]
        else:
            work = ctx.make_work(fixture, {"source.rs": rs_src}, dirs=("target",))
            outputs = ["target/libexample.rlib", "target/example.d"]
            base = [compiler, "--crate-name=example", "--crate-type=rlib",
                    "--emit=link,dep-info", "--out-dir=target", "-Copt-level=2", "source.rs"]
        base_compile = ctx.make_compiler(work, base, outputs, fixture=fixture)

        first_object = None
        for revision, value in enumerate(values):
            if language == "clang":
                flags = ([f"-mllvm=-{option}={value}"] if spelling == "joined"
                         else ["-mllvm", "-" + option, "-mllvm", value])
            else:
                opt = f"-{option}={value}" if spelling == "joined" else f"-{option} {value}"
                flags = ["-Cllvm-args=" + opt]
            compile_fn = lambda w, f=flags: base_compile(w, f)
            direct = compile_fn([])
            if first_object is None:
                first_object = direct[2]
            elif changes_object:
                assert direct[2] != first_object, (fixture, "option had no object effect")
            ctx.sccache_track(compile_fn, direct, fixture, revision=revision)
            ctx.accache_miss_hit(compile_fn, direct, fixture, revision=revision)
            results.append({"fixture": fixture, "revision": revision, "oracle_hit": True,
                            "accache": "hit", "artifacts": outputs})
        print("PASS oracle", fixture, "LLVM tuning and key separation", flush=True)
    return results


def check_clang_llvm_extra_inputs(ctx, clang):
    """Run CHR path lists, DFSan ABI list, and sample remapping LLVM input checks."""
    results = []
    for option in ["chr-function-list", "chr-module-list"]:
        fixture = "clang-llvm-" + option
        work = ctx.make_work(fixture, {"source.c": "int answer(int x) { return x > 10 ? x * 3 : x + 2; }\n"})
        args = [clang, "-O2", "-c", "source.c", "-o", "source.o", "-MD", "-MF", "source.d",
                "-mllvm", f"-{option}=selection.txt"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["source.o", "source.d"], ["answer\n", "unrelated\n"],
            lambda _r, c, w=work: (w / "selection.txt").write_text(c),
            sccache_mode="warm_any", change="selection.txt", expect_diff=False,
            check_direct=lambda _r, _v, d, _f, fx=fixture: _assert(b"selection.txt" not in d[3], fx),
            pass_label="LLVM file invalidation",
        ))

    work = ctx.make_work("clang-llvm-dfsan-abilist", {"source.c": "int answer(int x) { return x + 1; }\n"})
    results.extend(ctx.run_revisions(
        "clang-llvm-dfsan-abilist", work,
        [clang, "-O1", "-fsanitize=dataflow", "-c", "source.c", "-o", "source.o",
         "-MD", "-MF", "source.d", "-mllvm=-dfsan-abilist=abi.txt"],
        ["source.o", "source.d"], ["uninstrumented", "discard"],
        lambda _r, cat: (work / "abi.txt").write_text(f"fun:answer={cat}\n"),
        sccache_mode="stale", change="abi.txt",
        check_direct=lambda _r, _v, d, _f: _assert(b"abi.txt" not in d[3], "ABI list in depfile"),
        pass_label="LLVM ABI list invalidation",
    ))

    work = ctx.make_work("clang-llvm-sample-remapping", {
        "source.cc":
            "namespace newer { __attribute__((noinline)) int hot(int x) {\n"
            "  if (x > 0) return x * 7 + 3; return x / 7 + 3;\n} }\n"
            "int answer(int x) { return newer::hot(x); }\n",
        "sample.prof": "_ZN3old3hotEi:1000000:0\n 3: 999999\n 4: 1\n",
    })
    results.extend(ctx.run_revisions(
        "clang-llvm-sample-remapping", work,
        [clang, "-O2", "-gline-tables-only", "-c", "source.cc",
         "-fprofile-sample-use=sample.prof", "-MD", "-MF", "source.d",
         "-o", "source.o", "-mllvm=-sample-profile-remapping-file=remap.txt"],
        ["source.o", "source.d"], ["# no remapping\n", "name 3old 5newer\n"],
        lambda _r, c: (work / "remap.txt").write_text(c),
        sccache_mode="stale", change="remap.txt",
        check_direct=lambda _r, _v, d, _f: _assert(b"remap.txt" not in d[3], "remapping in depfile"),
        pass_label="LLVM sample remapping invalidation",
    ))
    return results


def check_clang_llvm_report_passthrough(ctx, clang):
    """Keep Clang LLVM pass-dump reports live on every invocation."""
    results = []
    for fixture, forwarded, report_file in [
        ("clang-llvm-ir-dump", ["-mllvm", "-print-after=instcombine",
                                "-mllvm", "-ir-dump-directory=dumps"], True),
        ("clang-llvm-xclang-ir-dump",
         ["-Xclang", "-mllvm", "-Xclang", "-print-after=instcombine",
          "-Xclang", "-mllvm", "-Xclang", "-ir-dump-directory=dumps"], True),
        ("clang-llvm-unknown-report", ["-mllvm=-debug-pass=Structure"], False),
    ]:
        work = ctx.make_work(fixture, {"source.c": "int answer(int x) { return x + 1; }\n"}, dirs=("dumps",))
        args = [clang, "-O2", "-c", "source.c", "-o", "source.o", *forwarded]

        def compile_object(wrapper):
            (work / "source.o").unlink(missing_ok=True)
            for p in (work / "dumps").iterdir():
                p.unlink()
            done = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env, capture_output=True, timeout=120)
            assert done.returncode == 0, (fixture, wrapper, done.stderr)
            reports = {p.name: p.read_bytes() for p in (work / "dumps").iterdir()}
            return done.stdout, done.stderr, (work / "source.o").read_bytes(), reports

        direct = compile_object([])
        assert (direct[3] if report_file else b"Pass Arguments:" in direct[1]), fixture
        oracle_cold = compile_object([ctx.sccache])
        before = ctx.hits()
        oracle_warm = compile_object([ctx.sccache])
        oracle_hit = ctx.hits() > before
        assert oracle_cold[2] == direct[2] == oracle_warm[2]
        reason = "invocation report" if report_file else "no audited cache contract"
        ctx.accache_bypass(compile_object, direct, fixture, reason=reason)
        results.append({"fixture": fixture, "revision": 0, "oracle_hit": oracle_hit, "accache": "bypass",
                        "oracle_missing_artifacts": sorted(set(direct[3]) - set(oracle_warm[3])),
                        "artifacts": ["source.o", *sorted("dumps/" + n for n in direct[3])]})
        print("PASS oracle", fixture, "passthrough", flush=True)
    return results


def check_rust_codegen_backend(ctx, rustc):
    """Cache the built-in backend and pass through undeclared runtime libraries."""
    results = []
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    undeclared_manifest = json.loads(Path(ctx.env["ACCACHE_MANIFEST"]).read_text())
    undeclared_manifest["read_roots"] = []
    undeclared_path = ctx.root / "manifest-without-read-roots.json"
    undeclared_path.write_text(json.dumps(undeclared_manifest))
    undeclared_env = rust_env | {"ACCACHE_MANIFEST": str(undeclared_path)}

    for fixture, backend_flags in [
        ("rust-codegen-backend-llvm", ["-Zcodegen-backend=llvm"]),
        ("rust-codegen-backend-last-llvm", ["-Zcodegen-backend=backend.so", "-Zcodegen-backend=llvm"]),
    ]:
        work = ctx.make_work(fixture, {"backend.so": b"not a dynamic library"}, dirs=("target",))
        args = [rustc, "--crate-name=example", "--crate-type=rlib",
                "--emit=link,dep-info", "--out-dir=target", *backend_flags, "source.rs"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["target/libexample.rlib", "target/example.d"], [42, 73],
            lambda _r, v, w=work: (w / "source.rs").write_text(f"pub fn answer() -> u32 {{ {v} }}\n"),
            sccache_mode="outputs_warm", env=rust_env, pass_label="backend selection",
        ))

    for fixture, backend_flags, error_text in [
        ("rust-codegen-backend-path-joined", ["-Zcodegen-backend=backend.so"], b"couldn't load codegen backend"),
        ("rust-codegen-backend-path-separated", ["-Z", "codegen-backend=backend.so"], b"couldn't load codegen backend"),
        ("rust-codegen-backend-name", ["-Zcodegen-backend=unknown"], b"failed to find a `codegen-backends` folder"),
    ]:
        work = ctx.make_work(fixture, {
            "backend.so": b"not a dynamic library",
            "source.rs": "pub fn answer() -> u32 { 42 }\n",
        }, dirs=("target",))
        args = [rustc, "--crate-name=example", "--crate-type=rlib",
                "--emit=link,dep-info", "--out-dir=target", *backend_flags, "source.rs"]

        def invoke(wrapper, invocation_env):
            done = subprocess.run([*wrapper, *args], cwd=work, env=invocation_env, capture_output=True, timeout=120)
            return done.returncode, done.stdout, done.stderr

        direct = invoke([], rust_env)
        assert direct[0] != 0 and error_text in direct[2], direct
        assert invoke([ctx.sccache], rust_env)[0] == direct[0]
        ctx.accache_bypass(lambda w: invoke(w, undeclared_env), direct, fixture,
                           reason="compiler extension requires manifest read_roots", env=undeclared_env)
        ctx.accache_bypass(lambda w: invoke(w, rust_env), direct, fixture,
                           reason="rustc output discovery failed", attempts=1, env=rust_env)
        results.append({"fixture": fixture, "revision": 0, "oracle_hit": False,
                        "accache": "bypass", "artifacts": []})
        print("PASS oracle", fixture, "undeclared backend passthrough", flush=True)
    return results


def check_rust_replayable_reports(ctx, rustc):
    """Replay deterministic compiler reports with their matching library."""
    results = []
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    for name, marker, stream in [
        ("print-codegen-stats", b"===", "stdout"),
        ("print-llvm-passes", b"Pass Arguments:", "stderr"),
        ("print-mono-items", b"MONO_ITEM", "stdout"),
        ("print-type-sizes", b"print-type-size", "stdout"),
        ("input-stats", b"ast-stats", "stderr"),
        ("macro-stats", b"macro-stats", "stderr"),
        ("meta-stats", b"meta-stats", "stderr"),
    ]:
        fixture = "rust-" + name
        work = ctx.make_work(fixture, dirs=("target",))
        args = [rustc, "--crate-name=example", "--crate-type=rlib",
                "--emit=link,dep-info", "--out-dir=target", "library.rs", "-Z" + name]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["target/libexample.rlib", "target/example.d"], [42, 73],
            lambda _r, v, w=work: (w / "library.rs").write_text(
                "pub struct Pair { pub left: u32, pub right: u32 }\n"
                f"pub fn answer() -> u32 {{ Pair {{ left: 2, right: {v} }}.right }}\n"),
            sccache_mode="exact_warm", env=rust_env,
            check_direct=lambda _r, _v, d, _f, m=marker, s=stream: _assert(m in (d[0] if s == "stdout" else d[1])),
            pass_label="report replay",
        ))
    return results


def check_rust_shell_argfiles(ctx, rustc):
    """Cache quoted Rust argfiles and invalidate after an option edit."""
    results = []
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    for fixture, unstable in [
        ("rust-shell-argfile-joined", ["-Zshell-argfiles"]),
        ("rust-shell-argfile-separated", ["-Z", "shell-argfiles"]),
    ]:
        work = ctx.make_work(fixture, {
            "source.rs": "pub fn answer(x: u32) -> u32 { if x > 100 { x * 3 } else { x + 2 } }\n",
        }, dirs=("target files",))
        args = [rustc, *unstable, "@shell:args.rsp"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["target files/libexample.rlib", "target files/example.d"], [0, 2],
            lambda _r, opt, w=work: (w / "args.rsp").write_text(
                '--crate-name example --crate-type rlib --emit link,dep-info '
                f'--out-dir "target files" -Copt-level={opt} source.rs\n'),
            sccache_mode="best_effort", change="args.rsp", env=rust_env,
            pass_label="shell argfile invalidation",
        ))
    return results


def check_rust_shell_literal_at_passthrough(ctx, rustc):
    """Keep an @-prefixed source from a shell argfile literal."""
    work = ctx.make_work("rust-shell-literal-at", {
        "@source.rs": "pub fn answer() -> u32 { 42 }\n",
        "args.rsp": "--crate-name example --crate-type rlib --emit link,dep-info --out-dir target '@source.rs'\n",
    }, dirs=("target",))
    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    compile_fn = ctx.make_compiler(
        work, [rustc, "-Zshell-argfiles", "@shell:args.rsp"],
        ["target/libexample.rlib", "target/example.d"], env=rust_env, fixture="rust-shell-literal-at",
    )
    direct = compile_fn([])
    assert compile_fn([ctx.sccache])[2:] == direct[2:]
    ctx.accache_bypass(compile_fn, direct, "rust-shell-literal-at",
                       reason="literal @ argument", env=rust_env)
    print("PASS oracle rust-shell-literal-at passthrough", flush=True)
    return {"fixture": "rust-shell-literal-at", "revision": 0, "accache": "bypass",
            "artifacts": ["target/libexample.rlib", "target/example.d"]}


def check_rust_llvm_file_inputs(ctx, rustc):
    """Track LLVM section and function-attribute files omitted from dep-info."""
    results = []
    source = ('#[no_mangle] pub extern "C" fn answer(x: i32) -> i32 { if x > 100 { x * 3 } else { x + 2 } }\n'
              '#[no_mangle] pub extern "C" fn other(x: i32) -> i32 { if x < 0 { x * 5 } else { x - 7 } }\n')
    for fixture, llvm_option, input_name, revisions, opt_level, separated in [
        ("rust-llvm-list-joined", "--basic-block-sections=functions.txt",
         "functions.txt", ["!answer\n!!1\n", "!other\n!!1\n"], 0, False),
        ("rust-llvm-list-separated", "--basic-block-sections=functions.txt",
         "functions.txt", ["!answer\n!!1\n", "!other\n!!1\n"], 0, True),
        ("rust-llvm-list-value-separated", "--basic-block-sections functions.txt",
         "functions.txt", ["!answer\n!!1\n", "!other\n!!1\n"], 0, False),
        ("rust-llvm-attrs-joined", "--forceattrs-csv-path=attrs.csv",
         "attrs.csv", ["answer,noinline\n", "answer,optnone\n"], 2, False),
        ("rust-llvm-attrs-separated", "--forceattrs-csv-path=attrs.csv",
         "attrs.csv", ["answer,noinline\n", "answer,optnone\n"], 2, True),
        ("rust-llvm-attrs-value-separated", "--forceattrs-csv-path attrs.csv",
         "attrs.csv", ["answer,noinline\n", "answer,optnone\n"], 2, False),
    ]:
        work = ctx.make_work(fixture, {"source.rs": source}, dirs=("target",))
        codegen = ["-C", "llvm-args=" + llvm_option] if separated else ["-Cllvm-args=" + llvm_option]
        args = [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
                "--out-dir=target", f"-Copt-level={opt_level}", *codegen, "source.rs"]
        results.extend(ctx.run_revisions(
            fixture, work, args, ["target/libexample.rlib", "target/example.d"], revisions,
            lambda _r, c, w=work, n=input_name: (w / n).write_text(c),
            sccache_mode="optional_stale", change=input_name,
            check_direct=lambda _r, _v, d, _f, n=input_name: _assert(n.encode() not in d[3], n),
            pass_label="LLVM file invalidation",
        ))
    return results


def check_rust_llvm_report_passthrough(ctx, rustc):
    """Keep LLVM pass dumps live rather than replaying only the rlib."""
    work = ctx.make_work("rust-llvm-ir-dump", {
        "source.rs": '#[no_mangle] pub extern "C" fn answer(x: i32) -> i32 { if x > 0 { x * 3 } else { x + 7 } }\n',
    }, dirs=("target", "dumps"))
    args = [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
            "--out-dir=target", "-Copt-level=2",
            "-Cllvm-args=--print-after=instcombine --ir-dump-directory=dumps", "source.rs"]

    def compile_library(wrapper):
        for name in ["target/libexample.rlib", "target/example.d"]:
            (work / name).unlink(missing_ok=True)
        for p in (work / "dumps").iterdir():
            p.unlink()
        done = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env, capture_output=True, timeout=120)
        arts = {k: v for k, v in snapshot(work).items() if k != "source.rs"}
        return done.returncode, done.stdout, done.stderr, arts

    direct = compile_library([])
    dump_files = {n for n in direct[3] if n.startswith("dumps/")}
    assert direct[0] == 0 and len(dump_files) >= 5
    assert {"target/libexample.rlib", "target/example.d"} <= set(direct[3])

    oracle_snaps = []
    for _ in range(2):
        before = ctx.hits()
        oracle = compile_library([ctx.sccache])
        assert oracle[0] == 0 and oracle[3]["target/libexample.rlib"] == direct[3]["target/libexample.rlib"]
        oracle_snaps.append((oracle[3], ctx.hits() > before))

    ctx.accache_bypass(compile_library, direct, "rust-llvm-ir-dump", reason="invocation report")
    print("PASS oracle rust-llvm-ir-dump passthrough", flush=True)
    return {"fixture": "rust-llvm-ir-dump", "revision": 0,
            "oracle_hit": oracle_snaps[-1][1], "accache": "bypass",
            "oracle_missing_artifacts": sorted(dump_files - set(oracle_snaps[-1][0])),
            "artifacts": sorted(direct[3])}


def check_rust_llvm_unknown_passthrough(ctx, rustc):
    """Preserve a live LLVM pass report without an audited cache contract."""
    work = ctx.make_work("rust-llvm-unknown-report", {
        "source.rs": "pub fn answer(x: u32) -> u32 { x + 1 }\n",
    }, dirs=("target",))
    compile_fn = ctx.make_compiler(
        work, [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
               "--out-dir=target", "-Copt-level=2", "-Cllvm-args=--debug-pass=Structure", "source.rs"],
        ["target/libexample.rlib", "target/example.d"], fixture="rust-llvm-unknown-report",
    )
    direct = compile_fn([])
    assert b"Pass Arguments:" in direct[1]
    assert compile_fn([ctx.sccache])[2:] == direct[2:]
    before = ctx.hits()
    assert compile_fn([ctx.sccache])[2:] == direct[2:]
    oracle_hit = ctx.hits() > before
    ctx.accache_bypass(compile_fn, direct, "rust-llvm-unknown-report", reason="no audited cache contract")
    print("PASS oracle rust-llvm-unknown-report passthrough", flush=True)
    return {"fixture": "rust-llvm-unknown-report", "revision": 0, "oracle_hit": oracle_hit,
            "accache": "bypass", "artifacts": ["target/libexample.rlib", "target/example.d"]}


def check_rust_profile_and_sanitizer_inputs(ctx, rustc, clang):
    """Track Rust profile-use, sample-profile-use, and sanitizer ABI list inputs."""
    results = []
    work = ctx.make_work("rust-profile-use", {
        "source.rs": "pub fn branch(x: u32) -> u32 { if x > 100 { x * 3 } else { x + 1 } }\n"
                     'fn main() { println!("{}", branch(std::env::args().len() as u32)); }\n',
    }, dirs=("target",))
    profdata = str(Path(clang).with_name("llvm-profdata"))
    profiles = []
    for name, arguments in [("low", []), ("high", ["x"] * 150)]:
        raw_dir = work / name
        raw_dir.mkdir()
        subprocess.run([rustc, "source.rs", "--crate-name=example",
                        "-Cprofile-generate=" + str(raw_dir), "-o", "program"],
                       cwd=work, env=ctx.env, check=True, capture_output=True)
        subprocess.run([str(work / "program"), *arguments], cwd=work, env=ctx.env,
                       check=True, capture_output=True, timeout=120)
        raw_files = list(raw_dir.glob("*.profraw"))
        assert raw_files
        merged = work / (name + ".profdata")
        subprocess.run([profdata, "merge", "-o", str(merged), *map(str, raw_files)],
                       cwd=work, env=ctx.env, check=True, capture_output=True)
        profiles.append(merged.read_bytes())
    assert profiles[0] != profiles[1]
    results.extend(ctx.run_revisions(
        "rust-profile-use", work,
        [rustc, "source.rs", "--crate-name=example", "--crate-type=rlib",
         "--emit=link,dep-info", "--out-dir=target", "-Cprofile-use=profile.profdata"],
        ["target/libexample.rlib", "target/example.d"], profiles,
        lambda _r, data: (work / "profile.profdata").write_bytes(data),
        change="profile.profdata", expect_diff=False,
        artifacts=["target/example.d", "target/libexample.rlib"],
        pass_label="profile input invalidation",
    ))

    rust_env = ctx.env | {"RUSTC_BOOTSTRAP": "1"}
    for spelling, flag in [
        ("joined", ["-Zprofile-sample-use=sample.prof"]),
        ("separated", ["-Z", "profile-sample-use=sample.prof"]),
    ]:
        name = "rust-sample-profile-use-" + spelling
        work = ctx.make_work(name, {"library.rs": "pub fn answer() -> u32 { 42 }\n"}, dirs=("target",))
        args = [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
                "--out-dir=target", "library.rs", "-Cmetadata=" + name, *flag]
        results.extend(ctx.run_revisions(
            name, work, args, ["target/libexample.rlib", "target/example.d"], [100, 200],
            lambda _r, s, w=work: (w / "sample.prof").write_text(f"foo:{s}:0\n 1: {s}\n"),
            change="sample.prof", env=rust_env, expect_diff=False,
            result_extra=lambda _r: {"oracle_profile_input_tracked": True},
            artifacts=["target/example.d", "target/libexample.rlib"],
            pass_label="profile invalidation",
        ))

    work = ctx.make_work("rust-sanitizer-abilist", {
        "library.rs": '#[no_mangle] pub extern "C" fn answer(x: u32) -> u32 { x + 42 }\n',
    }, dirs=("target",))
    results.extend(ctx.run_revisions(
        "rust-sanitizer-abilist", work,
        [rustc, "--crate-name=example", "--crate-type=rlib", "--emit=link,dep-info",
         "--out-dir=target", "library.rs", "-Zsanitizer=dataflow",
         "-Zsanitizer-dataflow-abilist=abi.txt", "-Cunsafe-allow-abi-mismatch=sanitizer"],
        ["target/libexample.rlib", "target/example.d"], ["fun:answer=uninstrumented\n", ""],
        lambda _r, c: (work / "abi.txt").write_text(c),
        sccache_mode="stale", change="abi.txt", env=rust_env,
        check_direct=lambda _r, _v, d, _f: _assert(b"abi.txt" not in d[3], "rustc tracked ABI lists"),
        artifacts=["target/example.d", "target/libexample.rlib"],
        pass_label="sanitizer ABI-list invalidation",
    ))
    return results


def check_unpacked_split_debug(ctx, rustc, crate_type):
    """Restore every rustc .dwo file omitted by pinned sccache warm hits."""
    fixture = f"rust-{crate_type}-unpacked-split-debug"
    modules = "\n".join(f"mod m{i} {{ #[inline(never)] pub fn value() -> u32 {{ {i} }} }}" for i in range(16))
    terms = " + ".join(f"m{i}::value()" for i in range(16))
    work = ctx.make_work(fixture, {
        "library.rs": modules + '\npub fn answer() -> (&\'static str, u32) { '
                      f'(include_str!("value.txt"), {terms})' + ' }\n',
    }, dirs=("target",))
    target = work / "target"
    args = [rustc, "--crate-name=example", f"--crate-type={crate_type}",
            "--emit=link,dep-info", "--out-dir=target", "library.rs",
            "-Cdebuginfo=2", "-Csplit-debuginfo=unpacked", "-Cextra-filename=-oracle", "-Ccodegen-units=4"]

    def compile_library(wrapper):
        for path in target.iterdir():
            path.unlink()
        done = subprocess.run([*wrapper, *args], cwd=work, env=ctx.env, capture_output=True, timeout=120)
        assert done.returncode == 0, (wrapper, done.stderr)
        return done.stdout, done.stderr, {p.name: p.read_bytes() for p in target.iterdir()}

    results = []
    for revision, content in enumerate(["first", "second"]):
        (work / "value.txt").write_text(content)
        direct = compile_library([])
        dwo = {n for n in direct[2] if n.endswith(".dwo")}
        assert dwo and (crate_type != "rlib" or len(dwo) > 1)
        assert compile_library([ctx.sccache]) == direct
        before = ctx.hits()
        oracle_warm = compile_library([ctx.sccache])
        assert ctx.hits() > before and set(direct[2]) - set(oracle_warm[2]) == dwo
        assert all(oracle_warm[2][n] == direct[2][n] for n in oracle_warm[2])

        cold, warm = ctx.accache_miss_hit(compile_library, direct, fixture,
                                          revision=revision, change="value.txt")
        for ev in (cold, warm):
            assert all(any(Path(p).name == n for p in ev["artifacts"]) for n in dwo), ev
        results.append({"fixture": fixture, "revision": revision, "oracle_hit": True, "accache": "hit",
                        "oracle_missing_artifacts": sorted("target/" + n for n in dwo),
                        "artifacts": sorted("target/" + n for n in direct[2])})
    print("PASS oracle Rust", crate_type, "unpacked split debug restoration", flush=True)
    return results


def run_suite(root, accache, sccache, gcc, clang, rustc, raw_gcc):
    root = Path(root)
    # Keep socket names short even under long Nix build-directory names.
    env = os.environ | {
        "SCCACHE_DIR": str(root / "sccache"),
        "SCCACHE_SERVER_UDS": str(root / "server.sock"),
        "SCCACHE_IDLE_TIMEOUT": "0",
        "SCCACHE_ERROR_LOG": str(root / "server.log"),
        "LC_ALL": "C",
        "ACCACHE_DIR": str(root / "accache"),
        "ACCACHE_STATE_DIR": str(root / "state"),
    }
    manifest = json.loads(Path(env["ACCACHE_MANIFEST"]).read_text())
    manifest["read_roots"] = ["."]
    manifest_path = root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    env["ACCACHE_MANIFEST"] = str(manifest_path)
    for key in manifest.get("remove_environment", []):
        env.pop(key, None)
    env.pop("RUSTC_WRAPPER", None)
    env.pop("ACCACHE_VERBOSE", None)
    env.pop("ACCACHE_DISABLE", None)

    def stats():
        result = subprocess.run([sccache, "--show-stats", "--stats-format", "json"],
                                env=env, check=True, capture_output=True)
        return json.loads(result.stdout)["stats"]

    def hits():
        return sum(stats()["cache_hits"]["counts"].values())

    results = []
    subprocess.run([sccache, "--start-server"], env=env | {"SCCACHE_LOG": "debug"}, check=True, capture_output=True)
    accache_commands = set()
    original_popen = subprocess.Popen

    def record_popen(*args, **kwargs):
        command = args[0] if args else kwargs.get("args")
        if (isinstance(command, (list, tuple)) and len(command) > 2
                and str(command[0]) == accache
                and Path(str(command[1])).name in {"gcc", "g++", "clang", "clang++", "rustc"}):
            accache_commands.add(tuple(map(str, command[1:])))
        return original_popen(*args, **kwargs)

    subprocess.Popen = record_popen
    try:
        for fixture in fixtures(gcc, clang, rustc):
            work = root / fixture.name
            work.mkdir()
            (work / "target").mkdir()
            for name, contents in fixture.sources.items():
                (work / name).parent.mkdir(parents=True, exist_ok=True)
                (work / name).write_text(contents)
            if fixture.precompile:
                subprocess.run([fixture.compiler, *fixture.precompile], cwd=work,
                               env=env, check=True, capture_output=True)
            sources = set(snapshot(work))

            def nondeterministic(path):
                return any(fnmatch.fnmatchcase(path, pattern)
                           for pattern in fixture.nondeterministic_outputs)

            def clean():
                for path in work.rglob("*"):
                    if path.is_file() and str(path.relative_to(work)) not in sources:
                        path.unlink()

            def invoke(wrapper):
                clean()
                before = snapshot(work)
                completed = subprocess.run([*wrapper, fixture.compiler, *fixture.arguments],
                                           cwd=work, env=env, input=fixture.stdin,
                                           capture_output=True, timeout=120)
                expected_exit = fixture.direct_exit_code if not wrapper and fixture.direct_exit_code is not None else fixture.exit_code
                assert completed.returncode == expected_exit, (
                    fixture.name, wrapper, completed.returncode, completed.stderr.decode(errors="replace"))
                after = snapshot(work)
                assert all(after.get(path) == value for path, value in before.items()), (
                    fixture.name, "compiler changed an input")
                artifacts = {path: value for path, value in after.items() if path not in sources}
                return completed.returncode, completed.stdout, completed.stderr, artifacts

            def compare(expected, actual, label):
                # Pinned sccache omits the implicit depfile from its stored
                # output list. Check that exact known defect, without relaxing
                # accache's comparison or hiding any other artifact difference.
                if (fixture.name in {"gcc-default-depfile", "clang-default-depfile"}
                        and label == "sccache warm vs direct"):
                    expected = (*expected[:3], {key: value for key, value in expected[3].items()
                                               if key != "source.d"})
                    assert "source.d" not in actual[3], "oracle defect changed; remove this exception"
                missing_oracle_side_files = {
                    "gcc-aux-info": {"source.aux"},
                    "gcc-aux-info-joined": {"source.aux"},
                    "gcc-explicit-tree-dump": {"report.txt"},
                    "gcc-go-spec": {"spec.go"},
                    "gcc-optimization-record": {"source.c.opt-record.json.gz"},
                    "gcc-final-insns-default": {"source.c.gkd"},
                    "gcc-final-insns-dot": {"source.c.gkd"},
                    "gcc-final-insns-explicit": {"final.gkd"},
                    "gcc-opt-report": {"report.txt"},
                    "gcc-sarif-report": {"source.c.sarif"},
                    "gcc-sarif-nested-output": {"objects/source.c.c.sarif"},
                    "gcc-add-sarif-output": {"added.sarif"},
                    "gcc-add-default-sarif": {"source.c.sarif"},
                    "gcc-set-sarif-output": {"set.sarif"},
                    "gcc-sarif-output-parameters": {"parameters.sarif"},
                    "gcc-multiple-sarif-outputs": {"added.sarif", "set.sarif"},
                    "gcc-sarif-then-text": {"source.c.sarif"},
                    "gcc-html-output": {"source.c.html"},
                    "gcc-html-output-options": {"report.html"},
                    "gcc-html-cfgs": {"cfgs.html"},
                    "gcc-html-state-diagrams": {"state.html"},
                    "gcc-html-graph-details": {"details.html"},
                    "clang-serialized-diagnostics": {"source.dia"},
                    "clang-frontend-optimization-record-passes": {"source.opt.yaml"},
                    "gcc-wa-depfile": {"asm.d"},
                    "gcc-wa-mixed-depfile": {"asm.d"},
                    "gcc-xassembler-depfile": {"asm.d"},
                    "gcc-wa-listing": {"listing.lst"},
                    "gcc-xassembler-listing": {"listing.lst"},
                    "gcc-wa-listing-and-depfile": {"asm.d", "listing.lst"},
                    "clang-external-assembler-depfile": {"asm.d"},
                    "clang-external-assembler-listing": {"listing.lst"},
                }
                if (side_files := missing_oracle_side_files.get(fixture.name)) and label == "sccache warm vs direct":
                    # These accepted flags produce files that pinned sccache
                    # omits from its action result. Accache must restore them.
                    assert side_files.issubset(expected[3])
                    expected = (*expected[:3], {key: value for key, value in expected[3].items()
                                               if key not in side_files})
                    assert side_files.isdisjoint(actual[3]), (
                        "oracle defect changed; remove this exception")
                if fixture.name == "gcc-sarif-nested-output" and label.startswith("sccache "):
                    # The pinned oracle's preprocessing probe writes a SARIF
                    # report in the cwd rather than the requested object dir.
                    assert "objects/source.c.c.sarif" not in actual[3]
                    if label == "sccache cold vs direct":
                        assert "source.c.sarif" in actual[3]
                        expected = (*expected[:3], {key: value for key, value in expected[3].items()
                                                   if key != "objects/source.c.c.sarif"})
                    actual = (*actual[:3], {key: value for key, value in actual[3].items()
                                           if key != "source.c.sarif"})
                if fixture.name in {"gcc-tree-dump", "gcc-multiple-dumps",
                                    "gcc-tree-all-dumps", "gcc-statistics-dump",
                                    "gcc-debug-dumps", "gcc-joined-debug-dumps",
                                    "gcc-analyzer-text", "gcc-analyzer-exploded-graph",
                                    "gcc-analyzer-exploded-nodes-2",
                                    "gcc-analyzer-exploded-nodes-3",
                                    "gcc-analyzer-exploded-paths",
                                    "gcc-analyzer-feasibility",
                                    "gcc-analyzer-infinite-loop",
                                    "gcc-analyzer-state-purge", "gcc-analyzer-supergraph",
                                    "gcc-analyzer-json", "gcc-debug-dump",
                                    "gcc-earlydebug-dump"} and label == "sccache warm vs direct":
                    dump_files = {path for path in expected[3]
                                  if path.startswith("source.c.")}
                    expected_count = {"gcc-tree-dump": 1, "gcc-multiple-dumps": 2,
                                      "gcc-statistics-dump": 1,
                                      "gcc-analyzer-text": 1,
                                      "gcc-analyzer-exploded-graph": 1,
                                      "gcc-analyzer-exploded-nodes-2": 1,
                                      "gcc-analyzer-exploded-paths": 1,
                                      "gcc-analyzer-feasibility": 3,
                                      "gcc-analyzer-infinite-loop": 1,
                                      "gcc-analyzer-state-purge": 1,
                                      "gcc-analyzer-json": 1,
                                      "gcc-debug-dump": 1,
                                      "gcc-earlydebug-dump": 1}
                    if fixture.name in {"gcc-tree-all-dumps", "gcc-debug-dumps",
                                        "gcc-joined-debug-dumps", "gcc-analyzer-supergraph",
                                        "gcc-analyzer-exploded-nodes-3"}:
                        minimum = (100 if fixture.name == "gcc-tree-all-dumps" else
                                   5 if fixture.name.startswith("gcc-analyzer-") else 60)
                        assert len(dump_files) >= minimum, ("unexpected GCC dump files", expected[3])
                    else:
                        assert len(dump_files) == expected_count[fixture.name], (
                            "unexpected GCC dump files", expected[3])
                    expected = (*expected[:3], {key: value for key, value in expected[3].items()
                                               if key not in dump_files})
                    assert dump_files.isdisjoint(actual[3]), (
                        "oracle defect changed; remove this exception")
                if (fixture.name in {"rust-staticlib-metadata-only", "rust-staticlib-all-outputs"}
                        and label == "sccache warm vs direct"):
                    # Pinned sccache loses rustc's empty metadata file for a
                    # staticlib-only crate. Keep the direct/accache comparison
                    # strict and fail if the oracle changes its behavior.
                    assert expected[3]["target/libexample.rmeta"] == (b"", False)
                    expected = (*expected[:3], {key: value for key, value in expected[3].items()
                                               if key != "target/libexample.rmeta"})
                    assert "target/libexample.rmeta" not in actual[3], (
                        "oracle defect changed; remove this exception")
                for field, left, right in zip(["exit", "stdout", "stderr", "artifacts"], expected, actual):
                    if (fixture.name in {"clang-frontend-unsupported-gcc-toolchain",
                                         "clang-frontend-unsupported-winsysroot"}
                            and field == "stderr" and label.startswith("sccache ")):
                        # The pinned parser consumes the path after either
                        # rejected option and loses the unused-input warning.
                        error = (b"clang: error: unknown argument: '-gcc-toolchain'\n"
                                 if fixture.name.endswith("gcc-toolchain") else
                                 b"clang: error: no such file or directory: '/winsysroot'\n")
                        warning = (b"clang: warning: .: 'linker' input unused "
                                   b"[-Wunused-command-line-argument]\n")
                        assert left == error + warning
                        assert right == error
                        continue
                    if (fixture.name == "gcc-dump-internal-locations"
                            and field == "stderr" and label.startswith("sccache ")):
                        # sccache compiles preprocessed source, whose stripped
                        # macro whitespace changes this location-map dump.
                        # Accache must still match direct GCC byte for byte.
                        assert b"ORDINARY MAP" in left and b"ORDINARY MAP" in right
                        continue
                    if field == "artifacts" and fixture.nondeterministic_outputs:
                        # GCC PCH embeds process-specific state even when direct
                        # compilations receive identical argv and inputs.
                        left = {path: (b"", mode) if nondeterministic(path)
                                else (data, mode) for path, (data, mode) in left.items()}
                        right = {path: (b"", mode) if nondeterministic(path)
                                 else (data, mode) for path, (data, mode) in right.items()}
                    assert left == right, (fixture.name, label, field,
                                           {path: (hashlib.sha256(data).hexdigest(), executable)
                                            for path, (data, executable) in left.items()} if isinstance(left, dict) else left,
                                           {path: (hashlib.sha256(data).hexdigest(), executable)
                                            for path, (data, executable) in right.items()} if isinstance(right, dict) else right)

            for revision in range(2 if fixture.changes else 1):
                if revision:
                    for name, contents in fixture.changes.items():
                        (work / name).write_text(contents)
                direct = invoke([])
                if fixture.name == "gcc-opt-report":
                    assert direct[3]["report.txt"][0], "GCC optimization report is empty"
                if fixture.name == "gcc-go-spec":
                    assert direct[3]["spec.go"][0], "GCC Go specification is empty"
                if fixture.name == "gcc-optimization-record":
                    assert direct[3]["source.c.opt-record.json.gz"][0], (
                        "GCC optimization record is empty")
                if fixture.name.startswith("gcc-final-insns-"):
                    report = ("final.gkd" if fixture.name.endswith("explicit") else
                              "source.c.gkd")
                    assert direct[3][report][0], "GCC final instruction dump is empty"
                if fixture.name.startswith("gcc-html-") and fixture.name not in {
                        "gcc-html-output", "gcc-html-output-options"}:
                    report = {"gcc-html-cfgs": "cfgs.html",
                              "gcc-html-state-diagrams": "state.html",
                              "gcc-html-graph-details": "details.html"}[fixture.name]
                    assert b"<svg" in direct[3][report][0], (
                        fixture.name, "AOS Graphviz did not render embedded SVG")
                before_cold_hits = hits() if fixture.oracle_input_invalidation and revision else None
                oracle_cold = invoke([sccache])
                if before_cold_hits is not None:
                    assert hits() == before_cold_hits, (
                        fixture.name, "sccache ignored a changed file input")
                if fixture.direct_exit_code is None:
                    compare(direct, oracle_cold, "sccache cold vs direct")
                    baseline = direct
                else:
                    # The pinned frontend expands a nested @file that rustc
                    # itself leaves literal. Its successful result is the
                    # reference for this sccache-specific extension.
                    assert not direct[3], (fixture.name, "direct rustc wrote outputs")
                    baseline = oracle_cold
                before_hits = hits()
                oracle_warm = invoke([sccache])
                compare(baseline, oracle_warm, "sccache warm vs direct" if baseline is direct else "sccache warm vs cold")
                if fixture.cacheable:
                    for path in oracle_warm[3]:
                        if nondeterministic(path):
                            assert oracle_warm[3][path] == oracle_cold[3][path], (
                                fixture.name, "sccache did not replay the cold artifact")
                oracle_hit = hits() > before_hits
                if fixture.oracle_bypass:
                    assert not oracle_hit, (fixture.name, "pinned sccache cached a bypass mode")
                if fixture.name in {"gcc-tree-dump", "gcc-multiple-dumps",
                                    "gcc-tree-all-dumps", "gcc-statistics-dump",
                                    "gcc-debug-dumps", "gcc-joined-debug-dumps",
                                    "gcc-analyzer-text", "gcc-analyzer-exploded-graph",
                                    "gcc-analyzer-exploded-nodes-2",
                                    "gcc-analyzer-exploded-nodes-3",
                                    "gcc-analyzer-exploded-paths",
                                    "gcc-analyzer-feasibility",
                                    "gcc-analyzer-infinite-loop",
                                    "gcc-analyzer-state-purge", "gcc-analyzer-supergraph",
                                    "gcc-analyzer-json", "gcc-debug-dump",
                                    "gcc-earlydebug-dump",
                                    "gcc-go-spec",
                                    "gcc-optimization-record",
                                    "gcc-final-insns-default", "gcc-final-insns-dot",
                                    "gcc-final-insns-explicit",
                                    "gcc-explicit-tree-dump",
                                    "gcc-opt-report", "gcc-sarif-report",
                                    "gcc-sarif-nested-output", "gcc-add-sarif-output",
                                    "gcc-add-default-sarif", "gcc-set-sarif-output",
                                    "gcc-sarif-output-parameters", "gcc-multiple-sarif-outputs",
                                    "gcc-sarif-then-text", "gcc-html-output",
                                    "gcc-html-output-options", "gcc-html-cfgs",
                                    "gcc-html-state-diagrams", "gcc-html-graph-details"}:
                    assert oracle_hit, (fixture.name, "sccache report omission was not a hit")

                accache_cold = invoke([accache])
                compare(baseline, accache_cold, "accache cold vs baseline")
                cold_event = json.loads(subprocess.check_output([accache, "explain"], env=env))
                if fixture.oracle_input_invalidation and revision:
                    assert any("extra.txt" in change for change in cold_event["changes"]), (
                        fixture.name, "accache did not explain the input edit", cold_event)
                if fixture.name == "rust-nested-response" and revision:
                    assert any("inner.rsp" in change for change in cold_event["changes"]), (
                        fixture.name, "inner response edit was not tracked", cold_event)
                accache_warm = invoke([accache])
                compare(baseline, accache_warm, "accache warm vs baseline")
                if fixture.cacheable:
                    for path in accache_warm[3]:
                        if nondeterministic(path):
                            assert accache_warm[3][path] == accache_cold[3][path], (
                                fixture.name, "accache did not replay the cold artifact")
                warm_event = json.loads(subprocess.check_output([accache, "explain"], env=env))
                if fixture.cacheable:
                    assert cold_event["outcome"] == "miss", (fixture.name, cold_event)
                    assert warm_event["outcome"] == "hit", (fixture.name, warm_event)
                    # An oracle that never caches is not a useful hit comparator.
                    assert oracle_hit, (fixture.name, "sccache did not hit", stats())
                else:
                    assert warm_event["outcome"] != "hit", (fixture.name, warm_event)
                    if fixture.name.startswith(("rust-bin-", "rust-other-crate-")):
                        assert not oracle_hit, (fixture.name, "pinned sccache cached this crate")
                        assert (warm_event["outcome"] == "bypass"
                                and "crate-type" in warm_event["reason"]), (
                            fixture.name, warm_event)
                    if fixture.name.startswith("rust-named-"):
                        # The pinned parser checks for a literal link or
                        # metadata emission before rejecting named emit kinds.
                        reason = ("not a cacheable compilation" if fixture.name == "rust-named-link"
                                  else "unsupported --emit")
                        assert (warm_event["outcome"] == "bypass"
                                and reason in warm_event["reason"]), (
                            fixture.name, warm_event)
                results.append({"fixture": fixture.name, "revision": revision,
                                "oracle_hit": oracle_hit, "accache": warm_event["outcome"],
                                "oracle_missing_artifacts": sorted(set(baseline[3]) - set(oracle_warm[3])),
                                "artifacts": sorted(baseline[3])})
            print("PASS oracle", fixture.name, flush=True)


        ctx = OracleRunner(root, env, accache, sccache, hits)
        results.extend(check_clang_hip_default_cuid(ctx, clang))
        results.extend(check_clang_driver_dependency_file(ctx, clang))
        results.extend(check_clang_separated_linker_option(ctx, clang))
        results.extend(check_clang_cc1_dependency_file(ctx, clang))
        results.extend(check_assembler_general_listing_passthrough(ctx, gcc))
        results.extend(check_rust_diagnostic_passthrough(ctx, rustc))
        results.extend(check_rust_staged_compilation_passthrough(ctx, rustc))
        results.extend(check_rust_no_codegen(ctx, rustc))
        results.extend(check_custom_dump_passthrough(ctx, gcc))
        results.extend(check_ada_specs(ctx, gcc))
        results.extend(check_gcc_joined_depfile(ctx, gcc))
        results.extend(check_c_timing_passthrough(ctx, gcc, clang))
        results.extend(check_clang_auxiliary_file_passthrough(ctx, clang))
        results.append(check_gcc_analyzer_stderr_passthrough(ctx, gcc))
        results.append(check_saved_temporaries(ctx, rustc))
        results.append(check_assembler_include_invalidation(ctx, gcc))
        results.extend(check_gcc_nested_specs(ctx, gcc))
        for fixture, option, directory, separated, compiler_path, exec_prefix in [
            ("gcc-file-prefix-assembler", "-B", False, False, False, False),
            ("gcc-long-prefix-assembler", "--prefix=", False, False, False, False),
            ("gcc-directory-prefix-assembler", "-B", True, False, False, False),
            ("gcc-separated-directory-prefix-assembler", "-B", True, True, False, False),
            ("gcc-compiler-path-assembler", "", False, False, True, False),
            ("gcc-exec-prefix-assembler", "", False, False, False, True),
        ]:
            results.extend(check_gcc_compiler_prefix(
                ctx, raw_gcc, fixture, option, directory, separated, compiler_path, exec_prefix))
        results.extend(check_gcc_search_precedence(ctx, raw_gcc, "gcc-compiler-path-precedence", "compiler-path"))
        results.extend(check_gcc_search_precedence(ctx, raw_gcc, "gcc-file-prefix-precedence", "file-prefix"))
        results.extend(check_gcc_subprogram_wrapper(ctx, raw_gcc))
        results.extend(check_gcc_compiler_prefix(
            ctx, raw_gcc, "gcc-exec-prefix-target-bin-assembler", "",
            exec_prefix=True, exec_prefix_target_bin=True))
        results.extend(check_gcc_profile_note_outputs(ctx, gcc))
        results.extend(check_gcc_auto_profile_inputs(ctx, gcc))
        results.extend(check_gcc_branch_profile_inputs(ctx, gcc))
        results.extend(check_field_named_include(ctx, gcc, clang))
        results.append(check_absolute_inline_assembler_input(ctx, gcc))
        results.extend(check_inline_assembler_inputs(ctx, gcc, clang))
        results.extend(check_clang_vfs_overlays(ctx, clang))
        results.extend(check_clang_profile_use(ctx, clang))
        results.extend(check_clang_memory_profile_use(ctx, clang))
        results.extend(check_clang_file_list_invalidations(ctx, clang))
        results.extend(check_clang_multilib_config(ctx, clang))
        results.extend(check_clang_profile_remapping(ctx, clang))
        results.extend(check_clang_pass_plugin(ctx, clang))
        results.extend(check_clang_frontend_plugin(ctx, clang))
        for named in [True, False]:
            results.extend(check_clang_module_file(ctx, clang, named))
        results.extend(check_clang_module_map_input(ctx, clang))
        results.extend(check_c_unhashed_pipe(ctx, gcc, clang))
        results.append(check_clang_unsupported_parallel_jobs(ctx, clang))
        results.extend(check_clang_llvm_file_inputs(ctx, clang))
        results.extend(check_clang_llvm_xclang_mixed_passthrough(ctx, clang))
        results.extend(check_llvm_manifest_contracts(ctx, clang, rustc))
        results.extend(check_llvm_scalar_tuning(ctx, clang, rustc))
        results.extend(check_clang_llvm_extra_inputs(ctx, clang))
        results.extend(check_clang_llvm_report_passthrough(ctx, clang))
        results.extend(check_rust_native_archives(ctx, gcc, rustc))
        results.extend(check_rust_extern_inputs(ctx, rustc))
        results.extend(check_rust_proc_macro_probe_environment(ctx, rustc))
        results.extend(check_rust_target_json(ctx, rustc))
        results.extend(check_rust_llvm_plugin(ctx, rustc, clang))
        results.extend(check_rust_codegen_backend(ctx, rustc))
        results.extend(check_rust_replayable_reports(ctx, rustc))
        results.extend(check_rust_shell_argfiles(ctx, rustc))
        results.append(check_rust_shell_literal_at_passthrough(ctx, rustc))
        results.extend(check_rust_llvm_file_inputs(ctx, rustc))
        results.append(check_rust_llvm_report_passthrough(ctx, rustc))
        results.append(check_rust_llvm_unknown_passthrough(ctx, rustc))
        results.extend(check_rust_profile_and_sanitizer_inputs(ctx, rustc, clang))
        for crate_type in ["rlib", "staticlib"]:
            results.extend(check_unpacked_split_debug(ctx, rustc, crate_type))

        report = json.dumps({"fixtures": results,
                             "accache_commands": [list(command) for command in sorted(accache_commands)],
                             "sccache_stats": stats()}, sort_keys=True)
        if destination := os.environ.get("ACCACHE_ORACLE_REPORT"):
            Path(destination).write_text(report + "\n")
        print(f"PASS oracle {len({item['fixture'] for item in results})} fixture families, "
              f"{len(results)} revisions, {len(accache_commands)} compiler commands", flush=True)
    finally:
        subprocess.Popen = original_popen
        subprocess.run([sccache, "--stop-server"], env=env, capture_output=True, timeout=30)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ao-") as directory:
        run_suite(directory, *sys.argv[1:])
