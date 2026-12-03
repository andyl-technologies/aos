##! Exposes source-built Clang, llvm-strip, kernel headers, and libbpf headers for Bazel eBPF builds.
{
  pkgs,
  lib,
}: {
  llvm ? pkgs.buildPackages.llvm,
  linuxHeaders ? pkgs.linux-headers,
  libbpf ? pkgs.libbpf,
  bash ? pkgs.buildPackages.bash,
}:
pkgs.mkDerivation {
  pname = "aos-bazel-bpf-tools";
  version = "1";
  src = null;
  sharedBuildCache = false;
  buildDeps = [pkgs.jq];
  outputChecks.out = {};
  exportReferencesGraph.tools = [llvm linuxHeaders libbpf bash];
  dontStrip = true;
  dontPatchELF = true;
  dontNukeRefs = true;
  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out/bin" "$out/include"
        ln -s ${linuxHeaders}/include "$out/include/linux-headers"
        ln -s ${libbpf}/include "$out/include/libbpf"

        cat > "$out/bin/compile-bpf" <<'SCRIPT'
        #!${bash}/bin/bash
        set -euo pipefail
        arch="$1"
        src="$2"
        out="$3"
        shift 3

        ${llvm}/bin/clang -target bpf -O2 -g \
          -D__TARGET_ARCH_"$arch" \
          -I${linuxHeaders}/include \
          -I${libbpf}/include \
          -Wall -Wextra -Werror -Wno-unused-parameter \
          "$@" \
          -c "$src" \
          -o "$out"

        # Strip DWARF paths that embed store paths while retaining .BTF for CO-RE.
        ${llvm}/bin/llvm-strip -g "$out"
        SCRIPT
        chmod +x "$out/bin/compile-bpf"

        jq -cS '{schema: 1, closure: [.tools[] | {path, narHash}] | sort_by(.path)}' \
          "$NIX_ATTRS_JSON_FILE" > "$out/closure.json"

        cat > "$out/BUILD.bazel" <<'BUILD'
        load("@rules_cc//cc:defs.bzl", "cc_library")

        package(default_visibility = ["//visibility:public"])

        exports_files([
            "bin/compile-bpf",
            "closure.json",
        ])

        filegroup(
            name = "bpf_headers",
            srcs = ["closure.json"] + glob([
                "include/linux-headers/**",
                "include/libbpf/**",
            ]),
        )

        cc_library(
            name = "linux_headers",
            hdrs = glob(["include/linux-headers/**"]),
            includes = ["include/linux-headers"],
            additional_linker_inputs = ["closure.json"],
            tags = ["aos-license:apache-host"],
        )
        BUILD
        touch "$out/REPO.bazel"
      '';
    }
  ];
}
