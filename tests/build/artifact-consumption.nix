##! Exercises realized ELF artifact-consumption evidence and its fail-closed checks.
{
  pkgs,
  lib,
}: let
  buildPkgs = pkgs.buildPackages or pkgs;
  platform = pkgs.stdenv.hostPlatform;
  architecture = platform.constraints.cpu;
  loader = "${pkgs.stdenv.glibc}/lib/${platform.dynamicLinker}";
  rawLinker = "${pkgs.stdenv.binutils}/bin/ld";
  soname = "libaos-contract.so.1";
  symbolVersion = "AOS_CONTRACT_1";

  # Keep the dynamic symbol table larger than a typical pipe buffer. This
  # catches partial readelf pipelines that spuriously fail under pipefail.
  generatedSymbols = builtins.concatStringsSep "\n" (
    builtins.genList
    (index: "int aos_contract_symbol_${builtins.toString index}(void) { return ${builtins.toString index}; }")
    2048
  );
  providerSource = builtins.toFile "artifact-consumption-provider.c" ''
    int aos_contract_value(void) { return 7; }
    ${generatedSymbols}
  '';
  consumerSource = ./fixtures/artifact-consumption-consumer.c;
  emptyConsumerSource = ./fixtures/artifact-consumption-empty-consumer.c;
  versionScript = builtins.toFile "artifact-consumption.map" ''
    ${symbolVersion} {
      global: aos_contract_*;
      local: *;
    };
  '';
  pathProviderSource = ./fixtures/artifact-consumption-path-provider.c;
  pathConsumerSource = ./fixtures/artifact-consumption-path-consumer.c;
  falsePluginConsumerSource = ./fixtures/artifact-consumption-false-plugin-consumer.c;
  buildToolSource = ./fixtures/artifact-consumption-build-tool.c;
  buildInput = builtins.toFile "artifact-consumption-build-input" "build-tool-ok\n";

  pluginProvider = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-plugin-provider";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/lib"
          gcc -shared -fPIC ${pathProviderSource} -o "$out/lib/plugin.so"
        '';
      }
    ];
  };

  helperProvider = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-helper-provider";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          cat > "$out/bin/helper" <<'EOF'
          #!${pkgs.bash}/bin/bash
          printf 'helper-ok\n'
          EOF
          chmod +x "$out/bin/helper"
        '';
      }
    ];
  };

  dataProvider = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-data-provider";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/share"
          printf 'data-ok\n' > "$out/share/input"
        '';
      }
    ];
  };

  pathConsumer = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-path-consumer";
    version = "1";
    src = null;
    runtimeDeps = [pluginProvider helperProvider dataProvider];
    dontNukeRefs = true;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          gcc \
            -DAOS_PLUGIN_PROVIDER_PATH=\"${pluginProvider}/lib/plugin.so\" \
            -DAOS_HELPER_PROVIDER_PATH=\"${helperProvider}/bin/helper\" \
            -DAOS_DATA_PROVIDER_PATH=\"${dataProvider}/share/input\" \
            ${pathConsumerSource} -ldl -o "$out/bin/consumer"
        '';
      }
    ];
  };

  falsePluginConsumer = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-false-plugin-consumer";
    version = "1";
    src = null;
    runtimeDeps = [pluginProvider dataProvider];
    dontNukeRefs = true;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          gcc ${falsePluginConsumerSource} -o "$out/bin/consumer"
        '';
      }
    ];
  };

  buildToolProvider = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-build-tool";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          gcc ${buildToolSource} -o "$out/bin/tool"
        '';
      }
    ];
  };

  buildToolConsumer = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-build-tool-consumer";
    version = "1";
    src = null;
    buildDeps = [buildToolProvider];
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/share"
          ${buildToolProvider}/bin/tool ${buildInput} > "$out/share/output"
        '';
      }
    ];
  };

  provider = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-provider";
    version = "1";
    src = null;
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "install";
        script = ''
          set -eu
          mkdir -p "$out/lib"
          gcc -fPIC -ffreestanding -fno-stack-protector -c \
            ${providerSource} -o provider.o
          ${rawLinker} -shared -z noexecstack -z relro -z now \
            -soname ${soname} --version-script ${versionScript} \
            -o "$out/lib/${soname}" provider.o
          ln -s ${soname} "$out/lib/libaos-contract.so"
        '';
      }
    ];
  };

  mkConsumer = {
    name,
    source ? consumerSource,
    searchPath,
    linkProvider ? true,
    runtimeDeps ? [],
  }:
    pkgs.mkDerivation {
      pname = "aos-artifact-consumption-${name}";
      version = "1";
      src = null;
      inherit runtimeDeps;
      dontStrip = true;
      dontNukeRefs = true;
      dontPatchELF = true;

      phases = [
        {
          name = "install";
          script = ''
            set -eu
            mkdir -p "$out/bin"
            gcc -ffreestanding -fno-pie -fno-stack-protector -c \
              ${source} -o consumer.o
            ${rawLinker} -z noexecstack -z relro -z now \
              --dynamic-linker ${loader} --enable-new-dtags \
              -rpath ${lib.escapeShellArg (builtins.concatStringsSep ":" searchPath)} \
              -e _start -o "$out/bin/consumer" consumer.o \
              ${lib.optionalString linkProvider "-L${provider}/lib -laos-contract"}
          '';
        }
      ];
    };

  consumer = mkConsumer {
    name = "consumer";
    searchPath = ["${provider}/lib"];
    runtimeDeps = [provider];
  };

  positive = lib.mkArtifactConsumptionAudit {
    inherit pkgs consumer provider loader;
    name = "fixture-linkage";
    consumerPath = "/bin/consumer";
    providerPath = "/lib/${soname}";
    targetPlatform = {
      system = platform.constraints.os;
      inherit architecture;
    };
    inherit soname;
    needed = [soname];
    searchPath = ["${provider}/lib"];
    searchPathKind = "runpath";
    symbols = [
      {
        name = "aos_contract_value";
        version = symbolVersion;
      }
    ];
    inspector = buildPkgs.aos;
  };

  mkObservedPathAudit = {
    name,
    mechanism,
    consumer,
    consumerPath,
    provider,
    providerPath,
    arguments,
    expectedOutput,
  }:
    lib.mkArtifactConsumptionAudit {
      inherit pkgs name mechanism consumer consumerPath provider providerPath arguments;
      targetPlatform = {
        system = platform.constraints.os;
        inherit architecture;
      };
      expectedOutputSha256 = "sha256:${builtins.hashString "sha256" expectedOutput}";
      inspector = buildPkgs.aos;
    };

  pluginLoad = mkObservedPathAudit {
    name = "fixture-plugin-load";
    mechanism = "runtime-plugin-load";
    consumer = pathConsumer;
    consumerPath = "/bin/consumer";
    provider = pluginProvider;
    providerPath = "/lib/plugin.so";
    arguments = ["plugin" "${pluginProvider}/lib/plugin.so"];
    expectedOutput = "plugin-ok\n";
  };

  helperExecution = mkObservedPathAudit {
    name = "fixture-helper-execution";
    mechanism = "helper-execution";
    consumer = pathConsumer;
    consumerPath = "/bin/consumer";
    provider = helperProvider;
    providerPath = "/bin/helper";
    arguments = ["helper" "${helperProvider}/bin/helper"];
    expectedOutput = "helper-ok\n";
  };

  immutableData = mkObservedPathAudit {
    name = "fixture-immutable-data";
    mechanism = "immutable-data-input";
    consumer = pathConsumer;
    consumerPath = "/bin/consumer";
    provider = dataProvider;
    providerPath = "/share/input";
    arguments = ["data" "${dataProvider}/share/input"];
    expectedOutput = "data-ok\n";
  };

  buildToolExecution = mkObservedPathAudit {
    name = "fixture-build-tool-execution";
    mechanism = "build-tool-execution";
    consumer = buildToolConsumer;
    consumerPath = "/share/output";
    provider = buildToolProvider;
    providerPath = "/bin/tool";
    arguments = ["${buildInput}"];
    expectedOutput = "BUILD-TOOL-OK\n";
  };

  wrongMachine = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-wrong-machine";
    version = "1";
    src = null;
    runtimeDeps = [provider];
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "install";
        script = ''
          set -eu
          mkdir -p "$out/lib"
          cp ${provider}/lib/${soname} "$out/lib/${soname}"
          chmod u+w "$out/lib/${soname}"
          printf '${
            if platform.isx86_64
            then "\\267\\000"
            else "\\076\\000"
          }' | dd of="$out/lib/${soname}" bs=1 seek=18 conv=notrunc status=none
        '';
      }
    ];
  };

  shadowProvider = pkgs.mkDerivation {
    pname = "aos-artifact-consumption-shadow-provider";
    version = "1";
    src = null;
    runtimeDeps = [provider];
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "install";
        script = ''
          set -eu
          mkdir -p "$out/lib"
          cp ${provider}/lib/${soname} "$out/lib/${soname}"
        '';
      }
    ];
  };

  shadowConsumer = mkConsumer {
    name = "shadow-consumer";
    searchPath = ["${shadowProvider}/lib" "${provider}/lib"];
    runtimeDeps = [shadowProvider provider];
  };

  missingNeededConsumer = mkConsumer {
    name = "missing-needed-consumer";
    source = emptyConsumerSource;
    searchPath = ["${provider}/lib"];
    linkProvider = false;
    runtimeDeps = [provider];
  };

  negative = buildPkgs.mkDerivation {
    pname = "aos-artifact-consumption-negative-checks";
    version = "1";
    src = null;
    buildDeps = [buildPkgs.bash buildPkgs.binutils buildPkgs.coreutils buildPkgs.grep buildPkgs.jq buildPkgs.sed buildPkgs.strace];
    runtimeDeps = [consumer provider wrongMachine shadowConsumer shadowProvider missingNeededConsumer falsePluginConsumer pluginProvider];
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "check";
        script =
          ''
            BASH_BIN="${buildPkgs.bash}/bin/bash"
            ELF_CHECK_SCRIPT="${../../lib/build/artifact-consumption-elf-check.sh}"
            PATH_CHECK_SCRIPT="${../../lib/build/artifact-consumption-path-check.sh}"
            LOADER=${lib.escapeShellArg loader}
            ARCHITECTURE=${lib.escapeShellArg architecture}
            SONAME=${lib.escapeShellArg soname}
            SYMBOL_VERSION=${lib.escapeShellArg symbolVersion}
            CONSUMER="${consumer}"
            PROVIDER="${provider}"
            WRONG_MACHINE="${wrongMachine}"
            SHADOW_CONSUMER="${shadowConsumer}"
            SHADOW_PROVIDER="${shadowProvider}"
            MISSING_NEEDED_CONSUMER="${missingNeededConsumer}"
            FALSE_PLUGIN_CONSUMER="${falsePluginConsumer}"
            PLUGIN_PROVIDER="${pluginProvider}"
            DATA_PROVIDER="${dataProvider}"
            PLUGIN_OUTPUT_SHA256="sha256:${builtins.hashString "sha256" "plugin-ok\n"}"
            HELPER_OUTPUT_SHA256="sha256:${builtins.hashString "sha256" "helper-ok\n"}"
            DATA_OUTPUT_SHA256="sha256:${builtins.hashString "sha256" "data-ok\n"}"
          ''
          + builtins.readFile ./_artifact-consumption-negative.bash;
      }
    ];
  };
in
  buildPkgs.mkDerivation {
    pname = "aos-artifact-consumption-check";
    version = "1";
    src = null;
    buildDeps = [positive pluginLoad helperExecution immutableData buildToolExecution negative];

    phases = [
      {
        name = "check";
        script = ''
          test -s ${positive}/evidence.json
          test -s ${positive}/explanation.json
          for evidence in \
            ${pluginLoad} ${helperExecution} ${immutableData} ${buildToolExecution}; do
            test -s "$evidence/evidence.json"
            test -s "$evidence/explanation.json"
          done
          grep -Fqx PASS ${negative}/result
          mkdir -p "$out"
          echo PASS > "$out/result"
        '';
      }
    ];

    passthru = {
      inherit
        positive
        pluginLoad
        helperExecution
        immutableData
        buildToolExecution
        negative
        consumer
        provider
        ;
    };
  }
