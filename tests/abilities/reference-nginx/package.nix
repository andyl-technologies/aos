##! Synthetic package fixtures used beside the production nginx provider stack.
{
  bash,
  coreutils,
  mkDerivation,
  nginx,
  python3,
  service-management,
}: let
  mkFixture = {
    pname,
    module,
    src,
    moduleDeps ? [],
  }:
    mkDerivation {
      inherit pname module src moduleDeps;
      version = "1.0.0";
      runtimeDeps = [python3];

      phases = [
        {
          name = "check-native-handler";
          script = ''
            ${python3}/bin/python3 ${./.}/test-binding-handler.py
          '';
        }
        {
          name = "install";
          script = ''
            mkdir -p "$out/share/${pname}" "$out/bin"
            printf '%s\n' '#!${python3}/bin/python3' > "$out/bin/aos-reference-binding"
            cat ${./binding-handler.py} >> "$out/bin/aos-reference-binding"
            chmod 0555 "$out/bin/aos-reference-binding"
            printf '%s\n' 'synthetic nginx composition fixture' > "$out/share/${pname}/README"
          '';
        }
      ];

      meta = {
        description = "Synthetic nginx composition fixture";
        license = "Apache-2.0";
        mainProgram = "aos-reference-binding";
      };
    };
  backendRegistry = mkFixture {
    pname = "ability-reference-http-backend-registry";
    module = ./modules/backend-registry;
    src = ./modules/backend-registry;
  };
  writeWrapper = name: envLines: ''
    {
      printf '%s\n' '#!${bash}/bin/bash'
      ${builtins.concatStringsSep "\n" (map (line: "printf '%s\\n' '${line}'") envLines)}
      cat ${./bin + "/${name}.sh"}
    } > "$out/bin/${name}"
    chmod 0555 "$out/bin/${name}"
  '';
in {
  consumer = mkFixture {
    pname = "ability-reference-nginx-consumer";
    module = ./modules/consumer;
    moduleDeps = [service-management];
    src = ./modules/consumer;
  };

  backend-consumer = mkFixture {
    pname = "ability-reference-nginx-backend-consumer";
    module = ./modules/backend-consumer;
    moduleDeps = [service-management backendRegistry];
    src = ./modules/backend-consumer;
  };

  backend-registry = backendRegistry;

  runtime-services = mkDerivation {
    pname = "ability-reference-runtime-services";
    version = "1.0.0";
    src = ./modules/runtime-services;
    module = ./modules/runtime-services;
    moduleDeps = [service-management];
    runtimeDeps = [bash coreutils nginx python3];

    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          ${writeWrapper "ability-reference-setup" ["COREUTILS=${coreutils}"]}
          ${writeWrapper "ability-reference-matrix-start" ["COREUTILS=${coreutils}"]}
          ${writeWrapper "ability-reference-matrix-reload" ["COREUTILS=${coreutils}"]}
          ${writeWrapper "ability-reference-nginx-start" ["NGINX=${nginx}"]}
          ${writeWrapper "ability-reference-nginx-reload" ["NGINX=${nginx}"]}
          ${writeWrapper "ability-reference-http-backend" ["PYTHON3=${python3}"]}
        '';
      }
    ];

    meta = {
      description = "Package-owned services for native ability reference tests";
      license = "Apache-2.0";
    };
  };
}
