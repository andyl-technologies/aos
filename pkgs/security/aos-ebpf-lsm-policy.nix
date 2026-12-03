##! aos-ebpf-lsm-policy — Load fleet-managed BPF-LSM policy artifacts
{
  lib,
  stdenv,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  gcc-libs,
  libbpf,
  json-c,
}: let
  version = "0.1.0";
  bpfSource = ./aos-ebpf-lsm-policy.bpf.c;
  loaderSource = ./aos-ebpf-lsm-policy.c;
in
  mkAosBazelFirstPartyPackage {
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
      role = "public-package";
    };
    pname = "aos-ebpf-lsm-policy";
    packageName = "aos-activation-bpf-lsm";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-bpf-lsm:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-ebpf-lsm-provider";
      entryPoint = "bin/aos-ebpf-lsm-provider";
    };

    module = ./_aos-ebpf-lsm-policy;

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [
      gcc-libs
      libbpf
      json-c
    ];
    propagatedDeps = [];
    disallowedReferences = [bpfSource loaderSource];

    postInstall = ''
      mkdir -p "$out/share/aos/ebpf-lsm"
      cat > "$out/share/aos/ebpf-lsm/aos-task-audit.json" <<'JSON'
      {
        "version": 1,
        "name": "aos-lsm-task-audit",
        "programs": ["aos_lsm_file_mprotect"]
      }
      JSON

      test -x "$out/bin/aos-ebpf-lsm-provider"
      test -x "$out/libexec/aos-ebpf-lsm-loader"
      test -f "$out/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-ebpf-lsm-provider" \
          > "$TMPDIR/aos-ebpf-lsm-provider.interpreter" 2>/dev/null; then
        printf 'aos-ebpf-lsm-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-ebpf-lsm-provider.interpreter"
        exit 1
      fi
    '';

    passthru.evidenceSources = [
      (builtins.path {
        path = ./aos-ebpf-lsm-policy.nix;
        name = "aos-ebpf-lsm-policy.nix";
      })
      (builtins.path {
        path = bpfSource;
        name = "aos-ebpf-lsm-policy.bpf.c";
      })
      (builtins.path {
        path = loaderSource;
        name = "aos-ebpf-lsm-policy.c";
      })
    ];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      policy-consumption = lib.mkArtifactConsumptionAudit {
        inherit pkgs;
        name = "ebpf-lsm-immutable-policy";
        consumer = self;
        consumerPath = "/libexec/aos-ebpf-lsm-loader";
        provider = self;
        providerPath = "/share/aos/ebpf-lsm/aos-task-audit.json";
        targetPlatform = {
          system = stdenv.hostPlatform.constraints.os;
          architecture = stdenv.hostPlatform.constraints.cpu;
        };
        mechanism = "immutable-data-input";
        arguments = [
          "validate"
          "--policy"
          "${self}/share/aos/ebpf-lsm/aos-task-audit.json"
          "--object"
          "${self}/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o"
        ];
        expectedOutputSha256 = "sha256:${builtins.hashString "sha256" ""}";
        inspector = pkgs.buildPackages.aos;
      };

      validate = pkgs.runCommand "security-aos-ebpf-lsm-policy-validate" {} ''
        ${self}/libexec/aos-ebpf-lsm-loader validate \
          --policy ${self}/share/aos/ebpf-lsm/aos-task-audit.json \
          --object ${self}/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o
        touch $out
      '';
    };

    meta = {
      mainProgram = "aos-ebpf-lsm-provider";
      description = "Load fleet-managed BPF-LSM policy artifacts";
      license = "MIT";
    };
  }
