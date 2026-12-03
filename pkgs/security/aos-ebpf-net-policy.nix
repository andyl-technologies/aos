##! aos-ebpf-net-policy — Load fleet-managed BPF network policy artifacts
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
  bpfSource = ./aos-ebpf-net-policy.bpf.c;
  loaderSource = ./aos-ebpf-net-policy.c;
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
    pname = "aos-ebpf-net-policy";
    packageName = "aos-activation-bpf-network";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-bpf-network:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-ebpf-net-policy-provider";
      entryPoint = "bin/aos-ebpf-net-policy-provider";
    };

    module = ./_aos-ebpf-net-policy;

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [
      gcc-libs
      libbpf
      json-c
    ];
    propagatedDeps = [];
    disallowedReferences = [bpfSource loaderSource];

    postInstall = ''
      mkdir -p "$out/share/aos/ebpf-net"
      cat > "$out/share/aos/ebpf-net/sample-policy.json" <<'JSON'
      {
        "version": 1,
        "package": "sample",
        "mode": "private",
        "securityLabel": "aos-pkg-sample",
        "tcp": {"bind": [8000], "connect": [443]},
        "ebpf": {
          "identity": "aos-pkg-sample",
          "hooks": ["socket_bind", "socket_connect"],
          "tcp": {"bind": [8000], "connect": [443]}
        }
      }
      JSON

      test -x "$out/bin/aos-ebpf-net-policy-provider"
      test -x "$out/libexec/aos-ebpf-net-policy-loader"
      test -f "$out/lib/bpf/aos-ebpf-net-policy.bpf.o"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-ebpf-net-policy-provider" \
          > "$TMPDIR/aos-ebpf-net-policy-provider.interpreter" 2>/dev/null; then
        printf 'aos-ebpf-net-policy-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-ebpf-net-policy-provider.interpreter"
        exit 1
      fi
    '';

    passthru.evidenceSources = [
      (builtins.path {
        path = ./aos-ebpf-net-policy.nix;
        name = "aos-ebpf-net-policy.nix";
      })
      (builtins.path {
        path = bpfSource;
        name = "aos-ebpf-net-policy.bpf.c";
      })
      (builtins.path {
        path = loaderSource;
        name = "aos-ebpf-net-policy.c";
      })
    ];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      policy-consumption = lib.mkArtifactConsumptionAudit {
        inherit pkgs;
        name = "ebpf-net-immutable-policy";
        consumer = self;
        consumerPath = "/libexec/aos-ebpf-net-policy-loader";
        provider = self;
        providerPath = "/share/aos/ebpf-net/sample-policy.json";
        targetPlatform = {
          system = stdenv.hostPlatform.constraints.os;
          architecture = stdenv.hostPlatform.constraints.cpu;
        };
        mechanism = "immutable-data-input";
        arguments = [
          "validate"
          "--policy"
          "${self}/share/aos/ebpf-net/sample-policy.json"
          "--object"
          "${self}/lib/bpf/aos-ebpf-net-policy.bpf.o"
        ];
        expectedOutputSha256 = "sha256:${builtins.hashString "sha256" ""}";
        inspector = pkgs.buildPackages.aos;
      };

      validate = pkgs.runCommand "security-aos-ebpf-net-policy-validate" {} ''
        ${self}/libexec/aos-ebpf-net-policy-loader validate \
          --policy ${self}/share/aos/ebpf-net/sample-policy.json \
          --object ${self}/lib/bpf/aos-ebpf-net-policy.bpf.o
        touch $out
      '';
    };

    meta = {
      mainProgram = "aos-ebpf-net-policy-provider";
      description = "Load fleet-managed BPF network policy artifacts";
      license = "MIT";
    };
  }
