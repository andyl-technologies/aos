##! lib/testing/selinux-base.nix — SELinux base policy VM smoke check.
{
  pkgs,
  lib,
  mkSystem,
  testing,
}: let
  generatedModule = "aos_selinux_native_service";
  generatedType = "${generatedModule}_t";
  fixturePackage = pkgs.mkDerivation {
    pname = "selinux-base-test";
    version = "1";
    src = null;
    module = ../../tests/fixtures/selinux-base-package;
    moduleDeps = [pkgs.service-management];
    runtimeDeps = [pkgs.coreutils];
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/share/selinux-base-test"
          printf '%s\n' 'Native SELinux process and denial checks' > "$out/share/selinux-base-test/README"
        '';
      }
    ];
  };
  generatedPolicySource = pkgs.writeTextFile {
    name = "${generatedModule}.te";
    destination = "/${generatedModule}.te";
    text = ''
      module ${generatedModule} 1.0;

      require {
        type init_t;
        type kernel_t;
        type root_t;
        type tmp_t;
        type tmpfs_t;
        type unlabeled_t;
        type var_lib_t;
        type var_t;
        attribute domain;
        attribute file_type;
        role system_r;
        class dir { getattr open read search };
        class fd use;
        class file { execute execute_no_trans execmod getattr map open read };
        class lnk_file { getattr read };
        class process { dyntransition execmem execstack execheap };
        class process2 { nnp_transition nosuid_transition };
      }

      type ${generatedType};
      typeattribute ${generatedType} domain;
      role system_r types ${generatedType};

      allow ${generatedType} init_t:fd use;
      allow init_t ${generatedType}:process dyntransition;
      allow init_t ${generatedType}:process2 { nnp_transition nosuid_transition };
      allow ${generatedType} kernel_t:fd use;
      allow kernel_t ${generatedType}:process dyntransition;
      allow kernel_t ${generatedType}:process2 { nnp_transition nosuid_transition };
      allow ${generatedType} self:process { execmem execstack execheap };
      allow ${generatedType} self:process2 { nnp_transition nosuid_transition };
      allow ${generatedType} file_type:file execmod;
      allow ${generatedType} root_t:dir { getattr open read search };
      allow ${generatedType} tmp_t:dir { getattr open read search };
      allow ${generatedType} tmp_t:lnk_file { getattr read };
      allow ${generatedType} tmpfs_t:dir { getattr open read search };
      allow ${generatedType} tmpfs_t:lnk_file { getattr read };
      allow ${generatedType} unlabeled_t:dir { getattr open read search };
      allow ${generatedType} unlabeled_t:file { execute execute_no_trans execmod getattr map open read };
      allow ${generatedType} unlabeled_t:lnk_file { getattr read };
      allow ${generatedType} var_t:dir { getattr open read search };
      allow ${generatedType} var_t:lnk_file { getattr read };
      allow ${generatedType} var_lib_t:dir { getattr open read search };
      allow ${generatedType} var_lib_t:lnk_file { getattr read };
    '';
  };
  generatedPolicy = pkgs.mkDerivation {
    pname = generatedModule;
    version = "1.0";
    src = null;
    buildDeps = [pkgs.checkpolicy pkgs.semodule-utils];
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out"
          cp ${generatedPolicySource}/${generatedModule}.te "$out/${generatedModule}.te"
          checkmodule -M -m -o "$out/${generatedModule}.mod" "$out/${generatedModule}.te"
          semodule_package -o "$out/${generatedModule}.pp" -m "$out/${generatedModule}.mod"
        '';
      }
    ];
  };
  system = mkSystem {
    modules = [
      {
        aos.system.name = "aos-selinux-base-test";
        aos.packages.selinux-base-test = {
          package = fixturePackage;
          bundle = true;
        };
        aos.security.selinux = {
          enable = true;
          mode = "enforcing";
          policy = "refpolicy";
          autorelabel = false;
        };

        environment.systemPackages = [
          pkgs.aos-landlock
          pkgs.aos-selinux-run
          pkgs.checkpolicy
          pkgs.semodule-utils
          # `semodule` (the policy loader) lives in policycoreutils; image
          # slimming dropped it from the server PATH (semodule-utils only
          # provides semodule_package/_link/_expand).
          pkgs.policycoreutils
          pkgs.coreutils
        ];
      }
    ];
  };
in
  testing.mkVMTest {
    name = "selinux-base";
    inherit system;
    seedSELinuxDisabledConfig = false;
    timeout = 420;
    memory = 3072;
    testScript =
      # python
      ''
        GENERATED_POLICY = ${builtins.toJSON "${generatedPolicy}"}
        GENERATED_MODULE = ${builtins.toJSON generatedModule}
        GENERATED_TYPE = ${builtins.toJSON generatedType}
        COREUTILS = ${builtins.toJSON "${pkgs.coreutils}"}
      ''
      + builtins.readFile ./_selinux-base-test.py;
  }
