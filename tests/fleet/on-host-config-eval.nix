# General runtime host.nix activation acceptance.
#
# This is the load-bearing on-host evaluation acceptance gate. Unlike the
# provisioning test, the machine identity exercised here is not baked into the
# image: literal metadata host.nix overrides the baked hostname and contributes
# an /etc artifact, account, service, and desired package through the production
# native package evaluation and committed aos-activate transaction.
{
  pkgs,
  systems,
  ...
}: let
  testCertificate = builtins.concatStringsSep "\n" [
    "-----BEGIN CERTIFICATE-----"
    "MIIDHzCCAgegAwIBAgIEB1vNFTANBgkqhkiG9w0BAQsFADAnMSUwIwYDVQQDDBxB"
    "T1MgVGVzdCBVbnRydXN0ZWQgUm9vdEltYWdlMB4XDTI2MDYxODEzMjgyOFoXDTM2"
    "MDYxNTEzMjgyOFowJzElMCMGA1UEAwwcQU9TIFRlc3QgVW50cnVzdGVkIFJvb3RJ"
    "bWFnZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALnmzOy6TN0du3f9"
    "UPhB+QuNNNSdFsIk1q+SXyDdky1TwoqiFDhqTA8DxyirtyHCm942+lZTdiAl+CNs"
    "AW2e95ba9Mo6h63YlvjEI+194gs2K/4K2SQd8L2ca4kTEK/RzJvnnMbRdqNYrnBB"
    "4BmGdHwvwnJjvNSv8+OQosrr7g1JpOCdkvaIv0N4kC5rD6S5aIs3Pbn1EuwraPVd"
    "8jF97i/dve4/xEnbCkTtRZY5FKT6IMeVAJmdCGsl/s9ZGzsK+ETllFdakXYnQNq9"
    "3pSdIzlSjxyLr4yhOoW5S2ZipwFoaIqD5Y8M/9NUBWdtaAbwF2G0Sbstopviuzfw"
    "TtDInfUCAwEAAaNTMFEwHQYDVR0OBBYEFKbYs+MTbZpdos0cmveR4g3Iw049MB8G"
    "A1UdIwQYMBaAFKbYs+MTbZpdos0cmveR4g3Iw049MA8GA1UdEwEB/wQFMAMBAf8w"
    "DQYJKoZIhvcNAQELBQADggEBAKuo0WhnQaUUDV4pw7W8tSm4S/MMfxwf7IbhYbhN"
    "fB9QOHK4HrL5XuPtLviFe1m5tEaLT8UJxAf1MOZGtjbZrvMyM2erKJznpPYMzGuH"
    "L6OoBKpqy+jj9Tc2fWqJ++Cc3cYWYbqT3j64LxtKnXgVupPwou1vMoSbtQoL6B9X"
    "6NMDaKWEekkA9gN8gG0oQHoGJ9BuANq/6WQajWmHQSj35+BOuoBLREGCt3+boiXV"
    "VXmMO9a57Idz4SaiM7+PazqjUHY/TwzQt8wZ1XmnfF6m9DfnyJ2rHFoHPMo3siMZ"
    "Hm4HoUiqbsjn/ojh4G5jF7O52NmARcWLE+9eDRkSQ0BZdqI="
    "-----END CERTIFICATE-----"
    ""
  ];
in {
  name = "on-host-config-eval";
  timeout = 1500;
  # This test waits for the evaluator/graph transaction explicitly and emits
  # focused unit diagnostics on failure.
  systemReadyTimeout = 0;

  machines.runtime = {
    system = systems.server-test;
    bootMode = "image";
    imageDiskMiB = 16384;
    memoryMiB = 4096;
    packages = ["aos-test-agent"];
    extraClosures = [
      pkgs.diffutils
      pkgs.grep
    ];
    metadata."host.nix" = import ./_native-runtime-source.nix {
      inherit pkgs;
      hostname = "runtime-one";
      value = "one";
      account = true;
      service = true;
    };
  };

  # A separate no-metadata machine proves that the porcelain default follows
  # the same image-authored empty-module arm as boot evaluation.
  machines.image_default = {
    system = systems.server-test;
    bootMode = "image";
    imageDiskMiB = 16384;
    memoryMiB = 4096;
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      CMP = ${builtins.toJSON "${pkgs.diffutils}/bin/cmp"}
      GREP = ${builtins.toJSON "${pkgs.grep}/bin/grep"}
      RUNTIME = ${builtins.toJSON "${pkgs.aos.packageRuntime}/bin/aos-package-runtime"}
      SECOND_SOURCE = ${builtins.toJSON (import ./_native-runtime-source.nix {
        inherit pkgs;
        hostname = "runtime-two";
        value = "two";
        account = true;
        service = true;
        certificate = testCertificate;
      })}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_on-host-config-eval.py;
}
