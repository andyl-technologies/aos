# tests/fleet/package-attestation-quote.nix — package attestation TPM quote smoke test.
{
  pkgs,
  systems,
  ...
}: {
  name = "package-attestation-quote";
  timeout = 1800;
  bootTimeout = 900;
  systemReadyTimeout = 300;

  machines = {
    target = {
      system = systems.server;
      tpm = true;
    };
  };

  testScript =
    # python
    ''
      APM = "${pkgs.aos.apm}/bin/apm"
      CHECKQUOTE = "${pkgs.tpm2-tools}/bin/tpm2_checkquote"
      OPENSSL = "${pkgs.openssl}/bin/openssl"
      STARTUP = "${pkgs.tpm2-tools}/bin/tpm2_startup"
    ''
    + builtins.readFile ./_package-attestation-quote.py;
}
