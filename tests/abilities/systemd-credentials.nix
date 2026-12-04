# tests/abilities/systemd-credentials.nix — systemd credential substrate check.
#
# Verifies the static systemd pieces that TPM2-sealed service credentials
# depend on.
{
  pkgs,
  lib,
}:
pkgs.mkDerivation {
  pname = "systemd-credentials-check";
  version = "0";
  src = null;

  buildDeps = [pkgs.grep];

  phases = [
    {
      name = "check";
      script = ''
        systemd=${pkgs.systemd}

        fail() {
          echo "FAIL: $*" >&2
          exit 1
        }

        test -x "$systemd/bin/systemd-creds" \
          || fail "systemd-creds is missing"
        test -x "$systemd/lib/systemd/systemd-measure" \
          || fail "systemd-measure is missing"
        test -x "$systemd/lib/systemd/system-generators/systemd-tpm2-generator" \
          || fail "systemd-tpm2-generator is missing"
        test -x "$systemd/lib/systemd/systemd-tpm2-setup" \
          || fail "systemd-tpm2-setup is missing"
        test -f "$systemd/lib/systemd/system/systemd-tpm2-setup.service" \
          || fail "systemd-tpm2-setup.service is missing"
        test -f "$systemd/lib/systemd/system/systemd-tpm2-setup-early.service" \
          || fail "systemd-tpm2-setup-early.service is missing"
        test -f "$systemd/lib/systemd/system/systemd-tpm2-clear.service" \
          || fail "systemd-tpm2-clear.service is missing"
        test -f "$systemd/lib/systemd/system/tpm2.target" \
          || fail "tpm2.target is missing"
        test -f "$systemd/lib/cryptsetup/libcryptsetup-token-systemd-tpm2.so" \
          || fail "cryptsetup TPM2 token plugin is missing"
        test -f "$systemd/lib/tmpfiles.d/credstore.conf" \
          || fail "credstore tmpfiles config is missing"

        "$systemd/bin/systemd-creds" --version >/dev/null \
          || fail "systemd-creds failed to execute"
        "$systemd/lib/systemd/systemd-measure" --version >/dev/null \
          || fail "systemd-measure failed to execute"

        grep -q -- "ExecStart=$systemd/lib/systemd/systemd-tpm2-setup --graceful" \
          "$systemd/lib/systemd/system/systemd-tpm2-setup.service" \
          || fail "systemd-tpm2-setup.service does not run systemd-tpm2-setup"
        grep -q -- "ExecStart=$systemd/lib/systemd/systemd-tpm2-setup --early=yes --graceful" \
          "$systemd/lib/systemd/system/systemd-tpm2-setup-early.service" \
          || fail "systemd-tpm2-setup-early.service does not run systemd-tpm2-setup"
        grep -q -- "ExecStart=$systemd/lib/systemd/systemd-tpm2-clear --graceful" \
          "$systemd/lib/systemd/system/systemd-tpm2-clear.service" \
          || fail "systemd-tpm2-clear.service does not run systemd-tpm2-clear"
        grep -q -- '^d /etc/credstore 0700 root root' "$systemd/lib/tmpfiles.d/credstore.conf" \
          || fail "credstore tmpfiles config lacks /etc/credstore"
        grep -q -- '^d /etc/credstore.encrypted 0700 root root' "$systemd/lib/tmpfiles.d/credstore.conf" \
          || fail "credstore tmpfiles config lacks /etc/credstore.encrypted"
        grep -q -- '^z /run/credstore 0700 root root' "$systemd/lib/tmpfiles.d/credstore.conf" \
          || fail "credstore tmpfiles config lacks /run/credstore"
        grep -q -- '^z /run/credstore.encrypted 0700 root root' "$systemd/lib/tmpfiles.d/credstore.conf" \
          || fail "credstore tmpfiles config lacks /run/credstore.encrypted"

        mkdir -p "$out"
        {
          echo "systemd=$systemd"
          echo "systemd-creds=$systemd/bin/systemd-creds"
          echo "systemd-measure=$systemd/lib/systemd/systemd-measure"
          echo "systemd-tpm2-setup-service=$systemd/lib/systemd/system/systemd-tpm2-setup.service"
          echo "systemd-tpm2-generator=$systemd/lib/systemd/system-generators/systemd-tpm2-generator"
          echo "cryptsetup-tpm2-plugin=$systemd/lib/cryptsetup/libcryptsetup-token-systemd-tpm2.so"
        } > "$out/result"
      '';
    }
  ];

  meta.description = "Static check for systemd credentials, credstore, and TPM2 support";
}
