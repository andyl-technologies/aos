##! Disables plaintext Setup Mode /var fallback in hardened and canonical release initrds.
{lib, ...}: {
  aos.security.measuredVar.allowSetupMode = lib.mkDefault false;
}
