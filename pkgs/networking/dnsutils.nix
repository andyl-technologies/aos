##! dnsutils — DNS client tools from the BIND build
{
  bind,
  lib,
  withQualification,
}:
withQualification {
  packageName = "dnsutils";
  platformSupport = lib.packagePlatform.presets.linuxPublic;
  # The selected BIND output inherits its owning package release policy.
  version = bind.versionRequirement;
  packageProbe = lib.qualification.pythonScriptProbe {
    primary = {
      input = "The packaged DNS query client.";
      operation = "Request dig's linked BIND version without performing a DNS query.";
      expected = "Dig identifies its BIND implementation and returns success.";
      script = "import subprocess\nresult = subprocess.run([\"@out@/bin/dig\", \"-v\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"DiG\" in result.stdout and \"9.20\" in result.stdout\nprint(\"dnsutils operation passed\")\n";
      stdout = "dnsutils operation passed\n";
    };
    badInput = {
      input = "A DNS server port outside the valid unsigned 16-bit range.";
      operation = "Parse the invalid port for an otherwise offline query request.";
      expected = "Dig rejects the invalid port before attempting network I/O.";
      script = "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/dig\", \"-p\", \"not-a-port\", \"example.test\"], capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nsys.stderr.write(\"dnsutils rejected invalid input\\n\")\nraise SystemExit(7)\n";
      stderr = "dnsutils rejected invalid input\n";
    };
  };
} (
  bind.dnsutils
  // {
    meta =
      (bind.meta or {})
      // {
        description = "DNS client utilities from BIND (dig, host, nslookup, nsupdate, delv)";
        mainProgram = "dig";
      };
  }
)
