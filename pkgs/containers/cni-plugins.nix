##! CNI Plugins — Container Networking Interface reference plugins
{
  lib,
  mkGoPackage,
  fetchurl,
  fetchGoModules,
}: let
  version = "1.9.1";
  flannelVersion = "1.9.0-flannel1";
  flannelSrc = fetchurl {
    urls = [
      "https://github.com/flannel-io/cni-plugin/archive/v${flannelVersion}/cni-plugin-${flannelVersion}.tar.gz"
    ];
    hash = "sha256-ie1V2EBX3o3DN+y/D9nQjAzZNJAl52zb6sPCbqkxQI0=";
  };
  flannelGoModules = fetchGoModules {
    src = flannelSrc;
    hash = "sha256-d+j+m9yj9BpMuPS01DBsrhSPoBnifcS262u6fp4/ffI=";
  };
  pluginTarget = category: name: {
    outputName = name;
    subPackage = "./plugins/${category}/${name}";
  };
in
  mkGoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "cni-plugins";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "A CNI VERSION request containing the current configuration version.";
        operation = "Send the request to the packaged loopback plugin and parse its response.";
        expected = "The plugin returns a supportedVersions array containing CNI 1.0.0.";
        script = "import json, os, subprocess\nenvironment = os.environ.copy()\nenvironment[\"CNI_COMMAND\"] = \"VERSION\"\nresult = subprocess.run(\n    [\"@out@/bin/loopback\"],\n    env=environment,\n    input=b'{\"cniVersion\":\"1.0.0\"}',\n    capture_output=True,\n)\nassert result.returncode == 0\nresponse = json.loads(result.stdout)\nassert \"1.0.0\" in response[\"supportedVersions\"]\nprint(\"cni-plugins operation passed\")\n";
        stdout = "cni-plugins operation passed\n";
      };
      badInput = {
        input = "An ADD request with all runtime coordinates but no CNI configuration version.";
        operation = "Send the malformed request to the loopback plugin.";
        expected = "The plugin rejects the request and returns a structured CNI error.";
        script = "import json, os, subprocess, sys\nenvironment = os.environ.copy()\nenvironment.update({\n    \"CNI_COMMAND\": \"ADD\",\n    \"CNI_CONTAINERID\": \"qualification\",\n    \"CNI_NETNS\": \"/nonexistent\",\n    \"CNI_IFNAME\": \"lo\",\n    \"CNI_PATH\": \"@out@/bin\",\n})\nresult = subprocess.run([\"@out@/bin/loopback\"], env=environment, input=b'{}', capture_output=True)\nif result.returncode == 0:\n    raise SystemExit(2)\nresponse = json.loads(result.stdout)\nassert response[\"code\"] != 0 and response[\"msg\"]\nsys.stderr.write(\"cni-plugins rejected invalid input\\n\")\nraise SystemExit(7)\n";
        stderr = "cni-plugins rejected invalid input\n";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/containernetworking/plugins/archive/v${version}/cni-plugins-${version}.tar.gz"
      ];
      hash = "sha256-NL2C1H6YGUB1FhnJzETAlbuQv8r41xhly7giw3aQp2Q=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    passthru.evidenceSources = [flannelSrc];
    postUnpack = ''
      tar xf ${flannelSrc} -C ..
    '';

    ldflags = "-s -w -X github.com/containernetworking/plugins/pkg/utils/buildversion.BuildVersion=v${version}";
    doCheck = false;
    goTargets =
      map (pluginTarget "ipam") ["dhcp" "host-local" "static"]
      ++ map (pluginTarget "main") [
        "bridge"
        "dummy"
        "host-device"
        "ipvlan"
        "loopback"
        "macvlan"
        "ptp"
        "tap"
        "vlan"
      ]
      ++ map (pluginTarget "meta") [
        "bandwidth"
        "firewall"
        "portmap"
        "sbr"
        "tuning"
        "vrf"
      ]
      ++ [
        {
          outputName = "flannel";
          goModDir = "../cni-plugin-${flannelVersion}";
          goModules = flannelGoModules;
          tags = ["netgo" "osusergo" "no_stage" "static_build"];
          ldflags = "-s -w -X main.Program=flannel -X main.Version=v${flannelVersion} -X main.Commit=v${flannelVersion}";
        }
      ];

    checks = {
      testing,
      self,
      pkgs,
    }: {
      binaries = testing.mkVMTest {
        name = "tool-cni-plugins";
        rootfsDeps = [self];
        testScript = ''
          echo "==> Verifying CNI plugin binaries exist"
          test -x ${self}/bin/bridge
          test -x ${self}/bin/loopback
          test -x ${self}/bin/host-local
          test -x ${self}/bin/portmap
          test -x ${self}/bin/flannel
          echo "==> CNI plugin binaries verified"
        '';
      };
    };

    meta = {
      description = "CNI Plugins — Container Networking Interface reference plugins";
      homepage = "https://github.com/containernetworking/plugins";
      license = "Apache-2.0";
    };
  }
