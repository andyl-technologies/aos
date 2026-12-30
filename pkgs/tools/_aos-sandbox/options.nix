##! Pure option declarations for `aos.sandbox.*` shared by `aos-sandbox` and the
##! system compatibility shim.
{
  config,
  lib,
  options,
  ...
}: let
  configModuleSubmodule = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.str;
        description = "Host-layered module filename (`00-host-*.nix`).";
      };
      content = lib.mkOption {
        type = lib.types.str;
        description = "UTF-8 Nix module source text.";
      };
    };
  };

  sandboxSubmodule = lib.types.submodule {
    options = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to reconcile this declarative sandbox on host activation.";
      };

      autoStart = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to start this sandbox automatically once reconciled.";
      };

      requireStatePool = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Fail host activation if the XFS sandbox state pool (`/var/lib/aos-sandbox`) is not mounted yet.";
      };

      base = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Approved read-only base root tree store path or Terrane reference for this sandbox.";
      };

      packages = lib.mkOption {
        type = lib.types.listOf lib.types.anything;
        default = [];
        description = "Extra AOS packages pre-evaluated into a tailored sandbox base root tree via `pkgs.mkSandboxBase`.";
      };

      modules = lib.mkOption {
        type = lib.types.listOf lib.types.anything;
        default = [];
        description = "Extra AOS Nix configuration modules pre-evaluated at host build time via `pkgs.mkSandboxBase`.";
      };

      memory = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "Memory limit in bytes (default 512 MiB).";
      };

      cpu = lib.mkOption {
        type = lib.types.int;
        default = 200;
        description = "CPU quota percentage (100 = 1 vCPU).";
      };

      tasks = lib.mkOption {
        type = lib.types.int;
        default = 256;
        description = "Maximum process/thread count inside the sandbox.";
      };

      disk = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "XFS project disk quota in bytes (default 512 MiB).";
      };

      dns = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether the sandbox may query the host sandbox DNS stub resolver.";
      };

      fuse = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether to expose /dev/fuse inside the sandbox.";
      };

      kvm = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether to expose /dev/kvm inside the sandbox (requires `aos.sandbox.allowKvm = true`).";
      };

      allow = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Egress allow rules in `aos sandbox` syntax (`DEST[:PORT][/tcp|/udp]`).";
      };

      hostAllowlist = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Optional `aos-net-proxy` hostname allowlist patterns (`host.example` or `*.example.com`).";
      };

      proxyOnly = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Authorize external egress (`internet` and `cidr` rules) exclusively through `aos-net-proxy`, omitting direct raw nftables forward rules in `e_<ID>`.";
      };

      publish = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Published port rules (`[HOSTADDR:]HOSTPORT:SANDBOXPORT`).";
      };

      roots = lib.mkOption {
        type = lib.types.listOf (lib.types.either lib.types.package lib.types.str);
        default = [];
        description = "Additional Nix store roots mounted read-only into the sandbox store.";
      };

      workdir = lib.mkOption {
        type = lib.types.str;
        default = "/work";
        description = "Default working directory for commands executed in the sandbox.";
      };

      env = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        description = "Default environment variables passed into sandbox sessions.";
      };

      secretFiles = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        description = "Named host secret file paths injected into `/run/host/credentials/<name>` (and consumable by guest `aos.abilities.credential.operations.deliver` effects).";
      };

      configFiles = lib.mkOption {
        type = lib.types.listOf (lib.types.either lib.types.path lib.types.str);
        default = [];
        description = "Host Nix configuration module files layered into `/run/host/config/modules` and activated via `apm config apply`.";
      };

      configuration = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
        description = "Optional inline AOS Nix module text layered into `/run/host/config/modules` on boot.";
      };

      configModules = lib.mkOption {
        type = lib.types.listOf configModuleSubmodule;
        default = [];
        description = "Resolved inline host-layered Nix config modules (total capped at 64 KiB) passed to the native sandbox ability handler.";
      };
    };
  };
in {
  options.aos.sandbox = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the AOS local sandbox daemon, CLI, ability handler, and host policy.";
    };

    usersGroup = lib.mkOption {
      type = lib.types.str;
      default = "aos-sandbox-users";
      description = "Group allowed to connect to aos-sandboxd and create sandboxes.";
    };

    usersGid = lib.mkOption {
      type = lib.types.int;
      default = 960;
      description = "Numeric GID for the sandbox users group.";
    };

    adminsGroup = lib.mkOption {
      type = lib.types.str;
      default = "aos-sandbox-admins";
      description = "Group granted sandbox administrator privileges.";
    };

    adminsGid = lib.mkOption {
      type = lib.types.int;
      default = 961;
      description = "Numeric GID for the sandbox administrators group.";
    };

    uidBase = lib.mkOption {
      type = lib.types.int;
      default = 1048576;
      description = "Base host UID for slot user-namespace ranges (>= 1048576).";
    };

    projectBase = lib.mkOption {
      type = lib.types.int;
      default = 100000;
      description = "Base XFS project ID for per-sandbox disk quotas.";
    };

    subnet = lib.mkOption {
      type = lib.types.str;
      default = "10.200.0.0/16";
      description = "Private IPv4 CIDR reserved for sandbox veth links.";
    };

    capacity = lib.mkOption {
      type = lib.types.int;
      default = 64;
      description = "Maximum number of live sandboxes on the host.";
    };

    pool = lib.mkOption {
      type = lib.types.int;
      default = 21474836480;
      description = "Total disk quota pool in bytes across all sandboxes (default 20 GiB).";
    };

    maxPerUser = lib.mkOption {
      type = lib.types.int;
      default = 8;
      description = "Maximum live sandboxes per non-admin user.";
    };

    rootExemptFromMaxPerUser = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether host root / service-owner (UID 0) sandboxes are exempt from `maxPerUser` while still bounded by `capacity` and `pool`.";
    };

    allowKvm = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether host policy permits sandboxes to opt into `/dev/kvm` passthrough (default false; `DevicePolicy=closed` is always retained).";
    };

    maxDisk = lib.mkOption {
      type = lib.types.int;
      default = 4294967296;
      description = "Maximum disk quota per sandbox in bytes (default 4 GiB).";
    };

    maxMemory = lib.mkOption {
      type = lib.types.int;
      default = 2147483648;
      description = "Maximum memory limit per sandbox in bytes (default 2 GiB).";
    };

    maxCpu = lib.mkOption {
      type = lib.types.int;
      default = 400;
      description = "Maximum CPU quota per sandbox in percent (400 = 4 vCPUs).";
    };

    maxTasks = lib.mkOption {
      type = lib.types.int;
      default = 512;
      description = "Maximum task count per sandbox.";
    };

    bases = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Approved read-only base root tree store paths or Terrane references permitted by host policy.";
    };

    hostRegistry = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional host directory containing an offline APM registry bind-mounted read-only at `/run/host/registry` inside sandboxes.";
    };

    attachRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["~"];
      description = "Allowed host directory roots for sandbox attachments (`~` = owner home).";
    };

    secretRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["~"];
      description = "Allowed host directory roots for file-sourced secrets.";
    };

    socketRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["~"];
      description = "Allowed host directory roots for forwarded Unix sockets.";
    };

    destinations = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Allowed external destination CIDRs for sandbox egress rules.";
    };

    internet = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether sandboxes may request general internet egress.";
    };

    publishLow = lib.mkOption {
      type = lib.types.int;
      default = 10000;
      description = "Lowest loopback port non-admin users may publish.";
    };

    publishHigh = lib.mkOption {
      type = lib.types.int;
      default = 29999;
      description = "Highest loopback port non-admin users may publish.";
    };

    sliceMemoryMax = lib.mkOption {
      type = lib.types.str;
      default = "80%";
      description = "MemoryMax applied to aos-sandbox.slice.";
    };

    sliceCpuQuota = lib.mkOption {
      type = lib.types.str;
      default = "800%";
      description = "CPUQuota applied to aos-sandbox.slice.";
    };

    dnsUseHostResolv = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Whether the sandbox DNS stub forwards upstream queries using the host resolver.";
    };

    dnsmasqExtraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Extra arguments passed to the sandbox gateway dnsmasq stub resolver.";
    };

    terrane = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = (options.aos ? terrane) && config.aos.terrane.enable;
        defaultText = lib.literalExpression "config.aos.terrane.enable";
        description = "Enable native Terrane tree attachments, workspace seeding, and sandbox exports.";
      };

      storeLocation = lib.mkOption {
        type = lib.types.str;
        default =
          if (options.aos ? terrane)
          then config.aos.terrane.storeLocation
          else "file:///var/lib/terrane/store";
        defaultText = lib.literalExpression "config.aos.terrane.storeLocation";
        description = "Home Terrane store URL used by `aos-sandboxd` and `aos-sbx-bind`.";
      };

      ipcDir = lib.mkOption {
        type = lib.types.str;
        default =
          if (options.aos ? terrane)
          then config.aos.terrane.ipcDir
          else "/run/terrane";
        defaultText = lib.literalExpression "config.aos.terrane.ipcDir";
        description = "Unix-domain socket directory for host Terrane cache and sealer daemons.";
      };

      domains = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = ["public"];
        description = "Disclosure domains sandboxes are permitted to read from and publish into.";
      };

      issuers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default =
          if (options.aos ? terrane)
          then config.aos.terrane.issuers
          else [];
        defaultText = lib.literalExpression "config.aos.terrane.issuers";
        description = "Trusted 64-hex Ed25519 issuer public keys permitted to sign Terrane commits read by sandboxes.";
      };
    };

    buildBroker = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the host `aos-build-broker` daemon (Nix worker protocol + REAPI v2 execution over ephemeral direct-PID-1 sandboxes).";
      };

      socketPath = lib.mkOption {
        type = lib.types.str;
        default = "/run/aos-sandbox/host-build.sock";
        description = "Unix domain socket path where `aos-build-broker` serves the Nix worker protocol for host clients.";
      };

      reapiSocketPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "/run/terraned/reapi/reapi.sock";
        description = "Optional Unix domain socket path for the local Terrane REAPI v2 sidecar (must reside in a dedicated subdirectory, e.g. `/run/terraned/reapi/reapi.sock`).";
      };

      reapiListenSocketPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "/run/aos-sandbox/host-reapi.sock";
        description = "Optional Unix domain socket path where the host `aos-build-broker` serves HTTP/2 gRPC REAPI v2.";
      };

      walDir = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "/var/lib/aos-sandbox/.wal";
        description = "Optional host directory receiving domain-partitioned canonical CBOR Terrane WAL provenance records from `aos-build-broker`.";
      };

      networkPolicyPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional `0600` JSON file containing the live `Network` policy for the host `aos-build-broker`.";
      };

      domain = lib.mkOption {
        type = lib.types.str;
        default = "public";
        description = "Default disclosure domain for host-level `aos-build-broker` realizations.";
      };

      retireHostNixDaemon = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Disable the host `nix-daemon` service when `aos.sandbox.buildBroker.enable` is true.";
      };

      closureManifest = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional JSON closure manifest file seeding the host `aos-build-broker` initial store scope.";
      };

      parentStoreStage = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional host `/nix/store` `MS_SHARED` staging directory receiving newly promoted outputs.";
      };

      workerMemoryBytes = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "Memory limit in bytes for each ephemeral build worker (default 512 MiB).";
      };

      workerDiskBytes = lib.mkOption {
        type = lib.types.int;
        default = 1073741824;
        description = "XFS project disk quota in bytes for each ephemeral build worker (default 1 GiB).";
      };

      workerCpuPercent = lib.mkOption {
        type = lib.types.int;
        default = 200;
        description = "CPU quota percentage for each ephemeral build worker (100 = 1 vCPU).";
      };

      workerTasks = lib.mkOption {
        type = lib.types.int;
        default = 256;
        description = "Maximum task/thread count for each ephemeral build worker.";
      };

      maxActiveBuilds = lib.mkOption {
        type = lib.types.int;
        default = 4;
        description = "Maximum concurrent ephemeral child builds on the host `aos-build-broker`.";
      };

      maxPromoteBytes = lib.mkOption {
        type = lib.types.int;
        default = 268435456;
        description = "Maximum output bytes streamed/promoted per derivation output (default 256 MiB).";
      };

      maxAddToStoreBytes = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "Maximum payload bytes accepted by a single `AddToStore` RPC (default 512 MiB).";
      };

      substituterUrls = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Binary-cache substituter URLs queried by `aos-build-broker` when `allowOnDemandSubstitute` is enabled.";
      };

      allowOnDemandSubstitute = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow `aos-build-broker` to answer `QuerySubstitutablePaths` / `QuerySubstitutablePathInfos` against `substituterUrls`.";
      };

      readOnlyUpstream = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Treat the upstream REAPI / Terrane CAS as read-only and skip upstream CAS uploads without failing builds.";
      };

      nixUploadUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional HTTP(S) Nix binary-cache base URL receiving canonical `.nar` and `.narinfo` uploads from `aos-build-broker`.";
      };

      trustedPublicKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Trusted Nix binary-cache Ed25519 public keys (`<name>:<base64-pub>`) verified by `aos-build-broker` before accepting substituted `.narinfo` records.";
      };

      socketGroup = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Host group owning the host `aos-build-broker` Unix sockets (defaults to `aos.sandbox.usersGroup`).";
      };

      socketMode = lib.mkOption {
        type = lib.types.str;
        default = "0660";
        description = "Octal permission mode applied to the host `aos-build-broker` Unix sockets.";
      };
    };

    netProxy = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable the shared unprivileged `aos-net-proxy` daemon serving SO_MARK HTTP CONNECT and content-addressed fetches.";
      };

      mode = lib.mkOption {
        type = lib.types.enum ["cache-only" "mirror-by-hash" "attenuated-network"];
        default = "cache-only";
        description = "Host-level egress policy for content-addressed fetches (`cache-only`, `mirror-by-hash`, or `attenuated-network`).";
      };

      listenPort = lib.mkOption {
        type = lib.types.int;
        default = 3128;
        description = "TCP port on the sandbox gateway IP where `aos-net-proxy` serves SO_MARK-authenticated HTTP CONNECT / plain HTTP requests.";
      };

      connectAllowed = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow online sandboxes to tunnel outbound traffic via credential-free SO_MARK HTTP CONNECT through `aos-net-proxy`.";
      };

      requireSniMatch = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require observed TLS ClientHello SNI to match the HTTP CONNECT hostname before forwarding any payload bytes upstream.";
      };

      allowHttp = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow plain `http://` URLs in content-addressed fetches and plain HTTP proxy requests (HTTPS-only when false).";
      };

      allowIpv6 = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow global unicast IPv6 upstream addresses (IPv4-only when false).";
      };

      allowTaintedExplicitCidr = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow `private/*` sandboxes to fetch arbitrary URLs over explicit non-Internet CIDR allow rules.";
      };

      allowFodNetwork = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow per-sandbox `aos-build-broker` instances to perform attenuated upstream FOD fetches through `aos-net-proxy`.";
      };

      mirrors = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule {
          options = {
            baseUrl = lib.mkOption {
              type = lib.types.str;
              description = "Base URL of the content-addressed mirror serving `<baseUrl>/by-hash/<alg>/<hex>`.";
            };
            allowPrivateIp = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Allow this host-pinned mirror endpoint to resolve to non-internet (e.g. RFC1918) addresses.";
            };
          };
        });
        default = [];
        description = "Ordered host-pinned content-addressed mirrors queried by hash before guest URLs.";
      };

      cacheMaxBytes = lib.mkOption {
        type = lib.types.int;
        default = 2147483648;
        description = "Maximum on-disk verified blob cache size in bytes for `aos-net-proxy` (default 2 GiB).";
      };

      maxFetchBytes = lib.mkOption {
        type = lib.types.int;
        default = 1073741824;
        description = "Maximum payload size in bytes accepted for a single content-addressed fetch (default 1 GiB).";
      };

      maxRedirects = lib.mkOption {
        type = lib.types.int;
        default = 5;
        description = "Maximum validated HTTP redirect hops followed per upstream URL attempt.";
      };

      deniedCidrs = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Additional IPv4 CIDRs unconditionally denied for every outbound proxy request.";
      };

      deniedHostSuffixes = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [".internal" ".run.app" ".googleapis.com"];
        description = "DNS hostname suffixes denied for guest-supplied CONNECT and arbitrary URL fetches (host-pinned mirrors remain exempt).";
      };

      extraCaBundle = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional path to an extra PEM root CA bundle loaded by `aos-net-proxy` before seccomp activation.";
      };

      terraneReapiSocket = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Unix domain socket path in a dedicated subdirectory (e.g. `/run/terraned/reapi/reapi.sock`) for `terraned`'s domain-partitioned REAPI v2 CAS backing `TerraneFetchBlobStore`.";
      };

      memoryMaxBytes = lib.mkOption {
        type = lib.types.int;
        default = 536870912;
        description = "Cgroup `MemoryMax` limit in bytes for `aos-net-proxy.service` (default 512 MiB).";
      };

      openFiles = lib.mkOption {
        type = lib.types.int;
        default = 4096;
        description = "`LimitNOFILE` open-file descriptor ceiling for `aos-net-proxy.service` (default 4096).";
      };

      user = lib.mkOption {
        type = lib.types.str;
        default = "aos-net-proxy";
        description = "Dedicated unprivileged host user running `aos-net-proxy`.";
      };

      uid = lib.mkOption {
        type = lib.types.int;
        default = 962;
        description = "Numeric UID for the `aos-net-proxy` user.";
      };

      group = lib.mkOption {
        type = lib.types.str;
        default = "aos-net-proxy";
        description = "Dedicated unprivileged host group for `aos-net-proxy`.";
      };

      gid = lib.mkOption {
        type = lib.types.int;
        default = 962;
        description = "Numeric GID for the `aos-net-proxy` group.";
      };
    };

    sandboxes = lib.mkOption {
      type = lib.types.attrsOf sandboxSubmodule;
      default = {};
      description = "Declarative host-managed sandboxes reconciled through the native `aos.abilities.sandbox.operations.ensure` ability.";
    };

    _resolvedSandboxBases = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = {};
      internal = true;
      description = "Host-time pre-evaluated sandbox base root tree store paths resolved from `packages`/`modules`.";
    };

    _resolvedSandboxConfigModules = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf configModuleSubmodule);
      default = {};
      internal = true;
      description = "Resolved inline host-layered config modules read from `configFiles` and `configuration`.";
    };
  };
}
