##! Declarative options for the Terrane content-addressed tree store daemon suite (`aos.terrane.*`).
{
  config,
  lib,
  options,
  ...
}: {
  options.aos.terrane = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable the Terrane content-addressed tree store daemon suite.";
    };

    storeKind = lib.mkOption {
      type = lib.types.enum ["directory" "bucket" "gateway"];
      default = "directory";
      description = "Home tier store kind written into `/etc/terrane/config.toml`.";
    };

    storeLocation = lib.mkOption {
      type = lib.types.str;
      default = "file:///var/lib/terrane/store";
      description = "Home tier store URL matching `storeKind` (`file:///...`, `s3://...`/`gs://...`, or `https://...`).";
    };

    issuers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Unique 64-character lowercase hexadecimal 32-byte Ed25519 issuer public keys.";
    };

    ipcDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/terrane";
      description = "Clean absolute directory for Unix-domain sockets shared by host daemons.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional clean absolute path to a systemd EnvironmentFile (for example S3/R2/GCS credentials) passed to `terraned`, `terrane-gc`, `terrane-compact`, and `terrane-cached`.";
    };

    extraTiers = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule {
        options = {
          kind = lib.mkOption {
            type = lib.types.enum ["directory" "shared" "bucket" "gateway"];
            description = "Read-through tier store kind (`Terrane.Config.StoreKind`).";
          };

          location = lib.mkOption {
            type = lib.types.str;
            description = "Read-through tier store URL matching `kind` (`file:///...`, `s3://...`/`gs://...`, or `https://...`).";
          };
        };
      });
      default = [];
      description = "Additional read-through `[[tiers]]` (`home = false`) ordered ahead of the `home = true` tier in `/etc/terrane/config.toml`.";
    };

    exposures = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule {
        options = {
          surface = lib.mkOption {
            type = lib.types.enum ["mount" "image" "nix" "reapi" "oci" "actions"];
            description = "Exposure interface kind (`Terrane.Config.SurfaceKind`).";
          };

          view = lib.mkOption {
            type = lib.types.str;
            description = "View target (`REF[:SUBDIR]` or `COMMIT[:SUBDIR]`).";
          };

          domain = lib.mkOption {
            type = lib.types.str;
            default = "public";
            description = "Disclosure domain served by this exposure (`public` or a private domain name).";
          };

          endpoint = lib.mkOption {
            type = lib.types.str;
            description = "Clean absolute mount point for `mount`/`image`, or listening address/endpoint for protocol surfaces.";
          };

          reader = lib.mkOption {
            type = lib.types.enum ["pinned" "following"];
            default = "following";
            description = "Whether readers see one pinned commit or follow a moving ref (`Terrane.Surface.ReaderMode`).";
          };

          writer = lib.mkOption {
            type = lib.types.nullOr (lib.types.enum ["manual" "onFsync"]);
            default = null;
            description = "Writer publication mode (`manual` or `onFsync`), or `null` for a read-only exposure.";
          };

          tokenFile = lib.mkOption {
            type = lib.types.str;
            description = "Clean absolute path to the mode-`0600` token+holder-key bundle file.";
          };

          retention = lib.mkOption {
            type = lib.types.nullOr lib.types.int;
            default = null;
            description = "Optional positive retention age in seconds (valid only for expiring cache surfaces `nix`, `reapi`, `oci`, and `actions`).";
          };

          selector = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional structured provenance selector specification for unified catalog routing.";
          };

          freshness = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional snapshot freshness mode (`monotonic` or `strict:<seconds>`).";
          };

          quotaBytes = lib.mkOption {
            type = lib.types.nullOr lib.types.int;
            default = null;
            description = "Optional positive byte quota enforced during compaction retention (valid only for expiring cache surfaces `nix`, `reapi`, `oci`, and `actions`).";
          };
        };
      });
      default = [];
      description = "Protocol and mount `[[exposures]]` rendered into `/etc/terrane/config.toml` matching `Terrane.Config.Exposure`.";
    };

    timing = {
      writerTtl = lib.mkOption {
        type = lib.types.int;
        default = 3600;
        description = "Maximum active WAL writer session TTL in seconds (`Terrane.Collect.Catalog.CatalogTiming.writerTtl`).";
      };

      readerTtl = lib.mkOption {
        type = lib.types.int;
        default = 3600;
        description = "Maximum reader manifest/hotcache snapshot TTL in seconds (`Terrane.Collect.Catalog.CatalogTiming.readerTtl`).";
      };

      listLag = lib.mkOption {
        type = lib.types.int;
        default = 3600;
        description = "Upper bound on object-store listing visibility lag in seconds.";
      };

      grace = lib.mkOption {
        type = lib.types.int;
        default = 86400;
        description = "Minimum grace period in seconds before unreachable packs or metadata may be tombstoned (must satisfy `writerTtl + 2 * listLag < grace` and `readerTtl + 2 * listLag < grace`).";
      };

      variantTtl = lib.mkOption {
        type = lib.types.int;
        default = 2592000;
        description = "Maximum retention window in seconds for superseded variants and tombstones.";
      };
    };

    gateway = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable the `terraned` HTTP gateway service when `aos.terrane.enable` is true.";
      };

      address = lib.mkOption {
        type = lib.types.str;
        default = "127.0.0.1:8443";
        description = "Listening address for `terraned`.";
      };

      tlsCert = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean absolute path to the gateway TLS certificate.";
      };

      tlsKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean absolute path to the gateway TLS private key.";
      };

      maxPack = lib.mkOption {
        type = lib.types.int;
        default = 134217728;
        description = "Maximum accepted pack upload size in bytes.";
      };

      defaultSelector = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional default provenance selector specification applied when requests omit `Terrane-Selector`.";
      };

      maxScanLimit = lib.mkOption {
        type = lib.types.int;
        default = 1000;
        description = "Maximum number of catalog entries returned per `catalogScan` page.";
      };

      accessTouchTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a token bundle used to emit authenticated `ns = \"access\"` LRU touch entries.";
      };

      surfaceBearerTokens = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a JSON file defining opt-in `Authorization: Bearer` rules for stock protocol surface clients.";
      };

      reapiUnixSocket = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean absolute Unix-domain socket path in a dedicated subdirectory (e.g. `/run/terraned/reapi/reapi.sock`) where `terraned` exposes HTTP/2 gRPC REAPI v2 with Bazel `:authority` normalization.";
      };

      reapiUnixMode = lib.mkOption {
        type = lib.types.str;
        default = "0660";
        description = "Octal permission mode applied to `reapiUnixSocket` (world permission bits are forbidden; defaults to `0660`).";
      };

      reapiUnixGroup = lib.mkOption {
        type = lib.types.str;
        default = "terrane-reapi";
        description = "Host group owning the dedicated `reapiUnixSocket` parent directory (`2750`) and socket (defaults to `terrane-reapi`, GID 426).";
      };

      reapiUnixAllowedUids = lib.mkOption {
        type = lib.types.listOf lib.types.int;
        default =
          [0]
          ++ lib.optional (
            (options.aos ? sandbox)
            && config.aos.sandbox.enable
            && config.aos.sandbox.netProxy.enable
            && config.aos.sandbox.netProxy.terraneReapiSocket != null
          )
          config.aos.sandbox.netProxy.uid;
        defaultText = lib.literalExpression "[0] (plus `aos.sandbox.netProxy.uid` when `aos-net-proxy` targets the Terrane REAPI socket)";
        description = "Host UIDs authorized via `SO_PEERCRED` to connect to `reapiUnixSocket`.";
      };

      reapiUnixAllowedGids = lib.mkOption {
        type = lib.types.listOf lib.types.int;
        default = [];
        description = "Optional host GIDs authorized via `SO_PEERCRED` to connect to `reapiUnixSocket`.";
      };

      reapiDomainTokens = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = {};
        example = {
          "private/team-a" = "/etc/terrane/reapi-team-a.token";
        };
        description = "Optional per-domain REAPI `TokenBundle` file paths passed to `terraned` via `--reapi-domain-token <domain>=<path>` for durable multi-domain REAPI WAL persistence.";
      };

      environmentFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a role-scoped systemd `EnvironmentFile` carrying `CreateOnly` object-store credentials exclusively for `terraned`.";
      };

      memoryMax = lib.mkOption {
        type = lib.types.str;
        default = "1G";
        description = "Systemd cgroup `MemoryMax` limit for `terraned.service`.";
      };
    };

    catalog = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Render `[catalog]` verification keys, compaction lease policy, quorum rules, and store routes into `/etc/terrane/config.toml`.";
      };

      catalogId = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "32-character lowercase hexadecimal 16-byte catalog UUID (`STORE.catalog_id`).";
      };

      snapshotKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Non-empty list of unique 64-character lowercase hexadecimal Ed25519 Snapshot authority public keys.";
      };

      tsKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Non-empty list of unique 64-character lowercase hexadecimal Ed25519 Timestamp authority public keys.";
      };

      compactLeaseTerm = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Per-domain compaction lease term in seconds (`0 < compactLeaseMargin < compactLeaseTerm`).";
      };

      compactLeaseMargin = lib.mkOption {
        type = lib.types.int;
        default = 30;
        description = "Per-domain compaction lease `CLOCK_BOOTTIME` safety margin in seconds (`0 < compactLeaseMargin < compactLeaseTerm`).";
      };

      minFreshness = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional minimum positive strict snapshot freshness ceiling in seconds (`Terrane.Config.CatalogConfig.minFreshness`).";
      };

      quorumRules = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule {
          options = {
            labelKey = lib.mkOption {
              type = lib.types.str;
              description = "Endorsement label key.";
            };
            labelValue = lib.mkOption {
              type = lib.types.str;
              description = "Endorsement label value.";
            };
            authorizedEndorsers = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              description = "Unique 64-character lowercase hexadecimal Ed25519 endorser public keys.";
            };
            threshold = lib.mkOption {
              type = lib.types.int;
              description = "Minimum distinct endorser signatures required (`1 <= threshold <= len(authorizedEndorsers)`).";
            };
          };
        });
        default = [];
        description = "Quorum endorsement rules (`[[catalog.quorumRules]]`).";
      };

      routes = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule {
          options = {
            prefix = lib.mkOption {
              type = lib.types.str;
              description = "Object key prefix routed to this backend credential.";
            };
            cred = lib.mkOption {
              type = lib.types.str;
              description = "Credential profile identifier for this prefix.";
            };
            bucket = lib.mkOption {
              type = lib.types.str;
              description = "Bucket identifier for this prefix.";
            };
            mode = lib.mkOption {
              type = lib.types.enum ["readWrite" "createSwap" "createOnly" "readOnly"];
              description = "Required `OpenMode` capability for this prefix.";
            };
          };
        });
        default = [];
        description = "Prefix-scoped store routes (`[[catalog.routes]]`).";
      };
    };

    compactor = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the non-deleting `terrane-compact` L0 WAL to L1 catalog compactor service (UID 425).";
      };

      holder = lib.mkOption {
        type = lib.types.str;
        default = "terrane-compact";
        description = "Operator-facing holder prefix written into `<domain>/leases/compact`.";
      };

      snapshotKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean non-root absolute path to the Snapshot authority Ed25519 signing seed file (readable only by UID 425).";
      };

      tsKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean non-root absolute path to the Timestamp authority Ed25519 signing seed file (must differ from `snapshotKeyFile`).";
      };

      pollSeconds = lib.mkOption {
        type = lib.types.int;
        default = 60;
        description = "Polling interval in seconds between compaction and timestamp-refresh ticks.";
      };

      timestampTtl = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Short-TTL signed Timestamp validity duration in seconds.";
      };

      bloomBits = lib.mkOption {
        type = lib.types.int;
        default = 65536;
        description = "Hotcache Bloom filter size in bits.";
      };

      trustedTouchWriters = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [];
        description = "Distinct non-empty writer token IDs trusted to emit `ns = \"access\"` LRU touches.";
      };

      environmentFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a role-scoped systemd `EnvironmentFile` carrying `CreateSwap` object-store credentials exclusively for `terrane-compact`.";
      };

      memoryMax = lib.mkOption {
        type = lib.types.str;
        default = "1G";
        description = "Systemd cgroup `MemoryMax` limit for `terrane-compact.service`.";
      };
    };

    gc = {
      holder = lib.mkOption {
        type = lib.types.str;
        default = "terrane-gc";
        description = "Operator-facing holder prefix written into `gc/lease`.";
      };

      leaseTerm = lib.mkOption {
        type = lib.types.int;
        default = 300;
        description = "Collector lease term in seconds (`0 < leaseMargin < leaseTerm`).";
      };

      leaseMargin = lib.mkOption {
        type = lib.types.int;
        default = 30;
        description = "Collector lease `CLOCK_BOOTTIME` safety margin in seconds (`0 < leaseMargin < leaseTerm`).";
      };

      sweepSeconds = lib.mkOption {
        type = lib.types.int;
        default = 600;
        description = "Default sweep interval in seconds rendered into `[gc].sweepSeconds`.";
      };
    };

    collector = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the `terrane-gc` garbage collector service.";
      };

      intervalSecs = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional legacy override for `aos.terrane.gc.sweepSeconds` (sleep interval in seconds between `terrane-gc` collection cycles).";
      };

      environmentFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a role-scoped systemd `EnvironmentFile` carrying `ReadWrite` object-store credentials exclusively for `terrane-gc`.";
      };

      memoryMax = lib.mkOption {
        type = lib.types.str;
        default = "1G";
        description = "Systemd cgroup `MemoryMax` limit for `terrane-gc.service`.";
      };
    };

    cache = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the paired `terrane-cached` and `terrane-seal` host cache daemons.";
      };

      directory = lib.mkOption {
        type = lib.types.str;
        default = "/var/cache/terrane";
        description = "Clean absolute host cache root directory.";
      };

      limit = lib.mkOption {
        type = lib.types.int;
        default = 68719476736;
        description = "Maximum host cache size in bytes.";
      };

      grace = lib.mkOption {
        type = lib.types.int;
        default = 600;
        description = "Seconds an unleased host cache entry is retained before eviction.";
      };

      projectId = lib.mkOption {
        type = lib.types.int;
        default = 422;
        description = "Nonzero ext4 project quota identifier bound to `cache.directory` during root pre-start setup.";
      };

      environmentFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional clean non-root absolute path to a role-scoped systemd `EnvironmentFile` carrying `ReadOnly` object-store credentials exclusively for `terrane-cached`.";
      };

      memoryMax = lib.mkOption {
        type = lib.types.str;
        default = "512M";
        description = "Systemd cgroup `MemoryMax` limit for `terrane-cached.service`.";
      };

      sealMemoryMax = lib.mkOption {
        type = lib.types.str;
        default = "256M";
        description = "Systemd cgroup `MemoryMax` limit for `terrane-seal.service`.";
      };

      domains = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule ({name, ...}: {
          options = {
            domain = lib.mkOption {
              type = lib.types.str;
              description = "Disclosure domain name (`public` or `private/<name>`) served by this isolated `(terrane-cached, terrane-seal)` pair.";
            };

            directory = lib.mkOption {
              type = lib.types.str;
              default = "/var/cache/terrane-${name}";
              description = "Clean non-root absolute host cache root directory dedicated to this domain (must never nest inside another cache directory).";
            };

            limit = lib.mkOption {
              type = lib.types.int;
              default = 68719476736;
              description = "Maximum domain host cache size in bytes.";
            };

            grace = lib.mkOption {
              type = lib.types.int;
              default = 600;
              description = "Seconds an unleased domain cache entry is retained before eviction.";
            };

            maxInodes = lib.mkOption {
              type = lib.types.int;
              default = 1048576;
              description = "Maximum inode quota rendered into `[[caches]]` for this domain cache.";
            };

            projectId = lib.mkOption {
              type = lib.types.int;
              description = "Nonzero ext4 project quota identifier unique to this disclosure domain cache root.";
            };

            tokenFile = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Optional clean non-root absolute path to the domain bearer token bundle rendered into `[[caches]]`.";
            };

            environmentFile = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Optional clean non-root absolute path to a role-scoped systemd `EnvironmentFile` carrying `ReadOnly` object-store credentials exclusively for `terrane-cached-<slug>`.";
            };

            extraTiers = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [];
              description = "Read-only local `--tier` directories dedicated exclusively to this domain (must never be shared across distinct domains).";
            };

            memoryMax = lib.mkOption {
              type = lib.types.str;
              default = "512M";
              description = "Systemd cgroup `MemoryMax` limit for `terrane-cached-<slug>.service`.";
            };

            sealMemoryMax = lib.mkOption {
              type = lib.types.str;
              default = "256M";
              description = "Systemd cgroup `MemoryMax` limit for `terrane-seal-<slug>.service`.";
            };
          };
        }));
        default = {};
        description = "Per-domain isolated `(terrane-cached, terrane-seal)` daemon pairs keyed by slug (e.g. `public`, `private-team-a`), rendered as `[[caches]]` in `/etc/terrane/config.toml` with sockets under `<ipcDir>/domains/<slug>/{cache,seal}.sock` and sibling roots `/var/cache/terrane-<slug>`.";
      };
    };

    fuseMount = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable the unprivileged network-less `terrane-fuse` read-only mount server.";
      };

      indexPath = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean absolute path to the validated binary structural index served by `terrane-fuse`.";
      };

      mountpoint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Clean absolute mountpoint directory attached by `terrane-fuse`.";
      };

      mode = lib.mkOption {
        type = lib.types.enum ["pinned" "following"];
        default = "pinned";
        description = "Reader mode for `terrane-fuse`: `pinned` serves one immutable index, while `following` reloads replacements on `SIGHUP` via atomic `MOVE_MOUNT_BENEATH` swap.";
      };

      leaseId = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        description = "Optional explicit host-cache lease identifier; when null, `terrane-fuse` acquires and releases its own lease automatically.";
      };

      requireVerity = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require kernel fs-verity protection (`--require-verity`) on `fuseMount.indexPath` before serving.";
      };

      memoryMax = lib.mkOption {
        type = lib.types.str;
        default = "256M";
        description = "Systemd cgroup `MemoryMax` limit for `terrane-fuse.service`.";
      };
    };
  };
}
