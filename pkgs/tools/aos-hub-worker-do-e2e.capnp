using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "main", worker = .mainWorker),
    (name = "egress-fixture", worker = .egressFixtureWorker),
    (name = "state-fixture", worker = .stateFixtureWorker),
    (name = "do-disk", disk = (path = "do-storage", writable = true)),
  ],
  sockets = [
    (name = "http", address = "127.0.0.1:8799", http = (), service = "main"),
    (name = "oci-private", address = "127.0.0.1:8800", http = (), service = "main"),
  ],
);

const mainWorker :Workerd.Worker = (
  modules = [
    (name = "shim.mjs", esModule = embed "shim.mjs"),
    (name = "index.wasm", wasm = embed "index.wasm"),
  ],
  compatibilityDate = "2024-09-09",
  compatibilityFlags = ["nodejs_compat"],
  globalOutbound = "egress-fixture",
  cacheApiOutbound = "state-fixture",
  durableObjectNamespaces = [
    (className = "HubDb", uniqueKey = "hubdb-key", enableSql = true),
    (className = "CoordinatorObject", uniqueKey = "coord-key"),
    (className = "HubControlShard", uniqueKey = "control-shard-key"),
    (className = "HubTenantShard", uniqueKey = "tenant-shard-key"),
    (className = "HubRegistryShard", uniqueKey = "registry-shard-key"),
    (className = "HubCacheShard", uniqueKey = "cache-shard-key"),
  ],
  durableObjectStorage = (localDisk = "do-disk"),
  bindings = [
    (name = "HUB_DB", durableObjectNamespace = "HubDb"),
    (name = "COORDINATOR", durableObjectNamespace = "CoordinatorObject"),
    (name = "HUB_CONTROL_SHARDS", durableObjectNamespace = "HubControlShard"),
    (name = "HUB_TENANT_SHARDS", durableObjectNamespace = "HubTenantShard"),
    (name = "HUB_REGISTRY_SHARDS", durableObjectNamespace = "HubRegistryShard"),
    (name = "HUB_CACHE_SHARDS", durableObjectNamespace = "HubCacheShard"),
    (name = "SESSIONS", kvNamespace = "state-fixture"),
    (name = "HUB_JWT_SECRET", text = "e2e-jwt-secret"),
    (name = "HUB_SEAL_KEY", text = "0000000000000000000000000000000000000000000000000000000000000000"),
    (name = "HUB_EXTERNAL_URL", text = "http://127.0.0.1:8799"),
    (name = "HUB_DEPLOYMENT_ID", text = "workerd-e2e-deployment"),
    (name = "HUB_OCI_PULL_ENABLED", text = "true"),
    (name = "HUB_OCI_PUSH_ENABLED", text = "true"),
    (name = "HUB_OCI_VERIFIED_PUBLICATION_ENABLED", text = "true"),
    (name = "HUB_OCI_ADMINISTRATION_ENABLED", text = "true"),
    (name = "HUB_OCI_GC_ENABLED", text = "true"),
  ],
);

const egressFixtureWorker :Workerd.Worker = (
  modules = [
    (name = "fixture.mjs", esModule = embed "fixture.mjs"),
  ],
  compatibilityDate = "2024-09-09",
);

const stateFixtureWorker :Workerd.Worker = (
  modules = [
    (name = "state-fixture.mjs", esModule = embed "state-fixture.mjs"),
  ],
  compatibilityDate = "2024-09-09",
);
