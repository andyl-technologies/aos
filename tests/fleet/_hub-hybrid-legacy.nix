# Preserve the historical same-machine and separate-PostgreSQL qualification.
# The External direct fixture has a separate genuine operator/API entry point.
{
  channelReceiptKey,
  containerPublicationInputs,
  databaseUrl,
  fixture,
  managedFixtureModules,
  nativeOriginUrl,
  nextPublication,
  parityRouteKeys,
  pkgs,
  processSampler,
  publication,
  qualificationDriver,
  qualificationKeys,
  releasePublicationKeys,
  releaseReceiptKey,
  secretVersionManifest,
  serverCertificate,
  serverPrivateKey,
  storageKey,
  workerDist,
  workerOptions,
  workerRunner,
}:
# python
''
  LEGACY_AOS_HUB_PKG = ${builtins.toJSON "${pkgs.aos-hub}"}
  LEGACY_AOS_HUB_WORKER_DIST = ${builtins.toJSON "${pkgs.aos-hub-worker-dist}"}
  LEGACY_AOS_PKG = ${builtins.toJSON "${pkgs.aos}"}
  LEGACY_CHANNEL_RECEIPT_KEY = ${builtins.toJSON "${channelReceiptKey}"}
  LEGACY_CONTAINER_PUBLICATION_INPUTS = ${builtins.toJSON "${containerPublicationInputs}"}
  LEGACY_COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
  LEGACY_DATABASE_URL = ${builtins.toJSON "${databaseUrl}"}
  LEGACY_GAWK_PKG = ${builtins.toJSON "${pkgs.gawk}"}
  LEGACY_GIT_PKG = ${builtins.toJSON "${pkgs.git}"}
  LEGACY_HELPER_V1 = ${builtins.toJSON "${fixture.helperV1}"}
  LEGACY_HELPER_V2 = ${builtins.toJSON "${fixture.helperV2}"}
  LEGACY_JQ_PKG = ${builtins.toJSON "${pkgs.jq}"}
  LEGACY_MANAGED_FIXTURE_MODULES = ${builtins.toJSON "${managedFixtureModules}"}
  LEGACY_MINIFLARE_PKG = ${builtins.toJSON "${pkgs.miniflare}"}
  LEGACY_NATIVE_ORIGIN_URL = ${builtins.toJSON "${nativeOriginUrl}"}
  LEGACY_NEXT_PUBLICATION_PROJECT = ${builtins.toJSON "${nextPublication.project}"}
  LEGACY_NGINX_PKG = ${builtins.toJSON "${pkgs.nginx}"}
  LEGACY_NIX_PKG = ${builtins.toJSON "${pkgs.nix}"}
  LEGACY_NODEJS_PKG = ${builtins.toJSON "${pkgs.nodejs}"}
  LEGACY_OPENSSH_PKG = ${builtins.toJSON "${pkgs.openssh}"}
  LEGACY_PARITY_ROUTE_KEYS = ${builtins.toJSON "${parityRouteKeys}"}
  LEGACY_PROBE_PUBLIC_KEY = ${builtins.toJSON "${fixture.probePublicKey}"}
  LEGACY_PROCESS_SAMPLER = ${builtins.toJSON "${processSampler}"}
  LEGACY_PUBLICATION_PROJECT = ${builtins.toJSON "${publication.project}"}
  LEGACY_PYTHON3_PKG = ${builtins.toJSON "${pkgs.python3}"}
  LEGACY_QUALIFICATION_DRIVER = ${builtins.toJSON "${qualificationDriver}"}
  LEGACY_QUALIFICATION_KEYS = ${builtins.toJSON "${qualificationKeys}"}
  LEGACY_RELEASE_PUBLICATION_KEYS = ${builtins.toJSON "${releasePublicationKeys}"}
  LEGACY_RELEASE_RECEIPT_KEY = ${builtins.toJSON "${releaseReceiptKey}"}
  LEGACY_SECRET_VERSION_MANIFEST = ${builtins.toJSON "${secretVersionManifest}"}
  LEGACY_SERVER_CERTIFICATE = ${builtins.toJSON "${serverCertificate}"}
  LEGACY_SERVER_PRIVATE_KEY = ${builtins.toJSON "${serverPrivateKey}"}
  LEGACY_SQLITE_PKG = ${builtins.toJSON "${pkgs.sqlite}"}
  LEGACY_STORAGE_KEY = ${builtins.toJSON "${storageKey}"}
  LEGACY_SYSTEMD_PKG = ${builtins.toJSON "${pkgs.systemd}"}
  LEGACY_TAR_PKG = ${builtins.toJSON "${pkgs.tar}"}
  LEGACY_UTIL_LINUX_PKG = ${builtins.toJSON "${pkgs.util-linux}"}
  LEGACY_WORKER_DIST = ${builtins.toJSON "${workerDist}"}
  LEGACY_WORKER_DIST_SRC = ${builtins.toJSON "${workerDist.src}"}
  LEGACY_WORKER_OPTIONS = ${builtins.toJSON "${workerOptions}"}
  LEGACY_WORKER_RUNNER = ${builtins.toJSON "${workerRunner}"}
  LEGACY_WORKERD_SOURCE_PKG = ${builtins.toJSON "${pkgs.workerd-source}"}
''
+ builtins.readFile ./_hub-index-parity.py
+ builtins.readFile ./_hub-runtime-parity.py
+ builtins.readFile ./_hub-hybrid-legacy.py
