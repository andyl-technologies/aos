# Operate AOS Hub

AOS Hub hosts AOS package registries and binary caches. It provides a web
console for people, an HTTP API for automation, and the Git- and Nix-compatible
surfaces consumed by AOS tools.

The same application is available in three deployment modes:

| Deployment mode | State | Storage | Best fit |
| --- | --- | --- | --- |
| [Native-Only](native.md) | SQLite or PostgreSQL (`--database-url-file`) | Local filesystem or S3-compatible storage | AOS systems, private infrastructure, and self-hosted deployments where you operate the host |
| [Native + Workers Hybrid](direct-upload.md) | Native PostgreSQL/SQLite authoritative control plane | Cloudflare R2 / S3 with Worker-fronted direct uploads & edge delivery | Production deployments combining Native SQL authority with global Cloudflare edge delivery and bounded direct uploads |
| [Workers-Only](cloudflare.md) | SQLite in a `HubDb` Durable Object | Cloudflare R2, with KV as a session/hot-state cache and Queue for deferred jobs | Fully Cloudflare-operated deployments requiring no VM or metal host |

All three modes serve the web interface, Connect-JSON HTTP API, registry facade,
OCI Distribution surface, and managed publish path. Administration of
organizations, registries, bindings, topology, and IAM uses the shared
`aos hub` CLI, Connect API, and web console across every mode; local `aos-hub`
handles server startup, database initialization and recovery, on-demand
indexing, and `aos-hub worker` Cloudflare deployment commands.

The Worker does not make every Hub request edge-local. Static assets and
cacheable public registry reads can be served at the edge; every other request
is answered from one authoritative database. The
[Hub engineering documentation](../../engineering/hub/README.md) describes that
execution model.

## Start here

Follow these in order for a first deployment:

1. [Run a local Hub](quickstart.md) creates a signed demo registry and gets a
   working server on localhost.
2. [Trust an internal AOS Hub deployment](trust.md) defines signing authority,
   client bootstrap, hosted-key tradeoffs, access boundaries, and recovery.
   Read it before choosing where keys and credentials live.
3. Deploy one form: [Deploy the native server](native.md) covers
   initialization, service configuration, TLS, and storage;
   [Deploy to Cloudflare](cloudflare.md) covers the packaged installer,
   resources, secrets, updates, domains, email, and observability.
4. [Operate AOS Hub in production](production.md) covers topology, TLS,
   identity, backup and recovery, storage retention, monitoring, upgrades, and
   incidents.
5. [Operate an AOS package registry](../registry/) covers producer keys,
   releases, uploads, channels, and incident response.

Use these as reference once the Hub is running:

- [Use the web interface](web.md) covers browsing, sign-in, and the console.
- [Choose the right CLI](cli.md) distinguishes the local `aos-hub` command
  from the remote `aos hub` client.
- [Use the API](api.md) covers transport, authentication, and stable endpoint
  patterns.
- [Set up a delivery destination](delivery.md) connects existing CDN and storage
  infrastructure through reviewed setup, verification, and activation.
- [Qualify and activate hybrid direct uploads](direct-upload.md) covers the
  Native + Workers Hybrid deployment, direct-upload qualification, and
  activation.
- [Review direct-upload qualification evidence](direct-upload-review.md) covers
  preparing and signing independent direct-upload qualification artifacts.
- [Bootstrap external authority qualification](authority-bootstrap.md) exports
  reviewed SQL metadata and hydrates current binding credentials through the
  protected Worker control interface.
- [Serve OCI containers](oci-containers.md) covers Docker, Podman, nerdctl, and
  ORAS workflows, rollout gates, and pull and push behavior; the
  [OCI GC runbook](oci-gc.md) covers container administration and garbage
  collection.
- [Hub engineering documentation](../../engineering/hub/README.md) explains
  the runtime, hybrid topology, tenancy, surface topology, delivery, and
  retention model.

## Native runtime ability documents

A runtime ability document is the generated reference for a package's module
options and operations, or a desired package transaction; see
[runtime abilities](../aos/runtime-abilities.md).

The [runtime ability viewer](web.md#inspect-native-runtime-ability-documents)
browses generated module references and deferred transactions, including package
relationships and desired execution paths. Imported artifacts use the
stateless viewer. Published native references also appear in authenticated
release search and package pages with exact release and document-digest pins.
See the [documentation API](api.md#read-native-release-documentation) and
[CLI examples](cli.md#read-published-native-documentation).
