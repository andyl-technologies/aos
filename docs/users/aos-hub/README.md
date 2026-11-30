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
handles server startup, database initialization/recovery, and `aos-hub worker`
Cloudflare deployment commands.

The Worker does not make every Hub request edge-local. Static assets and
cacheable public facade reads can be served at the edge. Other requests run in
resource-affine control, tenant, registry, or cache execution objects; those
objects send only short transactions to the single authoritative `HubDb`
SQLite object. Cross-resource constraints remain atomic, while request parsing,
response construction, and provider I/O no longer serialize behind unrelated
resources.

## Start here

- [Run a local Hub](quickstart.md) creates a signed demo registry and gets a
  working server on localhost.
- [Use the web interface](web.md) covers browsing, sign-in, and the management
  console.
- [Set up a delivery destination](delivery.md) connects existing CDN and storage
  infrastructure through reviewed setup, verification, and activation.
- [Use the API](api.md) covers transport, authentication, and stable endpoint
  patterns.
- [Choose the right CLI](cli.md) distinguishes local operator commands from
  the remote API client.
- [Trust an internal AOS Hub deployment](trust.md) defines signing authority,
  client bootstrap, hosted-key tradeoffs, access boundaries, and recovery.
- [Operate an AOS package registry](../registry/) covers producer keys,
  releases, uploads, channels, and incident response.
- [Deploy the native server](native.md) covers initialization, service
  configuration, storage, backup, and monitoring.
- [Operate AOS Hub in production](production.md) covers topology, TLS,
  identity, recovery, storage retention, monitoring, upgrades, and incidents.
- [Deploy to Cloudflare](cloudflare.md) covers the packaged installer,
  Workers-Only vs Hybrid topology, resources, secrets, updates, domains, email,
  and observability.
- [Qualify and activate hybrid direct uploads](direct-upload.md) covers the
  Native + Workers Hybrid deployment, direct-upload qualification, and
  activation.
- [Review direct-upload qualification evidence](direct-upload-review.md) covers
  preparing and signing independent direct-upload qualification artifacts.
- [Bootstrap external authority qualification](authority-bootstrap.md) exports
  reviewed SQL metadata and hydrates current binding credentials through the
  protected Worker control interface.
- [OCI container registry compatibility](oci-containers.md) covers Docker,
  Podman, nerdctl, and ORAS workflows and server rollout gates.

## Native runtime ability documents

The [runtime ability viewer](web.md#inspect-native-runtime-ability-documents)
browses generated module references and deferred transactions, including package
relationships and desired execution paths. Imported artifacts use the
stateless viewer. Published native references also appear in authenticated
release search and package pages with exact release and document-digest pins.
See the [documentation API](api.md#read-native-release-documentation) and
[CLI examples](cli.md#read-published-native-documentation).
