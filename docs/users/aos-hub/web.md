# Use the AOS Hub web interface

Every Hub page is rendered on the server: public registry browsing, sign-in and
account security, and the management pages, called "the console" throughout
these guides. Pages work without JavaScript, except for the features that only
a script can offer: passkeys, browser uploads, live suggestions, and the search
palette. Public registry pages can be read anonymously. Account, organization,
project, registry, and instance changes require a signed-in account with
permission on the relevant scope.

## Browse published data

Registry URLs use the organization and registry name as a slug. For a registry
named `cdn` in the `acme` organization:

| Page | Path |
| --- | --- |
| Registry home | `/acme/cdn/` |
| Packages | `/acme/cdn/-/packages` |
| Package detail | `/acme/cdn/-/packages/<name>` |
| Native documentation | `/acme/cdn/-/docs` |
| Native reference detail | `/acme/cdn/-/docs/<name>/<version>/<platform>?release=<release>&digest=<sha256>` |
| Channels | `/acme/cdn/-/channels` |
| Channel detail | `/acme/cdn/-/channels/<name>` |
| Releases | `/acme/cdn/-/releases` |
| System images | `/acme/cdn/-/images` |
| Release comparison | `/acme/cdn/-/releases?from=<release>&to=<release>` |
| Registry health | `/acme/cdn/-/health` |

**Search** in the page header, or `/-/search?q=<text>`, finds registries,
packages, caches, and organizations across the Hub by name. Results include only
what you may open, so sign in to search private resources. Type at least two
characters.

Packages, Docs, Images, and Containers show one exact release at a time. The
release selector offers each channel's current target, the newest releases,
and the selected release; the Releases page lists every publication. The jump
field accepts a version, a commit, or a channel name such as `stable` and
redirects to the exact version, so a copied link never drifts when a channel
moves. Unknown releases are not found rather than falling back to another
release.

The Docs page lists native package, option, and operation references generated
from ordinary module declarations. Search by text or select a kind; the page
shows up to 1,000 matching entries from the selected release. Each result opens
its exact package version and platform with the release and document digest in
the URL. Detail pages show option types, descriptions, and mutability, together
with operation inputs/results and links between operations and their owning
packages or base modules. Each owner lists exposed input/result contracts,
handled operations, and consumed operations configured by its effects. Follow
these links in either direction to inspect the selected handler owner. Complete
input/result contracts retain recursive fields and constraints. Generated
options have a dedicated table with owner links, types, descriptions,
read-only policy, and extensibility; hidden plumbing is omitted. The package
detail page embeds the same native reference.

Interfaces show their package or OS release owner and use that owner's release
version. Module requirements link each requesting owner to its dependency package
and preserve package version ranges and OS release requirements. These generated
declarations describe compatibility requirements; they are not a resolution
result or evidence of live execution. Plain module dependencies inherit their
package's version requirement; explicit immutable source pins remain valid.

Hub verifies the signed documentation directory and exact `options.json` bytes
before rendering a detail page. A package without a native documentation
artifact has no reference to browse. Private registry documentation requires
the same access as the registry's other published data.

The `/-/` segment keeps human-facing routes separate from the machine facade at
the registry root. Git objects, AOS releases and channels, Nix cache metadata,
and NARs therefore keep their native paths.

The Images page presents signed release encodings as end-user disk downloads,
including architecture, format, compatible target, size, checksum, and
verification state. Public downloads may use a ready CDN or direct delivery
route. Private downloads stay on the Hub origin so the signed-in browser can
authorize the exact disk bytes with its session cookie.

The Releases page opens with a support board: one tile per supported train,
newest train first, showing the train's `major.minor`, its LTS marker, its
newest release (a candidate counts for its train), "Until" and the end date
when the registry states one, and the channels targeting it. Trains that no longer
receive updates are not listed, and a train within ninety days of its end date
is highlighted. The registry's committed `[support]` policy decides; without
one, the newest two trains and any channel-targeted train count as supported.
Filters narrow the directory by major version, minor version, and status
(stable, candidate, edge, other prerelease, or long-term support when the
registry marks LTS trains).

A release page shows its notes, contents, and rollout. When the registry
serves a public release record for it, the page adds a Qualification section:
the result and admission time, the release class, the policy and authority,
the train's support statement at release, a table of every claim with its
required and achieved assurance, and provenance digests. The Hub shows the
section only after verifying the record's signed qualification envelope
against its trusted keys; the served registry remains the authority.

To see which packages were added, removed, or updated between two releases, use
**Compare releases** on the Releases page. A release page also links to its
changes since the previous release.

A channel page shows the target release, the minimum allowed release, and the
share of the 256 rollout partitions assigned, then the rollout bar and a
colour-coded map. The page labels partitions as buckets. Enter a host's bucket
to see which release it gets.

## Review unpublished release candidates

Maintainers with the registry's Publish permission use **Publishing** at
`/<org>/<registry>/-/settings/staged-releases`. Its candidate list is separate
from the public Releases, Packages, and Images pages. A candidate is the
console's name for an unpublished
[release stage](../registry/publishing.md#upload-an-unpublished-candidate): a portable
`aos.registry-stage/v1` revision, with an ordinary authoring branch, exact
prepared signed commit, object inventory, and withheld publication pointers.

Open **Review candidate** to inspect the branch, commit, uploaded bytes,
verified complete bytes, and missing-object progress. Readiness requires every
object to be verified; partial transfer progress alone is insufficient. Resume
the exact APR revision with the displayed command, replacing its registry
placeholder with your configured local alias for this Hub destination, or
upload an individual small object. A prepared next-revision JSON
file can be reviewed and saved with the current revision precondition;
concurrent changes require a fresh review.

A ready candidate is already signed. **Publish reviewed release** freezes the
exact revision and its reserved semver identity, then publishes those bytes;
the browser never needs a private signing key. Channel assignments remain a
separate operation. **Discard** requires the stage id and exact revision;
discarded and superseded candidate roots retain a 24-hour grace period.
Released and shared objects keep their other retention roots.

Default public catalogs and channels omit unpublished candidates. Direct refs,
digests, cache paths, and CDN URLs may expose uploaded bytes; stage hiding is a
publication boundary. See [release stages](../../engineering/registry/release-stages.md)
for the common APR, Hub, and filesystem contracts.

## Sign in and administer a Hub

Open `/login`. The page leads with a password where the Hub allows one and with
an email link otherwise. It also offers a passkey, and your organization's own
sign-in when any organization has set one up. If you followed a link to a
page that needs an account, you go there after signing in. A `?` mark beside a
term opens its explanation. The browser session is separate from the bearer
tokens used by API clients.

After signing in, use:

- `/-/account` for the current account: how you can sign in, what could make
  the account safer, your password, sessions, tokens, and roles;
- `/-/account/passkeys` to add, rename, or remove passkeys;
- the organization and instance settings under `/-/` for administrative work;
- `/<org>/<registry>/-/settings` for registry configuration.

Press `/` on any page to search registries, packages, caches, organizations,
and settings pages. Without JavaScript, use `/-/search`.

### Make a change

Every change follows the same steps:

1. Open the change from the page it affects. The form explains each field, and
   fields that name an existing resource suggest matching ones as you type.
2. Choose **Review**. The Hub checks the values, marks each problem beside its
   field, and shows what will change, what else is affected, and whether the
   change can be undone.
3. Apply the change. The Hub applies exactly what you reviewed. If somebody
   else changed the same resource in the meantime, it asks you to review again
   instead of overwriting their work.

Changes that are small and easy to undo skip the review page. Changes that
delete data or interrupt clients also ask you to type the name of the affected
resource. A long task, such as setting up a registry with storage and an
address, is split into steps, and you can go back without losing your answers.

### Registry settings

The registry **Overview** shows the committed name, description, homepage
introduction, default browser release, and release support policy. The registry
needs an indexed publication and a main copy before these can be edited.
Changing the committed name does not rename its URL or move it to another
organization or project.

**Edit details** prepares a change to `registry.toml` and shows the exact
difference. Applying it creates a draft, not a published change: the page shows
the `apr change merge` command a maintainer runs with a registry signing key.
The published details change only after that merge is published and indexed. If
another publication changes the indexed commit first, start the change again.

An empty introduction or description removes that text. An empty default
browser release restores automatic selection without changing package-manager
tracking. The support policy accepts TOML with `[default]` and `[trains]`
tables; keep it consistent with the release qualification contract. Clearing it
removes the explicit support policy.

Visibility, search-engine access and `llms.txt`, and trusted signing keys are
separate changes that take effect directly. Enter one public key per line as
`name:Ed25519:base64-public-key`. The review lists the keys being added or
removed. Trusted keys can also be supplied when creating a registry.

### Create resources

Resource lists show a create button when your role allows it. **Guided setup**
in the organization sidebar walks through creating a registry or cache, giving
it storage, and publishing it at an address. Deployment-wide storage, domains,
network policies, endpoints, and gateways are created the same way from the
instance settings at `/-/instance`. Who may create an organization is set by the
instance sign-up policy.

### Permissions

The console uses the same `aos.hub.v1` API operations, reviewed plan and apply
steps, and permission checks as the CLI. The sidebar lists only the pages your
role can use, and opening another page's address directly does not reveal it. An
organization you cannot read looks exactly like one that does not exist.

Permissions inherit down the scope tree, from the instance to an organization,
project, and registry. Roles are task-oriented rather than a simple ladder:
Admin manages organization settings, while Maintainer owns publishing,
channels, and keys. Owner has both sets of permissions; Developer and Viewer
are narrower roles.

The organization **Audit log** records membership, sign-in, visibility, and
similar changes. Some changes, such as creating access tokens, signing keys, or
storage credentials, are not recorded there.

### Delivery and storage

**Delivery** shows the address each kind of client currently uses and offers a
[guided setup](delivery.md). Its request explainer takes an address, an optional
machine path, and a client kind, and shows how the Hub would answer.

**Storage & replicas** draws where the content is stored, which copy accepts
writes, and the order in which copies are read. From there you can add a copy,
make another copy the main one, retire a copy, or delete it. Retiring and
deleting are separate steps, so a mistake can be corrected before data is
removed. Making another copy the main one requires that copy to be complete.

### Upload from the browser

A cache's **Objects** page and a registry's **Staged releases** page accept
files dragged from your computer. The browser checks and hashes the files
before sending them, shows progress for each one, and uploads large files in
parts. It never sends its Hub credential to a direct storage address. Keep the
page open until the upload finishes. An interrupted registry upload can be
continued by choosing the same files again; an interrupted cache upload starts
over. The panel also shows the equivalent command, which suits large or
automated uploads better.

### Members and invitations

The organization's **Members** page displays the paginated direct-membership
list (`IdentityService/ListMemberships`) alongside the invitation inventory.
**Invite a member** creates a reviewed pending invitation and displays its
full acceptance URL with a one-click copy button after apply; it does not
pre-create an account or membership. Deliver that link only to the intended
email. The invitee signs in as the exact matching address. The first visit
exchanges the URL credential for a short-lived, HttpOnly browser handoff and
redirects to a clean URL before showing navigation or login. Password,
magic-link, passkey, and SSO login all return to that clean acceptance page.
The page shows the role, where it applies, and when the invitation expires. If
the invitee is signed in with another address, or the invitation was used,
cancelled, or expired, the page lists the possible reasons and offers to switch
accounts. The invitee reviews and accepts it; the Hub then consumes the invitation and
creates the membership atomically. Member managers can cancel a pending
invitation from the same page. Accepted, cancelled, and expired invitations
remain visible as history.

### Single sign-on

The organization **Single sign-on** page manages one OIDC identity provider and its email
domains. Provider reads are redacted to a “client secret configured” state.
Saving or removing a provider first shows an immutable effects review and then
applies the exact reviewed revision. Leaving the client-secret field blank
preserves the current credential; checking the explicit **Clear client secret**
checkbox removes it to configure a public PKCE client.

Claiming a domain returns the TXT value to publish. **Verify DNS** also uses a
reviewed plan and performs the DNS lookup in the Hub; it cannot mark a domain
verified merely because an administrator clicked the button. Only a verified
domain participates in email-first SSO routing. Domain release is separately
reviewed and stops that routing. Rotating a challenge returns the domain to
pending state until the new value is published and verified.

## Browse a binary cache

Cache slugs share the top-level URL namespace with registries:

| Page | Path |
| --- | --- |
| Cache home | `/<cache>/-/` |
| Objects | `/<cache>/-/objects` |
| Object detail | `/<cache>/-/objects/<store-hash>` |
| Transitive closure | `/<cache>/-/closure/<store-hash>` |

A public cache also exposes its object list at `/<cache>/-/api/objects`.

## Use the simple JSON views

Read-only JSON views are available alongside the browse pages under canonical
`/{org}/{registry}/-/api/v1/` (and `/-/api/`) paths:

```text
/<org>/<registry>/-/api/v1/registry
/<org>/<registry>/-/api/v1/packages
/<org>/<registry>/-/api/v1/packages/<name>
/<org>/<registry>/-/api/v1/packages/<name>/options
/<org>/<registry>/-/api/v1/channels
/<org>/<registry>/-/api/v1/releases
```

Documentation, ability-graph, and option endpoints accept a Hub bearer token
for private registries (browser session cookies do not authenticate `/-/api/`
routes); the summary routes (`registry`, `packages`, `channels`, `releases`)
remain public-only. Use the [Connect HTTP API](api.md) for full authenticated
visibility, writes, and typed service methods.

## Authentication behavior

- Password sign-in is enabled by default and can be disabled in instance
  settings.
- Passkeys provide usernameless WebAuthn sign-in. They require JavaScript on
  the otherwise server-rendered sign-in page.
- Magic links are single-use and expire after 15 minutes. Opening one only
  shows which account it signs in; choose **Continue signing in** to finish.
  Mail scanners that open links therefore do not use them up. Native deployments
  currently log them; Worker deployments need Email Service or an HTTP relay
  for delivery.
- OIDC is configured per organization and uses authorization code with PKCE.
  The current implementation accepts RS256 ID tokens.
- Browser sessions use a secure, HTTP-only cookie. The defaults are seven days
  idle and 30 days absolute, with a 15-minute reauthentication window for
  sensitive work; the absolute lifetime cannot exceed 30 days.

The `aos hub login` device-code flow uses the same identity and authorization
state as browser sign-in; see the [CLI guide](cli.md).

## Inspect native runtime ability documents

Open `/-/runtime-abilities`, choose a JSON file or paste its contents, and select
**Inspect document**. The file picker reads locally; submitting sends the document
to the Hub for rendering. The Hub does not retain it. Browser import accepts up
to 2,796,199 bytes so encoded form data fits the shared 8 MiB request limit.

Use `options.json` from a native `documentationArtifact` to browse option types,
descriptions, operation inputs/results, and links between package/environment
owners and the operations they declare, handle, or configure. Import an
`aos.package.transaction` to see effects in execution order, with dependency
links, implementation programs, owners, lifetimes, exact selected inputs, and
desired revisions. Composition links identify child effects and the producers
of exported results. These identities describe the checked selected graph;
they do not prove a handler ran.

These are evaluated declarations and desired execution paths, not live state.
Imported documents do not authenticate a publisher. Published native references
also appear in the release Docs and package pages, where Hub verifies their
signed publication identity. See the [full guide](../aos/runtime-abilities.md)
and [inspection API](api.md#inspect-a-native-runtime-document).


Published release ability pages aggregate authenticated native declarations and
link each reference with its exact release and document digest. They show
operation contracts and definition owners. These pages describe release
declarations; they do not show an executed deployment graph or verify live
runtime state.
