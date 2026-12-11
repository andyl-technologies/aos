# Local Sandboxes

A local sandbox is an isolated Linux environment running on a single AOS host
through `systemd-nspawn`, XFS project quotas, a private network namespace, and
a closure-isolated `/nix/store`. Every operation goes through the unprivileged
`aos-sandbox` CLI (also available as `aos sandbox ...`), which speaks to the
root daemon `aos-sandboxd` over `/run/aos-sandbox/daemon.sock`.

For design internals and formal guarantees, see
[Local sandboxes engineering documentation](../../engineering/sandbox/README.md).

## Enable on an AOS host

Enable the native `aos-sandbox` package module in your host configuration:

```nix
{
  aos.sandbox = {
    enable = true;
    capacity = 16;
    pool = 32 * 1024 * 1024 * 1024;
    bases = [ pkgs.aos-sandbox-base ];
    # Optional read-only host APM registry mounted at /run/host/registry inside sandboxes:
    # hostRegistry = "/var/lib/aos/registry";
  };
}
```

You can also compose tailored sandbox base root trees directly with `pkgs.mkSandboxBase`
(which shares AOS's unified container deployment pipeline and `aos-sandbox-guest` module —
nothing is packed into a disk image; binaries stay in `/nix/store` and are bind-mounted):

```nix
let
  rustSandbox = pkgs.mkSandboxBase {
    name = "aos-sandbox-rust";
    packages = [ pkgs.ripgrep pkgs.git ];
    modules = [ ./rust-guest-policy.nix ];
  };
in {
  aos.sandbox.bases = [ pkgs.aos-sandbox-base rustSandbox ];
}
```

Add host users who may create sandboxes to `aos-sandbox-users`, and host
administrators to `aos-sandbox-admins`.

## Quick start

```sh
# Inspect per-command arguments and flags
aos sandbox create --help
aos sandbox config --help

# Validate limits before creating
aos sandbox limits

# Dry-run spec and policy validation
aos sandbox create dev --memory 1G --disk 2G --dry-run

# Create and enter an interactive login shell (auto-starting if stopped, resolving guest usernames)
aos sandbox create dev --memory 1G --disk 2G --dns on
aos sandbox shell --start --user sandbox dev

# List sandboxes in a column-aligned table (or JSON via --json / aos --json sandbox ...)
aos sandbox list

# Run a single command with a timeout, guest user/group, or shell string
aos sandbox exec --user sandbox --env MODE=debug dev -- id
aos sandbox exec --timeout 30 --shell "ls -la /work" dev

# Cleanly hibernate (snapshot + stop) and later resume
aos sandbox hibernate dev
aos sandbox start dev
```

## Declarative specs and project profiles

Instead of repeating flags, store reusable presets in `.aos-sandbox.json` at
the root of your repository (or `~/.config/aos-sandbox/profiles.json`):

```json
{
  "profiles": {
    "rust-dev": {
      "limits": { "memory": 2147483648, "cpu": 400, "tasks": 512, "disk": 4294967296 },
      "network": { "dns": true, "allow": [] },
      "workdir": "/work"
    }
  }
}
```

Then select a profile or standalone spec file at creation time; explicit CLI
flags override any field loaded from the file:

```sh
aos sandbox create build --profile rust-dev --memory 4G
aos sandbox create ci --spec ./sandbox-spec.json --dry-run --json
```

## Native AOS Nix configuration (first-boot layering, live config sync, credentials, and declarative sandboxes)

Sandboxes run the same native AOS abilities and `apm` runtime (`AOS_RUNTIME=container`)
as containerized and bare-metal AOS hosts. You can configure a sandbox using standard
AOS Nix modules in three composable ways:

1. **First-boot and live hot-swappable `--config` layering**: pass one or more `.nix`
   modules at creation time, or hot-swap `/run/host/config/modules` on a running sandbox
   without restarting via `aos sandbox config sync`:

   ```sh
   aos sandbox create app --memory 512M --disk 512M --config ./app-policy.nix
   aos sandbox start app

   # Atomically hot-swap host-layered modules on a running sandbox and apply live
   aos sandbox config sync app --config ./app-policy-v2.nix --apply

   # Or clear all host-layered modules (interactive runtime modules stay intact)
   aos sandbox config sync app --clear --apply
   ```

2. **Hot runtime updates via `aos sandbox config` (host porcelain over guest `apm config`)**:
   manage Nix configuration generations inside a running sandbox directly from the host:

   ```sh
   aos sandbox config status app
   aos sandbox config add app ./override.nix --name 50-override.nix
   aos sandbox config diff app
   aos sandbox config apply app
   aos sandbox config rollback app --generation 1
   ```

3. **Declarative host-side sandboxes (`aos.sandbox.sandboxes.<name>`)**: declare
   persistent sandboxes directly in the host Nix configuration, reconciled on activation
   through the native `aos.abilities.sandbox.operations.ensure` ability (no shell unit).
   Setting `packages` or `modules` automatically composes a tailored base root tree via
   `pkgs.mkSandboxBase` and registers it in `aos.sandbox.bases`; `secretFiles` delivers
   read-only host secrets into `/run/host/credentials` for guest `credential.deliver`
   abilities:

   ```nix
   {
     aos.sandbox = {
       enable = true;
       sandboxes.worker = {
         autoStart = true;
         memory = 512 * 1024 * 1024;
         disk = 512 * 1024 * 1024;
         packages = [ pkgs.ripgrep ];
         secretFiles = {
           api-token = "/run/secrets/worker-api-token";
         };
         configFiles = [ ./worker-base.nix ];
         configuration = ''
           { ... }: {
             aos.users.groups.worker.gid = 2200;
             aos.users.users.worker = {
               uid = 2200;
               group = "worker";
               home = "/var/empty";
               shell = "/bin/bash";
               description = "Sandbox Worker";
             };
           }
         '';
       };
     };
   }
   ```

## Snapshots, branching, hibernation, and Terrane snapshot archival

```sh
# Take a reflink snapshot and branch a new sandbox directly from it
aos sandbox snapshot create dev baseline
aos sandbox fork dev experiment --from-snapshot baseline

# Restore an earlier local snapshot on a stopped sandbox
aos sandbox stop dev
aos sandbox restore dev baseline

# Publish a snapshot to Terrane (preserving whiteouts, opaque xattrs, and guest modes)
aos sandbox snapshot publish dev baseline --to heads/dev-baseline --json

# Restore a stopped sandbox from a verified Terrane snapshot commit
aos sandbox restore dev --from-terrane heads/dev-baseline --json

# Freeze, snapshot, and stop in one step
aos sandbox hibernate dev --snapshot checkpoint
```

## Safe Git exchange

Never run host `git` directly against an untrusted sandbox working tree (host
`git` can execute hooks or config commands). Use the built-in sanitized Git
workflow instead:

```sh
# Seed a new sandbox from a local repo (strips .git/hooks and unsafe .git/config keys)
aos sandbox create review --seed-git ./my-repo
aos sandbox start review

# Export commits back to the host as a verified Git bundle generated inside the sandbox
aos sandbox export git-bundle review ./review.bundle --ref HEAD
git fetch ./review.bundle HEAD:refs/heads/from-sandbox
```

## Packages, attachments, exports, and logs

```sh
# Install a Nix store path into the sandbox closure and /run/host/profile PATH facade
aos sandbox store install dev /nix/store/<hash>-ripgrep

# Or install APM packages directly inside the sandbox (uses /run/host/registry when configured)
aos sandbox store install dev ripgrep fd

# Attach a host directory read-only and non-executable
aos sandbox attach dev data ./fixtures --noexec

# One-step immutable export + read-only noexec host inspection
aos sandbox inspect-files dev

# Inspect per-cache disk usage or clear caches
aos sandbox cache status dev
aos sandbox cache clear dev

# Stream console logs or trusted audit events (NDJSON + cursor resume)
aos sandbox logs dev --lines 50 --json-lines
aos sandbox events dev --audit-only --json-lines

# Share a sandbox with another host user (optionally defaulting their sessions to a guest account;
# host identities stay strictly host-side and are never visible inside the sandbox)
aos sandbox share dev user:bob=operator --as sandbox
aos sandbox access dev
aos sandbox sessions dev

# Send named signals to detached jobs
aos sandbox job kill dev 1 --signal TERM
```

## Terrane content-addressed trees & in-sandbox builds

When `aos.terrane.enable = true`, sandboxes automatically enable native Terrane
support (`aos.sandbox.terrane.enable` defaults to `config.aos.terrane.enable`),
and Terrane store commands are available under `aos terrane`:

```sh
# Check host sandbox limits and Terrane store/cache readiness
aos sandbox limits --json
aos terrane status --store file:///var/lib/terrane/store --ref heads/artifacts --json

# Publish a sandbox workspace (or subpath) to a Terrane ref (canonical Terrane tree, Ed25519-signed)
aos sandbox export terrane --freeze --subpath out producer heads/artifacts

# Attach a Terrane ref or commit read-only inside a running sandbox
aos sandbox attach --follow consumer art terrane:heads/artifacts
aos sandbox attach --noexec --subpath bin --domain private/team-a consumer tools terrane:heads/tools

# Atomically hot-swap a live Terrane attachment to the ref's latest commit
aos sandbox refresh consumer art

# Seed a new sandbox from Terrane (boots guest systemd PID 1 + local in-sandbox nix-daemon)
aos sandbox create worker --seed-terrane heads/artifacts

# Boot a sandbox directly from an issuer-verified Terrane base tree (lazy terrane-fuse mount)
aos sandbox create pinned --base terrane:public:heads/sandbox-base

# Manage guest services and run sandboxed Nix builds inside the sandbox as `sandbox` (UID 1000)
aos sandbox exec worker -- systemctl is-system-running
aos sandbox exec --user 1000 --group 1000 worker -- nix-build ./default.nix --no-out-link

# Short aliases for everyday operations
aos sandbox ls
aos sandbox rm worker
```

## Shell completions

`aos completions <bash|zsh|fish>` automatically embeds every `aos sandbox`
subcommand and flag. For the standalone `aos-sandbox` binary:

```sh
aos completions bash --command aos-sandbox > ~/.local/share/bash-completion/completions/aos-sandbox
aos sandbox completions fish > ~/.config/fish/completions/aos-sandbox.fish
aos sandbox completions zsh  > ~/.zsh/completions/_aos-sandbox
```
