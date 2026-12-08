# Local Sandboxes

A local sandbox is an isolated Linux environment running on a single AOS host
through `systemd-nspawn`, XFS project quotas, a private network namespace, and
a closure-isolated `/nix/store`. Every operation goes through the unprivileged
`aos-sandbox` CLI (also available as `aos sandbox ...`), which speaks to the
root daemon `aos-sandboxd` over `/run/aos-sandbox/daemon.sock`.

For design internals and formal guarantees, see
[Local sandboxes engineering documentation](../../engineering/sandbox/README.md).

## Enable on an AOS host

Enable the service module in your host configuration:

```nix
{
  aos.sandbox = {
    enable = true;
    capacity = 16;
    pool = 32 * 1024 * 1024 * 1024;
    images = [ pkgs.aos-sandbox-base-image ];
  };
}
```

Add host users who may create sandboxes to `aos-sandbox-users`, and host
administrators to `aos-sandbox-admins`.

## Quick start

```sh
# Validate limits before creating
aos sandbox limits

# Dry-run spec and policy validation
aos sandbox create dev --memory 1G --disk 2G --dry-run

# Create and enter an interactive login shell (auto-starting if stopped, resolving guest usernames)
aos sandbox create dev --memory 1G --disk 2G --dns on
aos sandbox shell --start --user sandbox dev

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

## Native AOS Nix configuration (first-boot layering, live APM, and declarative host sandboxes)

Sandboxes run the same native AOS abilities and `apm` runtime (`AOS_RUNTIME=container`)
as containerized and bare-metal AOS hosts. You can configure a sandbox using standard
AOS Nix modules in three composable ways:

1. **First-boot cloud-init-style `--config` layering**: pass one or more `.nix` modules
   at creation or reconfiguration time; the host stages them read-only at `/run/host/config`,
   and guest `aos-sandbox-config.service` adopts and activates them via `apm config apply`
   before `multi-user.target` (so `aos sandbox start` returns only once converged):

   ```sh
   aos sandbox create app --memory 512M --disk 512M --config ./app-policy.nix
   aos sandbox start app

   # Later update the host-layered modules (interactive runtime modules stay intact)
   aos sandbox stop app
   aos sandbox configure app --config ./app-policy-v2.nix
   aos sandbox start app
   ```

2. **Hot runtime updates via `apm config`**: inside any running sandbox, add, apply,
   diff, or roll back Nix modules live without restarting:

   ```sh
   aos sandbox exec app -- apm config add /work/override.nix --name 50-override.nix
   aos sandbox exec app -- apm config apply
   aos sandbox exec app -- apm config rollback --generation 1
   ```

3. **Declarative host-side sandboxes (`aos.sandbox.sandboxes.<name>`)**: declare
   persistent sandboxes directly in the host Nix configuration, reconciled on activation
   by `aos-sandbox-reconcile.service`:

   ```nix
   {
     aos.sandbox = {
       enable = true;
       sandboxes.worker = {
         autoStart = true;
         memory = 512 * 1024 * 1024;
         disk = 512 * 1024 * 1024;
         roots = [ pkgs.ripgrep ];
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

## Snapshots, branching, and hibernation

```sh
# Take a reflink snapshot and branch a new sandbox directly from it
aos sandbox snapshot create dev baseline
aos sandbox fork dev experiment --from-snapshot baseline

# Restore an earlier snapshot on a stopped sandbox
aos sandbox stop dev
aos sandbox restore dev baseline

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
# Install a Nix package into the sandbox closure and /usr/local/bin PATH facade
aos sandbox store install dev nixpkgs#ripgrep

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
aos sandbox create worker --seed terrane:heads/artifacts

# Manage guest services and run sandboxed Nix builds inside the sandbox as `sandbox` (UID 1000)
aos sandbox exec worker -- systemctl is-system-running
aos sandbox exec --user 1000 --group 1000 worker -- nix-build ./default.nix --no-out-link

# Short aliases for everyday operations
aos sandbox ls
aos sandbox rm worker
```

## Shell completions

```sh
aos sandbox completions bash > ~/.local/share/bash-completion/completions/aos-sandbox
aos sandbox completions fish > ~/.config/fish/completions/aos-sandbox.fish
aos sandbox completions zsh  > ~/.zsh/completions/_aos-sandbox
```
