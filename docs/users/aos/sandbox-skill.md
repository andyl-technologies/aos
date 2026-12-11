# Agent Skill: Local Sandboxes (`aos sandbox`)

Use this workflow when executing untrusted builds, tests, or code reviews
inside an isolated AOS local sandbox rather than directly on the host.

## Core rules

- Prefer `aos sandbox ...` (or `aos-sandbox ...`) with `--json` (or global
  `aos --json sandbox ...`) when parsing structured state (`list`, `limits`,
  `status`, `stats`, `cache status`, `inspect-files`, `create --dry-run`,
  `fork`, `hibernate`, `repair --dry-run`, `config *`, `snapshot publish`).
- Use `aos sandbox <command> --help` (or `aos sandbox <group> --help`) to
  inspect exact positional arguments and flags before invoking unfamiliar
  subcommands.
- Always validate resource ceilings first with `aos sandbox create <name> ... --dry-run --json`
  when sizing memory, disk, or attachments.
- Never run host `git` against a sandbox export directory; always use
  `aos sandbox create <name> --seed-git <repo>` on ingest and
  `aos sandbox export git-bundle <name> <out.bundle>` on egress.
- Pass `--noexec` when attaching untrusted data directories.
- Pass `--timeout <seconds>` on non-interactive `exec` commands so hung builds
  exit deterministically with status `124`.

## Standard workflow

1. **Create and start** (from a project profile, Terrane base image, or sanitized Git seed):
   ```sh
   aos sandbox create work --profile dev --seed-git . --dry-run --json
   aos sandbox create work --profile dev --seed-git .
   aos sandbox start work
   ```
2. **Apply live configuration or install packages without recreating**:
   ```sh
   aos sandbox config sync work --config ./policy.nix --apply --json
   aos sandbox store install work ripgrep
   ```
3. **Execute bounded commands**:
   ```sh
   aos sandbox exec --no-tty --timeout 300 --shell "cargo test" work
   ```
4. **Checkpoint, branch, or archive snapshots to Terrane before risky edits**:
   ```sh
   aos sandbox snapshot create work before-refactor
   aos sandbox fork work alt-approach --from-snapshot before-refactor --json
   aos sandbox snapshot publish work before-refactor --to heads/work-checkpoint --json
   ```
5. **Inspect or export artifacts safely**:
   ```sh
   aos sandbox inspect-files work --json
   aos sandbox export git-bundle work ./work.bundle --ref HEAD
   ```
6. **Preserve or clean up**:
   ```sh
   # Pause durably across reboots
   aos sandbox hibernate work --json

   # Or tear down cleanly when finished
   aos sandbox stop work
   aos sandbox remove work
   ```
