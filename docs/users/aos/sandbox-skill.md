# Agent Skill: Local Sandboxes (`aos sandbox`)

Use this workflow when executing untrusted builds, tests, or code reviews
inside an isolated AOS local sandbox rather than directly on the host.

## Core rules

- Prefer `aos sandbox ...` (or `aos-sandbox ...`) with `--json` when parsing
  structured state (`list`, `limits`, `status`, `stats`, `cache status`,
  `inspect-files`, `create --dry-run`).
- Always validate resource ceilings first with `aos sandbox create <name> ... --dry-run --json`
  when sizing memory, disk, or attachments.
- Never run host `git` against a sandbox export directory; always use
  `aos sandbox create <name> --seed-git <repo>` on ingest and
  `aos sandbox export git-bundle <name> <out.bundle>` on egress.
- Pass `--noexec` when attaching untrusted data directories.
- Pass `--timeout <seconds>` on non-interactive `exec` commands so hung builds
  exit deterministically with status `124`.

## Standard workflow

1. **Create and start** (from a project profile or sanitized Git seed):
   ```sh
   aos sandbox create work --profile dev --seed-git . --dry-run --json
   aos sandbox create work --profile dev --seed-git .
   aos sandbox start work
   ```
2. **Execute bounded commands**:
   ```sh
   aos sandbox exec --no-tty --timeout 300 --shell "cargo test" work
   ```
3. **Checkpoint or branch before risky edits**:
   ```sh
   aos sandbox snapshot create work before-refactor
   aos sandbox fork work alt-approach --from-snapshot before-refactor
   ```
4. **Inspect or export artifacts safely**:
   ```sh
   aos sandbox inspect-files work --json
   aos sandbox export git-bundle work ./work.bundle --ref HEAD
   ```
5. **Preserve or clean up**:
   ```sh
   # Pause durably across reboots
   aos sandbox hibernate work

   # Or tear down cleanly when finished
   aos sandbox stop work
   aos sandbox remove work
   ```
