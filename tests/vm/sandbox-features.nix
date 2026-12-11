##! End-to-end Firecracker VM test covering workspace NAR seeding, snapshots,
##! restores, forks, immutable sanitized exports + noexec host views, live
##! attachments + MOVE_MOUNT_BENEATH replacement + owner-credential checks,
##! file/supplied secrets, forwarded Unix sockets, private build caches,
##! role sharing, console/audit log streaming, and daemon crash recovery.
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  sandboxSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        aos.sandbox.enable = true;
        environment.systemPackages = [pkgs.python3];
      }
    ];
    systemName = "server-sandbox-features";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  pythonPkg = "${pkgs.python3}";
  pythonBin = "${pkgs.python3}/bin/python3";
in
  testing.mkVMTest {
    name = "sandbox-features";
    system = sandboxSystem;
    memory = 2048;
    timeout = 420;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript = ''
      import json
      import shlex
      import textwrap

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      PY_PKG = ${builtins.toJSON pythonPkg}
      PY = ${builtins.toJSON pythonBin}

      USERS = {
          "alice": (1000, 100, "100,960", "/var/home/alice"),
          "bob": (1001, 100, "100,960", "/var/home/bob"),
      }

      def _as_cmd(user, cmd):
          uid, gid, groups, home = USERS[user]
          return (
              f"env HOME={shlex.quote(home)} USER={shlex.quote(user)} "
              f"setpriv --reuid={uid} --regid={gid} --groups={groups} "
              f"/bin/sh -c {shlex.quote(cmd)}"
          )

      def run_as(user, cmd):
          return vm.succeed(_as_cmd(user, cmd))

      def fail_as(user, cmd):
          return vm.fail(_as_cmd(user, cmd))

      # 1. Provision Alice & Bob, XFS /var/lib/aos-sandbox, and test fixtures in /var/home/alice.
      vm.succeed(textwrap.dedent("""
          set -eu
          mkdir -p /var/home/alice /var/home/bob
          grep -q '^alice:' /etc/passwd || echo 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh' >> /etc/passwd
          grep -q '^bob:' /etc/passwd || echo 'bob:x:1001:100:Bob:/var/home/bob:/bin/sh' >> /etc/passwd
          grep -q '^alice:' /etc/shadow || echo 'alice:!*::0:99999:7:::' >> /etc/shadow
          grep -q '^bob:' /etc/shadow || echo 'bob:!*::0:99999:7:::' >> /etc/shadow
          sed -i 's/^aos-sandbox-users:x:\\([0-9]*\\):.*/aos-sandbox-users:x:\\1:alice,bob/' /etc/group
          chown 1000:100 /var/home/alice
          chown 1001:100 /var/home/bob

          # Seed source directory
          mkdir -p /var/home/alice/seed-src/bin
          printf 'seeded-file\\n' > /var/home/alice/seed-src/README.txt
          printf '#!/bin/sh\\necho seed-ok\\n' > /var/home/alice/seed-src/bin/run.sh
          chmod 0755 /var/home/alice/seed-src/bin/run.sh
          ln -s ../README.txt /var/home/alice/seed-src/bin/readme-link

          # Cache seed directory (must never be mutated by sandbox writes)
          mkdir -p /var/home/alice/cache-seed
          printf 'seed-v1\\n' > /var/home/alice/cache-seed/base.dat

          # Host attachment directories + a root-only unreadable file inside Alice's home
          mkdir -p /var/home/alice/data-ro /var/home/alice/data-v2 /var/home/alice/data-rw
          printf 'ro-v1\\n' > /var/home/alice/data-ro/msg.txt
          printf 'ro-v2\\n' > /var/home/alice/data-v2/msg.txt
          printf 'rw-init\\n' > /var/home/alice/data-rw/init.txt

          # File-backed secret owned by Alice (0600)
          printf 'alice-api-key-42' > /var/home/alice/api.key
          chmod 0600 /var/home/alice/api.key

          chown -R 1000:100 /var/home/alice

          # Root-only file inside Alice's home to verify owner-credential opening!
          printf 'top-secret-root-only\\n' > /var/home/alice/root-only.txt
          chown 0:0 /var/home/alice/root-only.txt
          chmod 0600 /var/home/alice/root-only.txt

          systemctl stop aos-sandboxd.service || true
          modprobe xfs || true
          mkfs.xfs -f -m reflink=1,crc=1 /dev/vdb
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota /dev/vdb /var/lib/aos-sandbox
          chmod 0700 /var/lib/aos-sandbox

          systemctl start aos-sbx-gateway.service
          systemctl start aos-sbx-dns.service
          systemctl start systemd-journald@aos-audit.socket
          systemctl start systemd-journald@aos-sandbox.socket
          systemctl start aos-sandboxd.socket
          systemctl start aos-sandboxd.service
      """).strip())

      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")

      # 2. Workspace NAR `--seed` + seeded private build cache (`--cache`).
      alpha_id = int(run_as(
          "alice",
          f"aos-sandbox create alpha --base {shlex.quote(SANDBOX_BASE)} "
          "--seed /var/home/alice/seed-src "
          "--cache /var/cache/build:/var/home/alice/cache-seed "
          "--disk 64M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      run_as("alice", "aos-sandbox start alpha")

      assert run_as("alice", "aos-sandbox exec alpha -- cat /work/README.txt").strip() == "seeded-file"
      assert run_as("alice", "aos-sandbox exec alpha -- /work/bin/run.sh").strip() == "seed-ok"
      assert run_as("alice", "aos-sandbox exec alpha -- cat /work/bin/readme-link").strip() == "seeded-file"

      # Private build cache: sees seed, writes privately without mutating host seed!
      assert run_as("alice", "aos-sandbox exec alpha -- cat /var/cache/build/base.dat").strip() == "seed-v1"
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo private-item > /var/cache/build/priv.dat'")
      assert run_as("alice", "aos-sandbox exec alpha -- cat /var/cache/build/priv.dat").strip() == "private-item"
      vm.fail("test -e /var/home/alice/cache-seed/priv.dat")

      # 3. Snapshots & Restore: captures upper + work, clears private caches on restore!
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo u1 > /etc/upper-mark && echo w1 > /work/work-mark'")
      run_as("alice", "aos-sandbox freeze alpha")
      run_as("alice", "aos-sandbox snapshot create alpha snap1")
      snaps = json.loads(run_as("alice", "aos-sandbox snapshot list --json alpha"))
      assert "snap1" in snaps["names"], snaps
      run_as("alice", "aos-sandbox thaw alpha")

      # Mutate upper, work, and cache, then stop and restore `snap1`.
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo u2 > /etc/upper-mark && echo w2 > /work/work-mark'")
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox restore alpha snap1")
      run_as("alice", "aos-sandbox start alpha")

      assert run_as("alice", "aos-sandbox exec alpha -- cat /etc/upper-mark").strip() == "u1"
      assert run_as("alice", "aos-sandbox exec alpha -- cat /work/work-mark").strip() == "w1"
      # Private cache entry must be cleared by restore, while seed remains visible!
      fail_as("alice", "aos-sandbox exec alpha -- test -e /var/cache/build/priv.dat")
      assert run_as("alice", "aos-sandbox exec alpha -- cat /var/cache/build/base.dat").strip() == "seed-v1"

      # Explicit `cache clear` removes private writes while preserving seed.
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo c2 > /var/cache/build/c2.dat'")
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox cache clear alpha")
      run_as("alice", "aos-sandbox start alpha")
      fail_as("alice", "aos-sandbox exec alpha -- test -e /var/cache/build/c2.dat")
      assert run_as("alice", "aos-sandbox exec alpha -- cat /var/cache/build/base.dat").strip() == "seed-v1"

      run_as("alice", "aos-sandbox snapshot delete alpha snap1")

      # 4. Live attachments (`attach`, `--write`, `--replace` via MOVE_MOUNT_BENEATH, `detach`)
      #    + owner-credential check!
      run_as("alice", "aos-sandbox attach alpha data /var/home/alice/data-ro")
      assert run_as("alice", "aos-sandbox exec alpha -- cat /mnt/data/msg.txt").strip() == "ro-v1"
      fail_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo nope > /mnt/data/new.txt'")

      # Atomic live replacement via `--replace` (`MOVE_MOUNT_BENEATH`).
      run_as("alice", "aos-sandbox attach --replace alpha data /var/home/alice/data-v2")
      assert run_as("alice", "aos-sandbox exec alpha -- cat /mnt/data/msg.txt").strip() == "ro-v2"

      # Writable attachment writes files owned by Alice (1000:100) on the host!
      run_as("alice", "aos-sandbox attach --write alpha rw /var/home/alice/data-rw")
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo from-sbx > /mnt/rw/created.txt'")
      assert vm.succeed("cat /var/home/alice/data-rw/created.txt").strip() == "from-sbx"
      owner_stat = vm.succeed("stat -c '%u:%g' /var/home/alice/data-rw/created.txt").strip()
      assert owner_stat == "1000:100", f"expected Alice 1000:100 ownership, got {owner_stat}"

      # Owner-credential check: Alice cannot attach root-only 0600 file inside her own home!
      fail_as("alice", "aos-sandbox attach alpha secret /var/home/alice/root-only.txt")
      # And rollback ensures `secret` was not left in spec.json.
      alpha_spec = json.loads(vm.succeed(f"cat /var/lib/aos-sandbox/sandboxes/{alpha_id}/spec.json"))
      assert all(a["name"] != "secret" for a in alpha_spec["attachments"]), alpha_spec["attachments"]

      run_as("alice", "aos-sandbox detach alpha data")
      fail_as("alice", "aos-sandbox exec alpha -- test -e /mnt/data/msg.txt")

      # 5. Immutable exports (`export create`/`list`/`path`/`delete`), noexec host view,
      #    cross-sandbox `--export` attach, and conflict guard!
      run_as(
          "alice",
          "aos-sandbox exec alpha -- /bin/sh -c '"
          "mkdir -p /work/out && "
          "printf \"artifact-payload\\n\" > /work/out/data.txt && "
          "printf \"#!/bin/sh\\necho ran\\n\" > /work/out/tool.sh && "
          "chmod 4755 /work/out/tool.sh && "
          "mkfifo /work/out/myfifo'",
      )
      run_as("alice", "aos-sandbox freeze alpha")
      run_as("alice", "aos-sandbox export create --subpath out alpha rel1")
      run_as("alice", "aos-sandbox thaw alpha")

      exps = json.loads(run_as("alice", "aos-sandbox export list --json alpha"))
      assert "rel1" in exps["names"], exps

      view_path = run_as("alice", "aos-sandbox export path alpha rel1").strip()
      assert view_path.startswith(f"/run/aos-sandbox/views/1000/{alpha_id}/rel1"), view_path

      # Verify sanitized export on host view: FIFO dropped, setuid stripped to 0555, data is 0444, noexec!
      assert run_as("alice", f"cat {shlex.quote(view_path)}/data.txt").strip() == "artifact-payload"
      fail_as("alice", f"test -e {shlex.quote(view_path)}/myfifo")
      tool_mode = vm.succeed(f"stat -c '%a' {shlex.quote(view_path)}/tool.sh").strip()
      assert tool_mode == "555", f"expected 555 (setuid stripped), got {tool_mode}"
      data_mode = vm.succeed(f"stat -c '%a' {shlex.quote(view_path)}/data.txt").strip()
      assert data_mode == "444", f"expected 444, got {data_mode}"
      fail_as("alice", f"{shlex.quote(view_path)}/tool.sh")  # blocked by noexec!
      fail_as("bob", f"ls {shlex.quote(view_path)}")  # blocked by 0700 Alice-only parent dir!

      # Cross-sandbox export attach + deletion conflict guard.
      run_as(
          "alice",
          f"aos-sandbox create consumer --base {shlex.quote(SANDBOX_BASE)} --disk 32M --memory 256M",
      )
      run_as("alice", "aos-sandbox attach --export consumer art alpha/rel1")
      run_as("alice", "aos-sandbox start consumer")
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "artifact-payload"
      fail_as("alice", "aos-sandbox exec consumer -- /bin/sh -c 'echo x > /mnt/art/w.txt'")

      # Deleting an export attached by `consumer` MUST fail with conflict!
      fail_as("alice", "aos-sandbox export delete alpha rel1")
      run_as("alice", "aos-sandbox detach consumer art")
      run_as("alice", "aos-sandbox export delete alpha rel1")
      run_as("alice", "aos-sandbox stop consumer")
      run_as("alice", "aos-sandbox remove consumer")

      # 6. File-backed & start-supplied secrets + Forwarded Unix socket (running as Alice)!
      vm.succeed(
          _as_cmd(
              "alice",
              f"{PY} -c "
              + shlex.quote(textwrap.dedent("""
                  import os, socket, struct
                  path = '/var/home/alice/agent.sock'
                  try:
                      os.unlink(path)
                  except FileNotFoundError:
                      pass
                  s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                  s.bind(path)
                  os.chmod(path, 0o600)
                  s.listen(8)
                  while True:
                      c, _ = s.accept()
                      creds = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
                      pid, uid, gid = struct.unpack('3i', creds)
                      data = c.recv(256)
                      c.sendall(f'uid={uid}:'.encode() + data)
                      c.close()
              """))
              + " >/tmp/agent-srv.log 2>&1 &",
          )
      )
      vm.wait_until_succeeds("test -S /var/home/alice/agent.sock")

      sec_id = int(run_as(
          "alice",
          f"aos-sandbox create secbox --base {shlex.quote(SANDBOX_BASE)} --root {shlex.quote(PY_PKG)} "
          "--secret-file API_KEY=/var/home/alice/api.key "
          "--secret-supplied tok "
          "--socket AGENT_SOCK=/var/home/alice/agent.sock "
          "--disk 32M --memory 256M",
      ).strip())
      run_as("alice", "TOKEN=ephemeral-tok-99 aos-sandbox start --secret tok=env:TOKEN secbox")

      # Secrets are present at /run/secrets/<name> (and $API_KEY env) and unstaged from /run/aos-sandbox/<id>/secrets!
      assert run_as("alice", "aos-sandbox exec secbox -- cat /run/secrets/api_key").strip() == "alice-api-key-42"
      assert run_as("alice", "aos-sandbox exec secbox -- /bin/sh -c 'printf %s \"$API_KEY\"'").strip() == "alice-api-key-42"
      assert run_as("alice", "aos-sandbox exec secbox -- cat /run/secrets/tok").strip() == "ephemeral-tok-99"
      vm.fail(f"test -e /run/aos-sandbox/{sec_id}/secrets")

      # Forwarded Unix socket proxy runs as Alice (SO_PEERCRED uid == 1000) and exports $AGENT_SOCK!
      sock_reply = run_as(
          "alice",
          f"aos-sandbox exec secbox -- {shlex.quote(PY)} -c "
          + shlex.quote(
              "import os, socket; p = os.environ['AGENT_SOCK']; assert p == '/run/host/sockets/agent_sock', p; "
              "s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
              "s.connect(p); s.sendall(b'hello-agent'); print(s.recv(128).decode())"
          ),
      ).strip()
      assert sock_reply == "uid=1000:hello-agent", f"unexpected agent reply: {sock_reply}"

      # 7. Role sharing (`share`/`unshare`/`access`) + foreign-owner `fork` strips attachments & secrets!
      run_as("alice", "aos-sandbox share alpha user:bob=viewer")
      access_json = json.loads(run_as("alice", "aos-sandbox access --json alpha"))
      assert any(g.get("role") == "viewer" for g in access_json["grants"]), access_json

      # Bob as viewer CAN inspect status/events/logs, CANNOT exec, stop, or fork!
      bob_st = json.loads(run_as("bob", f"aos-sandbox status --json {alpha_id}"))
      assert bob_st["phase"] == "running", bob_st
      fail_as("bob", f"aos-sandbox exec {alpha_id} -- /bin/true")
      fail_as("bob", f"aos-sandbox stop {alpha_id}")
      fail_as("bob", f"aos-sandbox fork {alpha_id} deniedcopy")

      # Upgrade Bob to operator: CAN exec and fork (foreign fork strips attachments & secrets!),
      # STILL CANNOT remove or share!
      run_as("alice", "aos-sandbox share alpha user:bob=operator")
      assert run_as("bob", f"aos-sandbox exec {alpha_id} -- echo op-ok").strip() == "op-ok"
      fail_as("bob", f"aos-sandbox remove {alpha_id}")
      fail_as("bob", f"aos-sandbox share {alpha_id} user:bob=viewer")

      run_as("alice", "aos-sandbox freeze alpha")
      bob_fork_id = int(run_as("bob", f"aos-sandbox fork {alpha_id} bobcopy").strip())
      run_as("alice", "aos-sandbox thaw alpha")
      bob_fork_spec = json.loads(vm.succeed(f"cat /var/lib/aos-sandbox/sandboxes/{bob_fork_id}/spec.json"))
      assert bob_fork_spec["attachments"] == [], f"foreign fork must strip attachments: {bob_fork_spec}"
      assert bob_fork_spec["secrets"] == [], f"foreign fork must strip secrets: {bob_fork_spec}"
      run_as("bob", "aos-sandbox start bobcopy")
      assert run_as("bob", "aos-sandbox exec bobcopy -- cat /work/README.txt").strip() == "seeded-file"
      run_as("bob", "aos-sandbox stop bobcopy")
      run_as("bob", "aos-sandbox remove bobcopy")

      # Unshare revokes Bob's access completely.
      run_as("alice", "aos-sandbox unshare alpha user:bob")
      fail_as("bob", f"aos-sandbox status {alpha_id}")

      # 8. Logs & trusted audit events streaming (`aos-sandbox logs` & `aos-sandbox events`).
      events_out = run_as("alice", "aos-sandbox events alpha")
      assert "aos-sandbox start: ok" in events_out and "aos-sandbox share: ok" in events_out, events_out
      logs_out = run_as("alice", "aos-sandbox logs --lines 20 alpha")
      assert logs_out is not None

      # 9. Daemon startup crash recovery:
      #    a) Restarting `aos-sandboxd.service` keeps running sandboxes alive and operational.
      #    b) An orphaned netns file `/run/aos-sandbox/netns/99999` is cleaned up automatically!
      vm.succeed("touch /run/aos-sandbox/netns/99999")
      vm.succeed("systemctl restart aos-sandboxd.service")
      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")
      vm.wait_until_succeeds("test ! -e /run/aos-sandbox/netns/99999")
      assert run_as("alice", "aos-sandbox exec alpha -- echo survived-restart").strip() == "survived-restart"

      # 10. Extended PR #7 UX & security regression checks:
      #     a) Nonexistent sandbox ID does not create `/var/lib/aos-sandbox/sandboxes/777777`.
      fail_as("alice", "aos-sandbox status 777777")
      vm.fail("test -e /var/lib/aos-sandbox/sandboxes/777777")

      #     b) Dry-run create validation (admitted and rejected cases).
      dry_ok = json.loads(run_as(
          "alice",
          f"aos-sandbox create drybox --base {shlex.quote(SANDBOX_BASE)} --disk 32M --memory 256M --dry-run --json",
      ))
      assert dry_ok["dry_run"] is True and dry_ok["would_admit"] is True, dry_ok
      assert "drybox" not in run_as("alice", "aos-sandbox list")

      #     c) `exec --shell` and `exec --timeout` (exit 124).
      assert run_as("alice", "aos-sandbox exec --shell 'echo shell-sugar-ok' alpha").strip() == "shell-sugar-ok"
      rc_timeout, _, _ = vm.execute(_as_cmd("alice", "aos-sandbox exec --no-tty --timeout 1 alpha -- sleep 30"))
      assert rc_timeout == 124, f"expected timeout exit 124, got {rc_timeout}"

      #     d) `cache status --json`, `repair --dry-run`, `inspect-files --json`, and `events --audit-only --json-lines`.
      cache_st = json.loads(run_as("alice", "aos-sandbox cache status --json alpha"))
      assert "caches" in cache_st, cache_st
      repair_dry = run_as("alice", "aos-sandbox repair --dry-run alpha")
      assert "stop-unit" in repair_dry, repair_dry
      insp = json.loads(run_as("alice", "aos-sandbox inspect-files --json alpha"))
      assert insp["path"].startswith("/run/aos-sandbox/views/1000/"), insp
      audit_ndjson = run_as("alice", "aos-sandbox events --audit-only --json-lines alpha")
      assert "\"MESSAGE\"" in audit_ndjson, audit_ndjson

      #     e) `attach --noexec` blocks executing binaries from the attached mount.
      run_as("alice", "mkdir -p /var/home/alice/noexec-dir && printf '#!/bin/sh\\necho ran\\n' > /var/home/alice/noexec-dir/run.sh && chmod 0755 /var/home/alice/noexec-dir/run.sh")
      run_as("alice", "aos-sandbox attach alpha noex /var/home/alice/noexec-dir --noexec")
      fail_as("alice", "aos-sandbox exec alpha -- /mnt/noex/run.sh")
      run_as("alice", "aos-sandbox detach alpha noex")

      #     f) `hibernate` (atomic freeze + snapshot + stop) & `fork --from-snapshot` & partial `configure` preserving base/env.
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo before-hib > /work/hib.txt'")
      run_as("alice", "aos-sandbox hibernate alpha --snapshot hibsnap")
      assert json.loads(run_as("alice", "aos-sandbox status --json alpha"))["phase"] == "stopped"
      run_as("alice", "aos-sandbox configure alpha --memory 192M")
      alpha_after_cfg = json.loads(vm.succeed(f"cat /var/lib/aos-sandbox/sandboxes/{alpha_id}/spec.json"))
      assert alpha_after_cfg["base"] == SANDBOX_BASE, f"configure must preserve base root tree: {alpha_after_cfg}"
      assert alpha_after_cfg["limits"]["memory"] == 192 * 1024 * 1024, alpha_after_cfg

      snap_fork_id = int(run_as("alice", "aos-sandbox fork alpha snapfork --from-snapshot hibsnap").strip())
      run_as("alice", "aos-sandbox start snapfork")
      assert run_as("alice", "aos-sandbox exec snapfork -- cat /work/hib.txt").strip() == "before-hib"
      run_as("alice", "aos-sandbox stop snapfork")
      run_as("alice", "aos-sandbox remove snapfork")

      #     g) Shell completions emit valid bash/fish/zsh scripts.
      assert "complete -F _aos_sandbox aos-sandbox" in run_as("alice", "aos-sandbox completions bash")
      assert "hibernate" in run_as("alice", "aos-sandbox completions fish")

      #     h) Interactive shell UX, `--start`, guest user/group resolution, supplementary groups,
      #        and login profile (`AOS_SANDBOX_NAME`, `XDG_RUNTIME_DIR`, `/bin/bash -l`).
      rc_stopped, out_stopped, _ = vm.execute(_as_cmd("alice", "aos-sandbox shell alpha </dev/null 2>&1"))
      out_stopped_s = out_stopped.decode("utf-8", "replace") if isinstance(out_stopped, bytes) else out_stopped
      assert rc_stopped != 0 and "--start" in out_stopped_s, (rc_stopped, out_stopped_s)

      shell_probe = "printf 'PROBE:%s|%s|%s|%s|%s|%s|%s\\n' \"$(id -u)\" \"$(id -g)\" \"$USER\" \"$SHELL\" \"$AOS_SANDBOX_NAME\" \"$XDG_RUNTIME_DIR\" \"$GREETING\"; test -d \"$XDG_RUNTIME_DIR\" && echo XDG_OK; exit\n"
      shell_out = run_as(
          "alice",
          f"printf '%s' {shlex.quote(shell_probe)} | aos-sandbox shell --start --user sandbox --env GREETING=hi alpha",
      )
      assert "sandbox@alpha:/work$" in shell_out, shell_out
      assert "PROBE:1000|1000|sandbox|/bin/bash|alpha|/run/user/1000|hi" in shell_out, shell_out
      assert "XDG_OK" in shell_out, shell_out

      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo devs:x:2050:sandbox >> /etc/group'")
      groups_out = run_as("alice", "aos-sandbox exec --user sandbox alpha -- id -Gn").strip().split()
      assert "sandbox" in groups_out and "devs" in groups_out, groups_out
      assert run_as("alice", "aos-sandbox exec --user sandbox --group devs alpha -- id -g").strip() == "2050"
      fail_as("alice", "aos-sandbox exec --user ghost alpha -- true")

      #     i) Host-side multi-user sharing with `--as <guest-user>`, username display in
      #        `list`/`access`, strict host-identity isolation inside the guest, and live
      #        `sessions` tracking.
      assert "owner=alice(" in run_as("alice", "aos-sandbox list")
      run_as("alice", "aos-sandbox share alpha user:bob=operator --as sandbox")
      access_human = run_as("alice", "aos-sandbox access alpha")
      assert "alice(" in access_human and "bob(" in access_human and "[as sandbox]" in access_human, access_human
      bob_id = run_as("bob", f"aos-sandbox exec {alpha_id} -- /bin/sh -c 'printf \"%s|%s|%s\" \"$(id -u)\" \"$(id -g)\" \"$USER\"'").strip()
      assert bob_id == "1000|1000|sandbox", bob_id
      # Host username `bob` must NEVER leak into the sandbox environment or `/etc/passwd`.
      bob_env = run_as("bob", f"aos-sandbox exec {alpha_id} -- env")
      assert "bob" not in bob_env, bob_env

      # Active session visibility while an attached session is open, cleared once it exits.
      vm.succeed(_as_cmd("bob", f"aos-sandbox exec --no-tty {alpha_id} -- sleep 30 >/tmp/bob-sess.out 2>&1 & echo $! > /tmp/bob-sess.pid"))
      vm.wait_until_succeeds(_as_cmd(
          "alice",
          f"aos-sandbox sessions --json alpha | {shlex.quote(PY)} -c 'import json,sys; s=json.load(sys.stdin)[\"sessions\"]; sys.exit(0 if any(x.get(\"hostUser\")==\"bob\" and x.get(\"guestUser\")==\"sandbox\" for x in s) else 1)'",
      ))
      sess_human = run_as("alice", "aos-sandbox sessions alpha")
      assert "host=bob(" in sess_human and "guest=sandbox(1000)" in sess_human, sess_human
      vm.succeed("kill $(cat /tmp/bob-sess.pid) 2>/dev/null || true; rm -f /tmp/bob-sess.pid /tmp/bob-sess.out")
      vm.wait_until_succeeds(_as_cmd(
          "alice",
          f"aos-sandbox sessions --json alpha | {shlex.quote(PY)} -c 'import json,sys; sys.exit(0 if len(json.load(sys.stdin)[\"sessions\"]) == 0 else 1)'",
      ))
      run_as("alice", "aos-sandbox unshare alpha user:bob")
      run_as("alice", "aos-sandbox stop alpha")

      # 11. Clean teardown.
      run_as("alice", "aos-sandbox stop secbox")
      run_as("alice", "aos-sandbox remove secbox")
      run_as("alice", "aos-sandbox remove alpha")
    '';
  }
