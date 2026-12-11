##! End-to-end Firecracker VM test for AOS local sandbox MVP lifecycle,
##! execution, confinement, XFS project quotas, and fail-closed audit logging.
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
    systemName = "server-sandbox-lifecycle";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
in
  testing.mkVMTest {
    name = "sandbox-lifecycle";
    system = sandboxSystem;
    memory = 2048;
    timeout = 300;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript = ''
      import json
      import shlex
      import textwrap

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}

      USERS = {
          "alice": (1000, 100, "100,960", "/var/home/alice"),
          "bob": (1001, 100, "100,960", "/var/home/bob"),
          "charlie": (1003, 100, "100", "/var/home/charlie"),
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

      # 1. Create test users (alice & bob in aos-sandbox-users; charlie outside)
      #    and mount a real XFS filesystem (reflink + prjquota) at /var/lib/aos-sandbox.
      vm.succeed(textwrap.dedent(r"""
          set -eu
          mkdir -p /var/home/alice /var/home/bob /var/home/charlie
          grep -q '^alice:' /etc/passwd || echo 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh' >> /etc/passwd
          grep -q '^bob:' /etc/passwd || echo 'bob:x:1001:100:Bob:/var/home/bob:/bin/sh' >> /etc/passwd
          grep -q '^charlie:' /etc/passwd || echo 'charlie:x:1003:100:Charlie:/var/home/charlie:/bin/sh' >> /etc/passwd
          grep -q '^alice:' /etc/shadow || echo 'alice:!*::0:99999:7:::' >> /etc/shadow
          grep -q '^bob:' /etc/shadow || echo 'bob:!*::0:99999:7:::' >> /etc/shadow
          grep -q '^charlie:' /etc/shadow || echo 'charlie:!*::0:99999:7:::' >> /etc/shadow
          sed -i 's/^aos-sandbox-users:x:\([0-9]*\):.*/aos-sandbox-users:x:\1:alice,bob/' /etc/group
          chown 1000:100 /var/home/alice
          chown 1001:100 /var/home/bob
          chown 1003:100 /var/home/charlie

          systemctl stop aos-sandboxd.service || true
          modprobe xfs || true
          mkfs.xfs -f -m reflink=1,crc=1 /dev/vdb
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota /dev/vdb /var/lib/aos-sandbox
          chmod 0700 /var/lib/aos-sandbox
          systemctl start systemd-journald@aos-audit.socket
          systemctl start systemd-journald@aos-sandbox.socket
          systemctl start aos-sandboxd.socket
          systemctl start aos-sandboxd.service
      """).strip())

      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")
      vm.wait_until_succeeds("test -S /run/aos-sandbox/daemon.sock")
      vm.wait_until_succeeds("test -S /run/systemd/journal.aos-audit/socket")

      # 2. Verify host policy, audit socket mode (0600), and Confine.hostSysctls.
      audit_mode = vm.succeed("stat -c '%a:%u:%g' /run/systemd/journal.aos-audit/socket").strip()
      assert audit_mode == "600:0:0", f"aos-audit socket must be 0600 root:root, got {audit_mode}"

      policy_mode = vm.succeed("stat -c '%a:%u:%g' /etc/aos/sandbox/policy.json").strip()
      assert policy_mode == "644:0:0", f"policy.json mode mismatch: {policy_mode}"

      vm.wait_until_succeeds("grep -q '^0$' /proc/sys/dev/tty/legacy_tiocsti")
      vm.wait_until_succeeds("grep -q '^1$' /proc/sys/net/ipv4/ip_forward")

      # 3. Authorization: charlie (not in aos-sandbox-users) is rejected.
      fail_as("charlie", "aos-sandbox limits")

      # Alice queries policy limits (also exercising unambiguous prefix `lim`).
      limits = json.loads(run_as("alice", "aos-sandbox lim --json"))
      assert limits["result"] == "ok", limits
      assert SANDBOX_BASE in limits["bases"], limits

      # 4. Create + list + start + status (including prefix abbreviation `statu`).
      sbx_id = int(run_as(
          "alice",
          f"aos-sandbox create alpha --base {shlex.quote(SANDBOX_BASE)} "
          "--disk 32M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      assert sbx_id >= 1, sbx_id

      try:
          run_as("alice", "aos-sandbox start alpha")
      except Exception:
          print("=== systemctl status aos-sandbox-1.service ===")
          print(vm.execute("systemctl status aos-sandbox-1.service --no-pager || true")[1])
          print("=== journalctl -u aos-sandbox-1.service ===")
          print(vm.execute("journalctl -u aos-sandbox-1.service --no-pager -n 50 || true")[1])
          print("=== journalctl --namespace=aos-sandbox ===")
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 50 || true")[1])
          raise

      st_out = json.loads(run_as("alice", "aos-sandbox statu --json alpha"))
      assert st_out["result"] == "ok", st_out
      assert st_out["phase"] == "running", st_out
      assert st_out["id"] == sbx_id, st_out

      # Bob cannot see or touch Alice's sandbox.
      bob_list = json.loads(run_as("bob", "aos-sandbox list --json"))
      assert bob_list["sandboxes"] == [], bob_list
      fail_as("bob", "aos-sandbox status alpha")
      fail_as("bob", f"aos-sandbox exec {sbx_id} -- /bin/true")

      # 5. Attached execution: stdout, stderr, stdin, env, workdir, exit code.
      try:
          out = run_as(
              "alice",
              "printf 'hello-in\\n' | aos-sandbox exec --env FOO=bar --workdir /tmp alpha -- "
              "/bin/sh -c 'read line; echo \"out:$line:$FOO:$(pwd)\"; echo \"err:tag\" >&2'",
          )
      except Exception:
          print("=== aos-sandboxd journal ===")
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 40 || true")[1])
          print("=== aos-sandbox-1 journal (aos-sandbox ns) ===")
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 40 || true")[1])
          print("=== systemctl status aos-sandbox-1.service ===")
          print(vm.execute("systemctl status aos-sandbox-1.service --no-pager || true")[1])
          raise
      assert "out:hello-in:bar:/tmp" in out, out

      rc = vm.succeed(
          _as_cmd("alice", 'aos-sandbox exec alpha -- /bin/sh -c "exit 9"; echo $?')
      ).strip().splitlines()[-1]
      assert rc == "9", f"expected exit code 9, got {rc}"

      # 6. Interactive PTY execution (`--tty`).
      pty_out = run_as(
          "alice",
          "aos-sandbox exec --tty --no-stdin alpha -- /bin/sh -c 'test -t 0 && test -t 1 && echo PTY_OK'",
      )
      assert "PTY_OK" in pty_out, pty_out

      # 7. Detached job lifecycle: capture limit accounting, wait, list, logs, kill.
      job_id = int(run_as(
          "alice",
          "aos-sandbox exec --detach --output-limit 16 alpha -- "
          "/bin/sh -c 'printf 0123456789ABCDEFGH'",
      ).strip())
      assert job_id >= 1, job_id

      run_as("alice", f"aos-sandbox job wait alpha {job_id}")

      jobs_list = json.loads(run_as("alice", "aos-sandbox job list --json alpha"))
      job_rec = [j for j in jobs_list if j["id"] == job_id][0]
      assert job_rec["captured"] == 16, job_rec
      assert job_rec["dropped"] == 2, job_rec
      assert job_rec["written"] == 18, job_rec

      logs_out = run_as("alice", f"aos-sandbox job logs alpha {job_id}")
      assert logs_out == "0123456789ABCDEF", repr(logs_out)

      # Detached sleep + kill.
      sleep_jid = int(run_as(
          "alice",
          "aos-sandbox exec --detach alpha -- /bin/sleep 60",
      ).strip())
      run_as("alice", f"aos-sandbox job kill alpha {sleep_jid}")
      kill_rc = vm.succeed(
          _as_cmd("alice", f"aos-sandbox job wait alpha {sleep_jid}; echo $?")
      ).strip().splitlines()[-1]
      assert int(kill_rc) == 128 + 15, f"expected 143 (SIGTERM), got {kill_rc}"

      # 8. Confinement verification inside the running sandbox.
      status_proc = run_as("alice", "aos-sandbox exec alpha -- /bin/cat /proc/self/status")
      assert "NoNewPrivs:\t1" in status_proc, status_proc

      # Verify CapBnd has none of the forbidden capabilities:
      # CAP_NET_ADMIN(12), CAP_NET_RAW(13), CAP_SYS_MODULE(16), CAP_MKNOD(27), CAP_BPF(39).
      cap_bnd_line = [l for l in status_proc.splitlines() if l.startswith("CapBnd:")][0]
      cap_bnd = int(cap_bnd_line.split()[1], 16)
      for forbidden_bit in (12, 13, 16, 27, 39):
          assert (cap_bnd & (1 << forbidden_bit)) == 0, (
              f"forbidden cap bit {forbidden_bit} set in {cap_bnd:#x}"
          )

      # Verify user namespace UID mapping covers 65536 UIDs.
      uid_map = run_as("alice", "aos-sandbox exec alpha -- /bin/cat /proc/self/uid_map").strip()
      assert "65536" in uid_map, uid_map

      # 9. XFS project quota enforcement (alpha has 32M quota; writing 40M into /work must fail).
      fail_as(
          "alice",
          "aos-sandbox exec alpha -- /bin/dd if=/dev/zero of=/work/fill.bin bs=1M count=40",
      )
      run_as("alice", "aos-sandbox exec alpha -- /bin/rm -f /work/fill.bin")

      # 10. Freeze, thaw, stop, remove.
      run_as("alice", "aos-sandbox freeze alpha")
      assert json.loads(run_as("alice", "aos-sandbox status --json alpha"))["phase"] == "frozen"

      run_as("alice", "aos-sandbox thaw alpha")
      assert json.loads(run_as("alice", "aos-sandbox status --json alpha"))["phase"] == "running"
      assert "alive" in run_as("alice", "aos-sandbox exec alpha -- /bin/echo alive")

      run_as("alice", "aos-sandbox stop alpha")
      assert json.loads(run_as("alice", "aos-sandbox status --json alpha"))["phase"] == "stopped"

      run_as("alice", "aos-sandbox remove alpha")
      assert json.loads(run_as("alice", "aos-sandbox list --json"))["sandboxes"] == []

      # 11. Audit journal records & fail-closed behavior when aos-audit is stopped.
      audit_dump = vm.succeed(
          "journalctl --namespace=aos-audit --no-pager -o json _SYSTEMD_UNIT=aos-sandboxd.service _UID=0"
      )
      for expected_op in ("create", "start", "freeze", "thaw", "stop", "remove"):
          assert f'"AOS_OP":"{expected_op}"' in audit_dump or f'"AOS_OP": "{expected_op}"' in audit_dump, (
              f"missing audit op {expected_op}"
          )

      # Stop aos-audit socket & service -> mutations must fail closed (unavailable) with zero state change.
      vm.succeed("systemctl stop systemd-journald@aos-audit.service systemd-journald@aos-audit.socket")
      unavail_rc = vm.succeed(
          _as_cmd(
              "alice",
              f"aos-sandbox create should-fail --base {shlex.quote(SANDBOX_BASE)}; echo $?",
          )
      ).strip().splitlines()[-1]
      assert unavail_rc != "0", f"expected non-zero fail-closed exit when aos-audit stopped, got {unavail_rc}"

      # Restart aos-audit and verify no residue sandbox was created while audit was down.
      vm.succeed("systemctl start systemd-journald@aos-audit.socket")
      assert json.loads(run_as("alice", "aos-sandbox list --json"))["sandboxes"] == []
    '';
  }
