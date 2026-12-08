##! Real-binary Garage conditional PutObject contract.
##!
##! Starts one single-node Garage and runs conditional-writes.py against its
##! S3 endpoint: create-if-absent, If-Match with current and stale ETags,
##! unsupported precondition forms, x-amz-checksum-sha256 on the conditional
##! path, and concurrent conditional writers racing on one key. On a single
##! node every conditional writer shares one per-key lock, so exactly one
##! racer must win each round.
{
  testing,
  self,
  renderedConfig,
  coreutils,
  grep,
  iproute2,
  python3,
}: let
  client = builtins.path {
    path = ./conditional-writes.py;
    name = "garage-conditional-writes.py";
  };
in
  testing.mkVMTest {
    name = "storage-garage-conditional-writes";
    rootfsDeps = [
      self
      renderedConfig
      client
      coreutils
      grep
      iproute2
      python3
    ];
    memory = 1536;

    # Two vCPUs let the racing requests overlap inside Garage, not only
    # interleave at await points.
    headlessVcpuCount = 2;

    testScript = ''
      set -eu

      ip link set lo up
      printf '%s\n' 'garage:x:804:804:Garage:/var/lib/aos-pkg-garage:/sbin/nologin' >> /etc/passwd
      printf '%s\n' 'garage:x:804:' >> /etc/group
      install -d -m 0750 -o 804 -g 804 \
        /var/lib/aos-pkg-garage /var/lib/aos-pkg-garage/meta \
        /var/lib/aos-pkg-garage/data /run/garage
      printf '%s\n' '1799bccfd7411eddcf9ebd316bc1f5287ad12a68094e1c6ac6abde7e6feae1ec' \
        >/run/garage/rpc-secret
      chown 804:804 /run/garage/rpc-secret
      chmod 0600 /run/garage/rpc-secret

      garage_cli() {
        GARAGE_RPC_SECRET_FILE=/run/garage/rpc-secret \
          garage -c ${renderedConfig} "$@"
      }

      chroot --userspec=804:804 / \
        env GARAGE_RPC_SECRET_FILE=/run/garage/rpc-secret \
        garage -c ${renderedConfig} server >/tmp/garage.log 2>&1 &
      server_pid=$!
      cleanup() {
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
      }
      trap cleanup EXIT

      ready=false
      for attempt in $(seq 1 60); do
        if garage_cli status >/tmp/status.out 2>&1; then
          ready=true
          break
        fi
        sleep 1
      done
      if [ "$ready" != true ]; then
        cat /tmp/garage.log >&2
        exit 1
      fi

      node_id=$(garage_cli node id -q | cut -d@ -f1)
      garage_cli layout assign -z dc1 -c 1G "$node_id"
      garage_cli layout apply --version 1

      garage_cli key create conditional-key
      garage_cli bucket create conditional
      garage_cli bucket allow --read --write --owner conditional --key conditional-key
      garage_cli key info --show-secret conditional-key >/tmp/key.out
      key_id=$(grep 'Key ID:' /tmp/key.out | tr -s ' \t' ' ' | cut -d' ' -f3)
      secret=$(grep 'Secret key:' /tmp/key.out | tr -s ' \t' ' ' | cut -d' ' -f3)
      test -n "$key_id"
      test -n "$secret"

      if ! python3 ${client} 127.0.0.1:43900 aos-test conditional "$key_id" "$secret"; then
        tail -n 200 /tmp/garage.log >&2
        exit 1
      fi
    '';
  }
