# Stock Git matrix validation VM test.
# Embedded by tests/vm/apm/registry_validation.nix.

run_stock_git_matrix() {
  set -e
  ip link set lo up || true
  ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  mkdir -p /tmp/git-matrix-src
  cd /tmp/git-matrix-src
  git init --object-format=sha256
  git config user.name "VM Test"
  git config user.email "vm@example.com"
  mkdir -p packages/f
  cat > registry.toml << 'EOF'
[registry]
name = "git-matrix"
EOF
  cat > packages/f/fixture.toml << 'EOF'
[package]
name = "fixture"
description = "Git matrix fixture"
license = "MIT"
maintainer = "registry@example.com"
EOF
  git add -A
  git commit -m "initial sha256 registry"
  git update-server-info
  cd /tmp

  git clone --bare /tmp/git-matrix-src /tmp/git-matrix-origin.git
  git --git-dir=/tmp/git-matrix-origin.git update-server-info

  PYTHONUNBUFFERED=1 python3 -m http.server 18081 --bind 127.0.0.1 \
    --directory /tmp/git-matrix-origin.git > /tmp/git-matrix-http.log 2>&1 &
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18081/HEAD >/dev/null; then
      break
    fi
    sleep 1
  done

  for git_bin in $GIT_FLOOR $GIT_CURRENT; do
    version=$($git_bin --version)
    version=${version##* }
    echo "==> validating stock Git $version"
    case "$version" in
      2.42.*|2.4[3-9].*|2.[5-9][0-9].*) ;;
      *) echo "Git $version is below the registry floor"; exit 1 ;;
    esac
    clone_dir="/tmp/clone-$version"
    GIT_SMART_HTTP=0 "$git_bin" clone http://127.0.0.1:18081 "$clone_dir"
    test "$($git_bin -C "$clone_dir" rev-parse --show-object-format)" = "sha256"
    test -f "$clone_dir/registry.toml"
  done

  echo "registry stock Git matrix validation passed"
}
