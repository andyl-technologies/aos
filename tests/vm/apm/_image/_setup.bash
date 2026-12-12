# Image registry setup helper extracted from tests/vm/apm/image.nix.
# Embedded via builtins.readFile after fixture preamble and store path exports.

setup_image_registry_workflow() {
  local formats=("$@")
  local format_count=${#formats[@]}
  local formats_csv=""
  local fmt
  for fmt in "${formats[@]}"; do
    if [ -n "$formats_csv" ]; then
      formats_csv="$formats_csv, $fmt"
    else
      formats_csv="$fmt"
    fi
  done

  mount -o remount,rw / || true

  # System-scope apm commands require the immutable AOS root identity.
  mkdir -p /usr/lib/aos/toplevel
  printf '%s\n' 'ID=aos' 'VERSION_ID=2026.03' \
    'AOS_PACKAGE_MODULE_LIBRARY=/nix/store/00000000000000000000000000000000-aos-module-library' \
    > /usr/lib/aos/toplevel/os-release

  RAW_HASH=$(basename "$IMAGE_RAW_DISK_STORE" | cut -d- -f1)
  RAW_INFO_HASH=$(basename "$IMAGE_RAW_INFO_STORE" | cut -d- -f1)
  QCOW2_HASH=$(basename "$IMAGE_QCOW2_DISK_STORE" | cut -d- -f1)
  QCOW2_INFO_HASH=$(basename "$IMAGE_QCOW2_INFO_STORE" | cut -d- -f1)
  SERVER_HASH=$(basename "$SERVER_STORE" | cut -d- -f1)
  RAW_FILE="$IMAGE_RAW_STORE/aos-test.img.zst"
  QCOW2_FILE="$IMAGE_QCOW2_STORE/aos-test.qcow2"
  RAW_EXPECTED=$(sha256sum "$RAW_FILE" | cut -d' ' -f1)
  QCOW2_EXPECTED=$(sha256sum "$QCOW2_FILE" | cut -d' ' -f1)
  APM_STORE_LOG_PREFIX="image"

  echo "==> Maintainer: publish sysroot package and image artifacts"
  create_publish_registry image-reg
  REG_DIR="$REG_STORAGE/image-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)

  local publish_image_args=()
  for fmt in "${formats[@]}"; do
    case "$fmt" in
      raw)
        publish_image_args+=(
          --image-payload "$IMAGE_RAW_STORE"
          --image-disk "$IMAGE_RAW_DISK_STORE"
          --image-info "$IMAGE_RAW_INFO_STORE"
          --image-format raw
          --image-contract-schema aos.image.metadata/v1
        )
        ;;
      qcow2)
        publish_image_args+=(
          --image-payload "$IMAGE_QCOW2_STORE"
          --image-disk "$IMAGE_QCOW2_DISK_STORE"
          --image-info "$IMAGE_QCOW2_INFO_STORE"
          --image-format qcow2
          --image-contract-schema aos.image.metadata/v1
        )
        ;;
      *)
        fail "unknown image format: $fmt"
        ;;
    esac
  done

  publish_vm_package "$SERVER_STORE" \
    --name server \
    --version 2026.03 \
    --description "Server sysroot for image workflow tests" \
    --license MIT \
    --maintainer image-workflow@example.invalid \
    --sysroot \
    "${publish_image_args[@]}" \
    --registry image-reg \
    --no-commit

  assert_file_contains "$REG_DIR/packages/s/server.toml" \
    "sysroot = true" "published package is marked as sysroot"
  assert_file_contains "$REG_DIR/packages/s/server.toml" \
    "$SERVER_HASH" "published package records server store hash"
  assert_file_contains "$REG_DIR/packages/s/server.toml" \
    "schema_version = 2" "published image catalog requires store-backed delivery"
  assert_file_contains "$REG_DIR/packages/s/server.toml" \
    "application/vnd.aos.image-info+json" \
    "signed catalog carries per-format image-info references"
  CONTRACT_SCHEMAS=$(grep -c 'schema = "aos.image.metadata/v1"' \
    "$REG_DIR/packages/s/server.toml" || true)
  if [ "$CONTRACT_SCHEMAS" -eq "$format_count" ]; then
    pass "signed catalog binds each image to the provider contract schema"
  else
    fail "expected $format_count provider contract schemas, found $CONTRACT_SCHEMAS"
  fi

  for fmt in "${formats[@]}"; do
    case "$fmt" in
      raw)
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          "$RAW_HASH" "published package records raw image store hash"
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          'format = "raw"' "published package records raw image format"
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          "$RAW_INFO_HASH" "signed raw catalog records metadata store identity"
        ;;
      qcow2)
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          "$QCOW2_HASH" "published package records qcow2 image store hash"
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          'format = "qcow2"' "published package records qcow2 image format"
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          "$QCOW2_INFO_HASH" "signed qcow2 catalog records metadata store identity"
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          '"qemu-kvm"' "signed QCOW2 catalog carries the QEMU target"
        assert_file_contains "$REG_DIR/packages/s/server.toml" \
          '"openstack"' "signed QCOW2 catalog carries the OpenStack target"
        ;;
    esac
  done
  assert_file_not_exists "$REG_DIR/.git/aos-image-staging" \
    "publisher does not create a parallel direct-image plane"

  $APR cache generate \
    --registry image-reg \
    --output /tmp/image-cache \
    --cache-url http://127.0.0.1:18084 \
    --priority 44 \
    --no-commit
  assert_file_exists "/tmp/image-cache/$SERVER_HASH.narinfo" \
    "static cache has server narinfo"
  for fmt in "${formats[@]}"; do
    case "$fmt" in
      raw)
        assert_file_exists "/tmp/image-cache/$RAW_HASH.narinfo" \
          "static cache has raw image narinfo"
        assert_file_exists "/tmp/image-cache/$RAW_INFO_HASH.narinfo" \
          "static cache has raw image metadata narinfo"
        ;;
      qcow2)
        assert_file_exists "/tmp/image-cache/$QCOW2_HASH.narinfo" \
          "static cache has qcow2 image narinfo"
        assert_file_exists "/tmp/image-cache/$QCOW2_INFO_HASH.narinfo" \
          "static cache has qcow2 image metadata narinfo"
        ;;
    esac
  done
  assert_dir_exists "/tmp/image-cache/nar" "static cache has NAR directory"
  assert_file_contains "$REG_DIR/registry.toml" \
    "http://127.0.0.1:18084" "registry records cache URL"

  git -C "$REG_DIR" add -A
  git -C "$REG_DIR" commit -m "release: server 2026.03 images"
  git init --bare --object-format=sha256 /tmp/image-origin.git
  git -C "$REG_DIR" remote add origin /tmp/image-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  "$IP" link set lo up || true
  "$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
  if start_static_http_server /tmp/image-cache 18084 \
    /tmp/image-cache-http.log 18084; then
    CACHE_PID=$HTTP_SERVER_PID
    pass "static cache HTTP server started"
  else
    CACHE_PID=$HTTP_SERVER_PID
    cat /tmp/image-cache-http.log || true
    fail "static cache HTTP server started"
  fi

  echo "==> Consumer: sync user registry for apm show"
  export HOME=/tmp/image-consumer
  export USER=imageuser
  mkdir -p "$HOME"
  $APM registry add --no-verify file:///tmp/image-origin.git \
    --name image-reg \
    --branch "$DEFAULT_BRANCH" > /tmp/image-registry-add.out 2>&1 || {
    cat /tmp/image-registry-add.out
    fail "apm registry add syncs image registry"
  }
  cat /tmp/image-registry-add.out

  $APM show server > /tmp/image-show.out 2>&1 || {
    cat /tmp/image-show.out
    fail "apm show resolves the published sysroot package"
  }
  cat /tmp/image-show.out
  assert_file_contains /tmp/image-show.out "Package.*server" \
    "apm show displays server package"
  assert_file_contains /tmp/image-show.out "Version.*2026.03" \
    "apm show displays server version"
  assert_file_contains /tmp/image-show.out "Sysroot.*yes" \
    "apm show displays sysroot designation"
  assert_file_contains /tmp/image-show.out \
    "Image formats.*$formats_csv" \
    "apm show displays available image formats"

  echo "==> Consumer: sync system registry for apm image download"
  mkdir -p /etc/apm/registries.d /var/lib/apm/registries /var/lib/apm/remote \
    /var/lib/apm/cache /var/lib/profiles/system
  cat > /etc/apm/registries.d/image-reg.toml << CFGEOF
[registry]
name = "image-reg"
url = "file:///tmp/image-origin.git"
priority = 500
enabled = true
branch = "$DEFAULT_BRANCH"
CFGEOF
  git clone --branch "$DEFAULT_BRANCH" /tmp/image-origin.git /var/lib/apm/registries/image-reg
  ln -sfn /var/lib/apm/registries/image-reg /var/lib/apm/remote/image-reg

  assert_store_valid "$SERVER_STORE" "server sysroot"
  for fmt in "${formats[@]}"; do
    case "$fmt" in
      raw)
        assert_store_valid "$IMAGE_RAW_DISK_STORE" "raw image disk"
        assert_store_valid "$IMAGE_RAW_INFO_STORE" "raw image metadata"
        ;;
      qcow2)
        assert_store_valid "$IMAGE_QCOW2_DISK_STORE" "qcow2 image disk"
        assert_store_valid "$IMAGE_QCOW2_INFO_STORE" "qcow2 image metadata"
        ;;
    esac
  done
}
