# Populate initrd /etc files, systemd units, generators, handoff drop-ins,
# and verify handoff unit ordering and retained native handlers.
# Invoked via $CONFIG_SHELL by _initrd-builder.nix.
set -euo pipefail

: "${AOS_SYSTEMD:?}" "${AOS_STAGE_BUNDLE_PARENT:?}" "${AOS_STAGE_BUNDLE_DESTINATION:?}" \
  "${AOS_DEPLOYMENT_BUNDLE:?}" "${AOS_REGISTRATION:?}" "${AOS_INTERACTIVE_PATH:?}" \
  "${AOS_UPSTREAM_UNITS:?}" "${AOS_INITRD_GENERATORS:?}" \
  "${AOS_VALIDATE_BOOT_IDENTITY:?}" "${AOS_INITRD_UNITS:?}" \
  "${AOS_COMPLETION_UNIT:?}" "${AOS_CHECK_HANDOFF_UNITS_SH:?}" \
  "${AOS_PACKAGE_MODULE_LIBRARY:?}" "${AOS_JQ:?}"

# ── 5. /etc skeleton ───────────────────────────────────────────
printf '%s\n' "${AOS_MODULES_LOAD_CONF:-}" > root/etc/modules-load.d/initrd.conf

# The root device is specified via root= on the kernel cmdline.
# systemd-fstab-generator processes root= and synthesises
# sysroot.mount with proper initrd-root-fs.target linkage.
# An /etc/fstab entry for root would conflict (duplicate
# sysroot.mount) and make the generator exit 1, breaking the
# initrd target chain. Write an empty fstab so the generator
# has nothing to conflict with.
touch root/etc/fstab

cat > root/etc/os-release <<'OSREL'
NAME="AOS"
ID=aos
PRETTY_NAME="ANDYL OS (initrd)"
OSREL
cp root/etc/os-release root/etc/initrd-release

mkdir -p "$AOS_STAGE_BUNDLE_PARENT"
ln -s "$AOS_DEPLOYMENT_BUNDLE" "$AOS_STAGE_BUNDLE_DESTINATION"
install -D -m 0444 "${AOS_REGISTRATION}/registration" root/lib/aos/initrd/registration
registrationDigest=$(sha256sum root/lib/aos/initrd/registration)
printf '%s\n' "${registrationDigest%% *}" > root/lib/aos/initrd/registration.sha256
mkdir -p root/nix/var/nix/db root/nix/var/nix/gcroots

# Make the interactive stage-1 recovery shells usable:
cat > root/etc/profile <<PROFILE
export PATH="${AOS_INTERACTIVE_PATH}"
export PAGER=less
PROFILE

# /etc/hosts -- localhost plus GCP's metadata.google.internal, which
# is the one cloud metadata endpoint reached by name rather than IP
# literal. No stage-1 DNS resolver, so this static map stands in.
cat > root/etc/hosts <<'HOSTS'
127.0.0.1 localhost
::1 localhost
169.254.169.254 metadata.google.internal metadata
HOSTS

: > root/etc/machine-id

# ── 6. Upstream systemd units and generators ───────────────────
for u in $AOS_UPSTREAM_UNITS; do
  if [ ! -e "${AOS_SYSTEMD}/lib/systemd/system/${u}" ]; then
    echo "initrd-builder: upstream systemd unit missing: ${u}" >&2
    exit 1
  fi
  ln -sfn "${AOS_SYSTEMD}/lib/systemd/system/${u}" "root/lib/systemd/system/${u}"
done

for g in $AOS_INITRD_GENERATORS; do
  if [ ! -e "${AOS_SYSTEMD}/lib/systemd/system-generators/${g}" ]; then
    echo "initrd-builder: upstream systemd generator missing: ${g}" >&2
    exit 1
  fi
  ln -sfn "${AOS_SYSTEMD}/lib/systemd/system-generators/${g}" \
    "root/lib/systemd/system-generators/${g}"
done

if [ "$AOS_VALIDATE_BOOT_IDENTITY" = "1" ]; then
  # Keep the upstream verity implementation under a private,
  # non-generator name. A runtime service invokes it only after
  # procfs and /run are authoritative, validates its exact root-unit
  # output, and makes that unit actionable behind the identity guard.
  cp "${AOS_SYSTEMD}/lib/systemd/system-generators/systemd-veritysetup-generator" \
    root/lib/systemd/aos-systemd-veritysetup-generator
  chmod 0755 root/lib/systemd/aos-systemd-veritysetup-generator
fi

# ── 7. Rendered initrd units from boot.initrd.systemd.* ────────
# Matches generateUnits output -- a directory whose entries are
# unit files and dependency directories (*.wants, *.requires).
if [ -d "${AOS_INITRD_UNITS}" ]; then
  cp -a "${AOS_INITRD_UNITS}/." root/etc/systemd/system/ || true
fi

# ── 7a. Network configuration rendered from native bootstrap policy.
mkdir -p root/etc/systemd/network
if [ -n "${AOS_INITRD_NETWORK_DIR:-}" ] && [ -d "${AOS_INITRD_NETWORK_DIR}" ]; then
  cp -a "${AOS_INITRD_NETWORK_DIR}/." root/etc/systemd/network/ || true
fi

# ── 7c. Enable systemd-networkd-wait-online via network-online.target.
#    [Install] sections of systemd's packaged units aren't realized
#    in the initrd, so this .wants symlink makes `systemctl start
#    network-online.target` pull in wait-online -> networkd. The
#    rendered-units copy above left /etc/systemd/system read-only
#    (store perms), so make it writable before adding the subdir.
chmod u+w root/etc/systemd/system
mkdir -p root/etc/systemd/system/network-online.target.wants
ln -sfn /lib/systemd/system/systemd-networkd-wait-online.service \
  root/etc/systemd/system/network-online.target.wants/systemd-networkd-wait-online.service

# ── 8. Masked units ─────────────────────────────────────────────
chmod u+w root/etc/systemd/system
for u in ${AOS_MASKED_UNITS:-}; do
  rm -f "root/etc/systemd/system/${u}" "root/lib/systemd/system/${u}"
  ln -sfn /dev/null "root/etc/systemd/system/${u}"
done

# Check completion before isolation stops udev and other prerequisites.
# Requiring the completion target through teardown would retain those
# daemons, which conflict with the upstream switch-root transaction.
mkdir -p root/etc/systemd/system/initrd-cleanup.service.d
printf '%s\n' '[Service]' \
  "ExecStartPre=${AOS_SYSTEMD}/bin/systemctl --quiet is-active ${AOS_COMPLETION_UNIT}" \
  > root/etc/systemd/system/initrd-cleanup.service.d/50-aos-handoff.conf

# Upstream Wants links do not propagate failure to the actual service.
# Guard both entry points, including direct target or service starts.
for entrypoint in initrd-switch-root.target initrd-switch-root.service; do
  mkdir -p "root/etc/systemd/system/$entrypoint.d"
  printf '%s\n' '[Unit]' \
    'Requires=initrd-cleanup.service' \
    'After=initrd-cleanup.service' \
    > "root/etc/systemd/system/$entrypoint.d/50-aos-handoff.conf"
done

# The contract describes the rendered graph, so validate the actual
# unit files and dependency links after every copy and mask step.
# shellcheck disable=SC2086
"$CONFIG_SHELL" "$AOS_CHECK_HANDOFF_UNITS_SH" "$AOS_COMPLETION_UNIT" ${AOS_REQUIRED_UNITS:-}

# Admission verifies exact NAR identities. Every retained immutable
# output must survive assembly byte-for-byte, including nonexecutables.
test -f "root${AOS_PACKAGE_MODULE_LIBRARY}/default.nix"

# Stage admission invokes the exact selected package handlers.
# Resolve them from the sealed package documents after trimming.
# A symlink must stay a single-component sibling (multicall binary alias)
# so it can never resolve against the build host's store instead of an
# entry retained in the archive.
"${AOS_JQ}" -r \
  '.graph.nodes[] | select(.handler.kind == "process") | .handler.executable' \
  "${AOS_DEPLOYMENT_BUNDLE}/transaction.json" \
  | sort -u \
  | while IFS= read -r executable; do
      if test -L "root$executable"; then
        target="$(readlink "root$executable")"
        case "$target" in
          ""|/*|*/*|.|..)
            echo "initrd-builder: native handler $executable symlink $target escapes its directory" >&2
            exit 1
            ;;
        esac
        resolved="$(dirname "root$executable")/$target"
        test ! -L "$resolved" \
          && test -f "$resolved" \
          && test -x "$resolved" || {
          echo "initrd-builder: native handler $executable target $target is absent" >&2
          exit 1
        }
      else
        test -f "root$executable" \
          && test -x "root$executable" || {
          echo "initrd-builder: native handler $executable is absent" >&2
          exit 1
        }
      fi
    done
