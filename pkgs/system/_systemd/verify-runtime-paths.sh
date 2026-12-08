# Post-install verification of systemd runtime RPATHs, handler separation, and
# configuration lookup paths. Invoked via $CONFIG_SHELL.
set -eu

: "${AOS_CRYPTSETUP:?}" "${AOS_FORBIDDEN_TOOLS:?}" "${AOS_NIX:?}" "${AOS_IS_CROSS:?}"

# PID 1 must retain dlopen libraries without inheriting the tools
# used by separate assembly and native-handler executables.
pid1_rpath=$(patchelf --print-rpath "$out/lib/systemd/systemd")
case ":$pid1_rpath:" in
  *":${AOS_CRYPTSETUP}/lib:"*) ;;
  *) echo "systemd PID 1 is missing its cryptsetup library path" >&2; exit 1 ;;
esac
for tool in $AOS_FORBIDDEN_TOOLS; do
  case ":$pid1_rpath:" in
    *":$tool/lib:"*)
      echo "systemd PID 1 retains an unrelated tool library path: $tool" >&2
      exit 1
      ;;
  esac
done

for executable in aos-systemd-credential-encrypt aos-systemd-boot-platform aos-systemd-boot-measurements aos-systemd-image-stage; do
  test -x "$handlers/bin/$executable"
  test ! -e "$out/bin/$executable"
  test ! -L "$out/bin/$executable"
done
grep -F -- "--nix-store \"${AOS_NIX}/bin/nix-store\"" \
  "$handlers/bin/aos-systemd-image-stage" >/dev/null

# Administrator state belongs to the live /etc overlay. Compiling
# the output path into systemd would let runtime tools mutate the
# package through the writable /nix overlay.
grep -F '/etc/profile.d/70-systemd-shell-extra.sh' \
  "$out/lib/tmpfiles.d/20-systemd-shell-extra.conf" >/dev/null
grep -F '/etc/profile.d/80-systemd-osc-context.sh' \
  "$out/lib/tmpfiles.d/20-systemd-osc-context.conf" >/dev/null
if grep -F "$out/etc/profile.d" \
  "$out/lib/tmpfiles.d/20-systemd-shell-extra.conf" \
  "$out/lib/tmpfiles.d/20-systemd-osc-context.conf" >/dev/null; then
  echo "systemd tmpfiles targets its immutable output" >&2
  exit 1
fi

test ! -e "$out/etc"

if [ "$AOS_IS_CROSS" = "1" ]; then
  echo "skipping target systemd path execution while cross-compiling"
else
  # Reaching request parsing proves every pinned staging tool
  # exists and resolves inside its retained package output.
  if printf '%s' '{}' | "$handlers/bin/aos-systemd-image-stage" \
    > stage-probe.out 2> stage-probe.err; then
    echo "image staging accepted an incomplete request" >&2
    exit 1
  fi
  test ! -s stage-probe.out
  grep -F 'missing field `schema`' stage-probe.err >/dev/null

  test "$($out/bin/systemd-path system-configuration)" = /etc

  unitPaths="$($out/bin/systemd-analyze unit-paths)"
  printf '%s\n' "$unitPaths" \
    | grep -Fx /etc/systemd/system >/dev/null
  if printf '%s\n' "$unitPaths" \
    | grep -Fx "$out/etc/systemd/system" >/dev/null; then
    echo "systemd runtime unit lookup includes its immutable output" >&2
    exit 1
  fi
fi
