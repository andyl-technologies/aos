##! aos-sandbox-base-image — Minimal self-contained EROFS rootfs image for AOS local sandboxes.
##!
##! Produces a single immutable EROFS image file directly at `$out` so its path
##! satisfies `Spec.validStorePath` (`["", "nix", "store", name]`). Every ELF
##! executable inside the image is patched to load its shared libraries from
##! `/lib64` inside the image, allowing closure-mode sandboxes to boot cleanly
##! with an empty `/nix/store`.
{
  lib,
  stdenv,
  mkDerivation,
  bash,
  binutils,
  coreutils,
  erofs-utils,
  findutils,
  gcc-libs,
  glibc,
  grep,
  patchelf,
  remove-references-to,
  sed,
}: let
  version = "0.1.0";
  ldSoName =
    if stdenv.hostPlatform.isAarch64
    then "ld-linux-aarch64.so.1"
    else "ld-linux-x86-64.so.2";
  libDirName =
    if stdenv.hostPlatform.isAarch64
    then "lib"
    else "lib64";
in
  mkDerivation {
    pname = "aos-sandbox-base-image";
    inherit version;
    src = null;
    dontPatchELF = true;
    allowedReferences = [];
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    buildDeps = [
      bash
      binutils
      coreutils
      erofs-utils
      findutils
      grep
      patchelf
      remove-references-to
      sed
    ];
    runtimeDeps = [];
    phases = [
      {
        name = "install";
        script = ''
                    set -eu
                    root="$TMPDIR/rootfs"
                    mkdir -p \
                      "$root/bin" \
                      "$root/usr/bin" \
                      "$root/lib" \
                      "$root/lib64" \
                      "$root/etc" \
                      "$root/dev" \
                      "$root/proc" \
                      "$root/sys" \
                      "$root/run" \
                      "$root/tmp" \
                      "$root/var/tmp" \
                      "$root/work" \
                      "$root/nix/store" \
                      "$root/root" \
                      "$root/home/sandbox"
                    chmod 1777 "$root/tmp" "$root/var/tmp"

                    # Copy minimal POSIX userland binaries into /bin.
                    cp -L ${bash}/bin/bash "$root/bin/bash"
                    ln -s bash "$root/bin/sh"

                    for tool_dir in ${coreutils}/bin ${grep}/bin ${sed}/bin ${findutils}/bin; do
                      for bin in "$tool_dir"/*; do
                        [ -e "$bin" ] || continue
                        name="$(basename "$bin")"
                        [ -e "$root/bin/$name" ] && continue
                        if [ -L "$bin" ]; then
                          target="$(readlink "$bin")"
                          # Preserve relative intra-directory symlinks (e.g. multicall coreutils)
                          # instead of duplicating the target binary 100 times.
                          case "$target" in
                            */*) cp -L "$bin" "$root/bin/$name" ;;
                            *) ln -s "$target" "$root/bin/$name" ;;
                          esac
                        elif [ -f "$bin" ]; then
                          cp -L "$bin" "$root/bin/$name"
                        fi
                      done
                    done

                    # Expose /usr/bin/env -> /bin/env for scripts using standard paths.
                    if [ -e "$root/bin/env" ]; then
                      ln -s /bin/env "$root/usr/bin/env"
                    fi

                    # Collect all shared library dependencies from /bin executables into /${libDirName}.
                    cp -L "${glibc}/lib/${ldSoName}" "$root/${libDirName}/${ldSoName}"
                    chmod 0755 "$root/${libDirName}/${ldSoName}"

                    lib_search_dirs="${glibc}/lib ${gcc-libs}/lib"
                    for pkg in ${bash} ${coreutils} ${grep} ${sed} ${findutils}; do
                      for rpath_dir in $(find "$pkg" -maxdepth 2 -type d -name lib 2>/dev/null || true); do
                        lib_search_dirs="$lib_search_dirs $rpath_dir"
                      done
                    done

                    # Record all Nix store directories referenced by copied ELF files so
                    # remove-references-to scrubs every compiled-in store path cleanly.
                    refs_file="$TMPDIR/store-refs.txt"
                    : > "$refs_file"
                    for pkg in ${bash} ${coreutils} ${grep} ${sed} ${findutils} ${glibc} ${gcc-libs}; do
                      printf '%s\n' "$pkg" >> "$refs_file"
                    done

                    # Iteratively resolve NEEDED libraries (including transitive store rpaths).
                    copy_needed_libs() {
                      elf="$1"
                      rpaths="$(readelf -d "$elf" 2>/dev/null | sed -n 's/.*(\(RPATH\|RUNPATH\)).*\[\(.*\)\]/\2/p' | tr ':' ' ' || true)"
                      for rp in $rpaths; do
                        case "$rp" in
                          /nix/store/*)
                            printf '%s\n' "$(printf '%s\n' "$rp" | cut -d/ -f1-4)" >> "$refs_file"
                            ;;
                        esac
                      done
                      needed="$(readelf -d "$elf" 2>/dev/null | sed -n 's/.*(NEEDED).*Shared library: \[\(.*\)\]/\1/p' || true)"
                      for soname in $needed; do
                        [ -e "$root/${libDirName}/$soname" ] && continue
                        found=""
                        for dir in $rpaths $lib_search_dirs; do
                          if [ -f "$dir/$soname" ]; then
                            found="$dir/$soname"
                            break
                          fi
                        done
                        if [ -n "$found" ]; then
                          cp -L "$found" "$root/${libDirName}/$soname"
                          chmod 0755 "$root/${libDirName}/$soname"
                          case "$found" in
                            /nix/store/*)
                              printf '%s\n' "$(printf '%s\n' "$found" | cut -d/ -f1-4)" >> "$refs_file"
                              ;;
                          esac
                        fi
                      done
                    }

                    # Three passes resolve transitive shared library dependencies cleanly.
                    for pass in 1 2 3; do
                      for f in "$root/bin"/* "$root/${libDirName}"/*.so*; do
                        [ -f "$f" ] && [ ! -L "$f" ] || continue
                        if readelf -h "$f" >/dev/null 2>&1; then
                          copy_needed_libs "$f"
                        fi
                      done
                    done

                    # Ensure standard nss_files library is present for /etc/passwd lookups.
                    if [ -f "${glibc}/lib/libnss_files.so.2" ]; then
                      cp -L "${glibc}/lib/libnss_files.so.2" "$root/${libDirName}/libnss_files.so.2"
                      chmod 0755 "$root/${libDirName}/libnss_files.so.2"
                    fi

                    # Also capture any remaining /nix/store/<hash>-<name> string references
                    # embedded in the binaries (e.g. locale or terminfo paths).
                    for f in "$root/bin"/* "$root/${libDirName}"/*.so*; do
                      [ -f "$f" ] && [ ! -L "$f" ] || continue
                      grep -aoE '/nix/store/[a-z0-9]{32}-[A-Za-z0-9._+-]+' "$f" 2>/dev/null >> "$refs_file" || true
                    done
                    ref_args=""
                    for ref in $(sort -u "$refs_file"); do
                      ref_args="$ref_args -t $ref"
                    done

                    # Patch every ELF binary and shared library to use in-image /${libDirName},
                    # strip debug symbols, and scrub compiled-in Nix store path strings so
                    # the EROFS image is completely self-contained.
                    for f in "$root/bin"/*; do
                      [ -f "$f" ] && [ ! -L "$f" ] || continue
                      chmod u+w "$f"
                      if readelf -l "$f" 2>/dev/null | grep -q INTERP; then
                        patchelf --set-interpreter "/${libDirName}/${ldSoName}" --set-rpath "/${libDirName}" "$f"
                      fi
                      strip --strip-all "$f" 2>/dev/null || true
                      # shellcheck disable=SC2086
                      remove-references-to $ref_args "$f" 2>/dev/null || true
                    done
                    for f in "$root/${libDirName}"/*.so*; do
                      [ -f "$f" ] && [ ! -L "$f" ] || continue
                      chmod u+w "$f"
                      if [ "$(basename "$f")" != "${ldSoName}" ]; then
                        patchelf --set-rpath "/${libDirName}" "$f" 2>/dev/null || true
                        strip --strip-unneeded "$f" 2>/dev/null || true
                      fi
                      # shellcheck disable=SC2086
                      remove-references-to $ref_args "$f" 2>/dev/null || true
                    done

                    # Populate minimal /etc files inside the base image.
                    cat > "$root/etc/passwd" << 'EOF'
          root:x:0:0:root:/root:/bin/sh
          sandbox:x:1000:1000:sandbox:/home/sandbox:/bin/sh
          nobody:x:65534:65534:nobody:/:/bin/false
          EOF
                    cat > "$root/etc/group" << 'EOF'
          root:x:0:
          sandbox:x:1000:
          nogroup:x:65534:
          EOF
                    cat > "$root/etc/nsswitch.conf" << 'EOF'
          passwd: files
          group: files
          hosts: files dns
          EOF
                    cat > "$root/etc/hosts" << 'EOF'
          127.0.0.1 localhost
          ::1 localhost
          EOF
                    cat > "$root/etc/os-release" << 'EOF'
          NAME="AOS Sandbox"
          ID=aos-sandbox
          VERSION_ID="0.1"
          PRETTY_NAME="AOS Sandbox Base Image"
          EOF

                    rm -rf "$out"
                    mkfs.erofs -zlz4hc --all-root -T0 "$out" "$root"
        '';
      }
    ];
    meta = {
      description = "Minimal self-contained EROFS base image for AOS local sandboxes";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
