# Audit script extracted from tests/build/darwin-package-matrix.nix.
# Embedded via builtins.readFile after shard configuration and helper exports.

set -eu

mkdir -p "$out"
: > "$out/outputs.tsv"

audit_build_path() {
  file=$1
  # Match the sandbox root as a path boundary. Package sources
  # legitimately contain components such as src/go/build/;
  # treating every `/build/` component as ephemeral rejects
  # canonical language package names rather than build roots.
  if "$LLVM_BIN/llvm-strings" -a "$file" \
    | gawk -v file="$file" -f "$EPHEMERAL_PATHS_AWK"; then
    echo "ephemeral /build path in Darwin output: $file" >&2
    exit 1
  fi
}

audit_gnu_efi() {
  root=$1

  unexpected=$(find "$root" -type f \( \
       -perm /111 \
    -o -name '*.dylib' -o -name '*.dylib.*' \
    -o -name '*.so' -o -name '*.so.*' \
    -o -name '*.bundle' -o -name '*.node' -o -name '*.jnilib' \
    \) -print -quit)
  if [ -n "$unexpected" ]; then
    echo "gnu-efi published an executable or shared artifact: $unexpected" >&2
    exit 1
  fi

  crt_files=$(find "$root" -type f -name 'crt*.o' -print)
  if [ -z "$crt_files" ]; then
    echo "gnu-efi published no EFI CRT objects" >&2
    exit 1
  fi
  for crt in $crt_files; do
    audit_build_path "$crt"
    header=$("$LLVM_BIN/llvm-readobj" --file-headers "$crt")
    if ! printf '%s\n' "$header" | grep -F -q "Format: $expected_elf_format" \
      || ! printf '%s\n' "$header" | grep -F -q "Arch: $expected_elf_arch" \
      || ! printf '%s\n' "$header" | grep -F -q 'Type: Relocatable'; then
      echo "gnu-efi CRT is not matching ELF relocatable code: $crt" >&2
      printf '%s\n' "$header" >&2
      exit 1
    fi
  done

  archives=$(find "$root" -type f -name '*.a' -print)
  if [ -z "$archives" ]; then
    echo "gnu-efi published no EFI static archives" >&2
    exit 1
  fi
  for archive in $archives; do
    audit_build_path "$archive"
    member_count=$("$LLVM_BIN/llvm-ar" t "$archive" | wc -l)
    if [ "$member_count" -eq 0 ]; then
      echo "gnu-efi published an empty archive: $archive" >&2
      exit 1
    fi

    headers=$("$LLVM_BIN/llvm-readobj" --file-headers "$archive")
    header_count=$(printf '%s\n' "$headers" | awk '/^File: / { count++ } END { print count + 0 }')
    format_count=$(printf '%s\n' "$headers" | grep -F -c "Format: $expected_elf_format" || true)
    arch_count=$(printf '%s\n' "$headers" | grep -F -c "Arch: $expected_elf_arch" || true)
    relocatable_count=$(printf '%s\n' "$headers" | grep -F -c 'Type: Relocatable' || true)
    if [ "$header_count" -ne "$member_count" ] \
      || [ "$format_count" -ne "$member_count" ] \
      || [ "$arch_count" -ne "$member_count" ] \
      || [ "$relocatable_count" -ne "$member_count" ]; then
      echo "gnu-efi archive contains a non-matching member: $archive" >&2
      printf '%s\n' "$headers" >&2
      exit 1
    fi
  done
}

audit_output() {
  package=$1
  output_name=$2
  is_primary=$3
  root=$4

  printf '%s\t%s\t%s\n' "$package" "$output_name" "$root" \
    >> "$out/outputs.tsv"

  if [ -d "$root" ] && [ ! -L "$root" ]; then
    marker="$root/nix-support/aos-target-platform"
    if [ ! -f "$marker" ]; then
      echo "missing target-platform marker: $package.$output_name ($root)" >&2
      exit 1
    fi
    actual_platform=$(cat "$marker")
    if [ "$actual_platform" != "$expected_platform" ]; then
      echo "wrong target-platform marker on $package.$output_name: $actual_platform" >&2
      exit 1
    fi
  elif [ "$is_primary" = 1 ]; then
    echo "advertised package root is not a directory: $package ($root)" >&2
    exit 1
  elif [ ! -e "$root" ]; then
    echo "missing secondary output: $package.$output_name ($root)" >&2
    exit 1
  else
    return
  fi

  if [ "$package" = gnu-efi ]; then
    audit_gnu_efi "$root"
  fi

  # Inspect only files whose format carries an execution
  # contract. Static archives and relocatable objects are
  # deliberately excluded: gnu-efi, for example, publishes
  # architecture-specific ELF development artifacts for later
  # firmware links from a Darwin package set.
  find "$root" -type f \( \
       -perm /111 \
    -o -name '*.dylib' -o -name '*.dylib.*' \
    -o -name '*.so' -o -name '*.so.*' \
    -o -name '*.bundle' -o -name '*.node' -o -name '*.jnilib' \
    \) -print | while IFS= read -r file; do
      audit_build_path "$file"

      # GDB auto-load helpers and dSYM relocation maps
      # conventionally include the full shared-library name in
      # their source or metadata basename. Audit their text for
      # build paths, but do not classify them as shared objects.
      case "$file" in
        *-gdb.py) continue ;;
        *.dSYM/Contents/Resources/Relocations/*/*.dylib.yml) continue ;;
      esac

      magic=$(od -An -tx1 -N4 "$file" 2>/dev/null | tr -d ' \n')
      case "$magic" in
        cffaedfe|feedfacf|cefaedfe|feedface|cafebabe|bebafeca|cafebabf|bfbafeca)
          is_macho=1
          ;;
        *)
          is_macho=0
          ;;
      esac

      if [ "$is_macho" = 1 ]; then
        header=$("$LLVM_BIN/llvm-objdump" --macho --private-header "$file")
        if ! printf '%s\n' "$header" | grep -q "$expected_cpu"; then
          echo "wrong Mach-O CPU in $file: expected $expected_cpu" >&2
          printf '%s\n' "$header" >&2
          exit 1
        fi
        continue
      fi

      if [ "$magic" = 7f454c46 ]; then
        echo "ELF executable or shared library in Darwin output: $file" >&2
        exit 1
      fi

      case "$file" in
        *.dylib|*.dylib.*|*.so|*.so.*|*.bundle|*.node|*.jnilib)
          echo "non-Mach-O shared library in Darwin output: $file" >&2
          exit 1
          ;;
      esac
    done

  # Metadata that feeds downstream builds must not retain a
  # sandbox location even though it has no executable format.
  find "$root" -type f \( \
       -name '*.pc' -o -name '*.la' -o -name '*.cmake' \
    -o -name Makefile -o -name '_sysconfigdata*.py' \
    -o -name '_sysconfig_vars*.json' \
    \) -print | while IFS= read -r file; do
      audit_build_path "$file"
    done
}

run_audit_outputs

"$JQ" -r '.matrix[].path' "$NIX_ATTRS_JSON_FILE" \
  | sort -u > closure-paths

# The public SDK and compiler publications deliberately retain
# their Linux-hosted compiler SDK and wrapper so downstream cross
# compilers can consume them.
# Perl's dev output is likewise an explicitly forensic copy of
# its unsanitized build configuration; the runnable output is
# scrubbed and remains subject to the complete closure audit.
# Exclude only those documented publication roots so unrelated
# native-tool leaks remain visible.
: > audited-closure-paths
while IFS="$(printf '\t')" read -r package output_name root; do
  if [ "$package" = darwin-sdk ] \
    || [ "$package" = cc ] \
    || [ "$package" = gcc ] \
    || [ "$package" = gcc-libs ] \
    || [ "$package" = gccUnwrapped ] \
    || { [ "$package" = perl ] && [ "$output_name" = dev ]; }; then
    continue
  fi
  "$JQ" -r --arg root "$root" '
    .matrix as $nodes
    | ($nodes | map({key: .path, value: .references}) | from_entries) as $refs
    | def walk($path; $seen):
        if $seen | index($path) then
          empty
        else
          $path,
          (($refs[$path] // [])[] | walk(.; $seen + [$path]))
        end;
      walk($root; [])
  ' "$NIX_ATTRS_JSON_FILE" >> audited-closure-paths
done < "$out/outputs.tsv"
sort -u -o audited-closure-paths audited-closure-paths

# Any marked object in a Darwin runtime closure must carry the
# same target. Unmarked fixed-output sources remain valid, then
# the explicit native-tool blacklist covers compiler and build
# tooling outputs that predate the marker contract.
: > wrong-platform-paths
while IFS= read -r path; do
  marker="$path/nix-support/aos-target-platform"
  if [ -f "$marker" ]; then
    marked_platform=$(cat "$marker")
    if [ "$marked_platform" != "$expected_platform" ]; then
      # The compiler SDK is a Linux-hosted publication consumed
      # as immutable target data. Exempt only this exact role and
      # path; every other marked closure member must match the
      # Darwin target.
      if [ "$path" = "$compiler_sdk_path" ] \
        && [ "$marked_platform" = "$expected_build_platform" ]; then
        continue
      fi
      printf '%s\n' "$path" >> wrong-platform-paths
    fi
  fi
done < audited-closure-paths
if [ -s wrong-platform-paths ]; then
  echo "Darwin closure contains outputs marked for another platform:" >&2
  sort -u wrong-platform-paths >&2
  exit 1
fi

: > prohibited-native-paths
for path in "${PROHIBITED_NATIVE_PATHS[@]}"; do
  if grep -F -x -q "$path" audited-closure-paths; then
    printf '%s\n' "$path" >> prohibited-native-paths
  fi
done
if [ -s prohibited-native-paths ]; then
  echo "Darwin closure retains prohibited native build/toolchain outputs:" >&2
  sort -u prohibited-native-paths >&2
  exit 1
fi

package_count=$PACKAGE_COUNT
output_count=$OUTPUT_COUNT
closure_count=$("$JQ" '.matrix | length' "$NIX_ATTRS_JSON_FILE")
{
  printf 'schema=aos.darwin-package-matrix/v1\n'
  printf 'platform=%s\n' "$expected_platform"
  printf 'shard=%s\n' "$SHARD"
  printf 'packages=%s\n' "$package_count"
  printf 'outputs=%s\n' "$output_count"
  printf 'closure-paths=%s\n' "$closure_count"
  printf 'result=PASS\n'
} > "$out/result"
