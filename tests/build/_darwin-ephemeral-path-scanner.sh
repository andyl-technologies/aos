# Ephemeral path scanner check extracted from tests/build/darwin-package-matrix.nix.
# Embedded via builtins.readFile after awk fixture path export.

assert_classification() {
  expected="$1"
  file="$2"
  text="$3"
  if printf '%s\n' "$text" \
    | gawk -v file="$file" -f "$EPHEMERAL_PATHS_AWK"; then
    actual=leak
  else
    actual=clean
  fi
  if test "$actual" != "$expected"; then
    printf 'Expected %s, got %s in %s: %s\n' "$expected" "$actual" "$file" "$text" >&2
    exit 1
  fi
}

cmake=/nix/store/fixture-cmake-4/bin/cmake
buildx=/nix/store/fixture-docker-buildx-1/bin/docker-buildx
ordinary=/nix/store/fixture-other-1/bin/tool

for method in commands targets; do
  assert_classification clean "$cmake" "/build/$method"
  assert_classification clean "$cmake" "/build/$method/"
  assert_classification leak "$cmake" "/build/$method/source.c"
  assert_classification leak "$cmake" "/build/$method /build/source.c"
  assert_classification leak "$ordinary" "/build/$method"
done

prune='/build/prune/containers//checkpoints'
cancel='prefix /build/cancel/checkpoints//attestations'
assert_classification clean "$buildx" "$prune"
assert_classification clean "$buildx" "$cancel"
assert_classification leak "$ordinary" "$prune"
assert_classification leak "$ordinary" "$cancel"
assert_classification leak "$buildx" '/build/prune/source.c'
assert_classification leak "$buildx" '/build/cancel/source.c'
assert_classification leak "$buildx" "$prune /build/source.c"
assert_classification leak "$buildx" "$cancel /build/source.c"
assert_classification leak "$ordinary" 'rpath=/build/lib'
assert_classification clean "$ordinary" 'example.com/project/build/tool'

mkdir -p "$out"
printf 'PASS: 20 path classifications\n' > "$out/result"
