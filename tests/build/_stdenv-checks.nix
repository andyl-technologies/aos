##! tests/build/_stdenv-checks.nix — Stdenv cross-cutting VM integration checks.
{
  pkgs,
  testing,
}: {
  cross-cutting-c-pipeline = testing.mkVMTest {
    name = "cross-cutting-c-pipeline";
    rootfsDeps = [pkgs.binutils];
    testScript = ''
      cat > /tmp/pipeline.c << 'EOF'
      #include <stdio.h>
      int add(int a, int b) { return a + b; }
      int main(void) {
          int result = add(3, 4);
          printf("3 + 4 = %d\n", result);
          if (result != 7) return 1;
          return 0;
      }
      EOF

      echo "==> Stage 1: Preprocessing (gcc -E)"
      gcc -E /tmp/pipeline.c -o /tmp/pipeline.i

      echo "==> Stage 2: Compile to assembly (gcc -S)"
      gcc -S /tmp/pipeline.i -o /tmp/pipeline.s

      echo "==> Stage 3: Assemble to object (gcc -c)"
      gcc -c /tmp/pipeline.s -o /tmp/pipeline.o

      echo "==> Stage 4: Link to binary"
      gcc /tmp/pipeline.o -o /tmp/pipeline

      echo "==> Stage 5: Run the binary"
      /tmp/pipeline
      echo "C compilation pipeline: PASS"
    '';
  };
}
