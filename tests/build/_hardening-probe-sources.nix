# tests/build/_hardening-probe-sources.nix — C/C++ source fixtures for cc-wrapper hardening probes
{
  # Source with a stack object (forces stack-protector coverage) and a call
  # to a fortifiable libc function (so __*_chk is observable when Fortify is
  # active).
  probeSrc = builtins.toFile "hardening-probe.c" ''
    #include <string.h>
    #include <stdio.h>

    __attribute__((noinline)) void copy(char *dst, const char *src) {
      char buf[64];
      strcpy(buf, src);
      strcpy(dst, buf);
    }

    int main(int argc, char **argv) {
      char out[128];
      copy(out, argc > 1 ? argv[1] : "hello");
      printf("%s\n", out);
      return 0;
    }
  '';

  # Compile-only sources that assert the active Fortify level via the
  # preprocessor. The wrapper defines _FORTIFY_SOURCE on the command line, so
  # the #if is evaluated against the effective level.
  fortify2Src = builtins.toFile "fortify2.c" ''
    #include <string.h>
    #if !defined(_FORTIFY_SOURCE) || _FORTIFY_SOURCE != 2
    #error "expected _FORTIFY_SOURCE=2"
    #endif
    int main(void) { return 0; }
  '';

  fortifyOffSrc = builtins.toFile "fortify-off.c" ''
    #include <string.h>
    #ifdef _FORTIFY_SOURCE
    #error "expected no _FORTIFY_SOURCE"
    #endif
    int main(void) { return 0; }
  '';

  # Non-literal format string: rejected under -Werror=format-security, accepted
  # when the format token is disabled.
  formatSrc = builtins.toFile "format.c" ''
    #include <stdio.h>
    void emit(const char *s) { printf(s); }
    int main(int argc, char **argv) {
      emit(argv[0]);
      return argc;
    }
  '';

  cxxAssertSrc = builtins.toFile "cxx-assert.cc" ''
    #ifndef _GLIBCXX_ASSERTIONS
    #error "expected _GLIBCXX_ASSERTIONS"
    #endif
    int main() { return 0; }
  '';

  flexSrc = builtins.toFile "flex.c" ''
    struct s {
      int n;
      int data[3];
    };
    int main(void) { return sizeof(struct s) > 0 ? 0 : 1; }
  '';

  # PCRE2 JIT runtime smoke test under strict CET. PCRE2 has no shadowstack
  # opt-out, so its JIT-generated code must execute correctly in a
  # shadow-stack-enabled process. Built and run on x86_64 only.
  pcre2JitSrc = builtins.toFile "pcre2-jit.c" ''
    #define PCRE2_CODE_UNIT_WIDTH 8
    #include <pcre2.h>
    #include <string.h>
    #include <stdio.h>

    int main(void) {
      int errnum;
      PCRE2_SIZE erroff;
      pcre2_code *re = pcre2_compile((PCRE2_SPTR)"a(b|c)+d",
                                     PCRE2_ZERO_TERMINATED, 0,
                                     &errnum, &erroff, NULL);
      if (!re) { fprintf(stderr, "compile failed\n"); return 1; }
      if (pcre2_jit_compile(re, PCRE2_JIT_COMPLETE) != 0) {
        fprintf(stderr, "jit_compile failed\n");
        return 2;
      }
      pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
      PCRE2_SPTR subj = (PCRE2_SPTR)"abcbcd";
      int rc = pcre2_jit_match(re, subj, strlen((const char *)subj),
                               0, 0, md, NULL);
      if (rc < 1) { fprintf(stderr, "jit_match rc=%d\n", rc); return 3; }
      printf("jit match ok rc=%d\n", rc);
      return 0;
    }
  '';
}
