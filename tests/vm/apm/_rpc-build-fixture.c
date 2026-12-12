#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int mkdir_if_missing(const char *path) {
  if (mkdir(path, 0755) == 0 || errno == EEXIST) {
    return 0;
  }
  fprintf(stderr, "mkdir %s: %s\n", path, strerror(errno));
  return 1;
}

int main(int argc, char **argv) {
  const char *out = getenv("out");
  const char *bash = argc > 1 ? argv[1] : NULL;
  char bin_dir[4096];
  char exe_path[4096];

  if (out == NULL || out[0] == '\0') {
    fputs("missing out environment variable\n", stderr);
    return 1;
  }
  if (bash == NULL || bash[0] == '\0') {
    fputs("missing bash store path argument\n", stderr);
    return 1;
  }

  fputs("rpc build fixture: configure\n", stderr);
  fputs("rpc build fixture: carriage-before", stderr);
  fputs("\rrpc build fixture: carriage-after\r\n", stderr);
  for (int i = 0; i < 256; i++) {
    fputc('x', stderr);
  }
  fputc('\n', stderr);
  fputs("rpc build fixture: eof-tail-without-newline", stderr);

  if (snprintf(bin_dir, sizeof(bin_dir), "%s/bin", out) >= (int)sizeof(bin_dir) ||
      snprintf(exe_path, sizeof(exe_path), "%s/rpc-build-log-fixture", bin_dir) >= (int)sizeof(exe_path)) {
    fputs("output path too long\n", stderr);
    return 1;
  }

  if (mkdir_if_missing(out) != 0 || mkdir_if_missing(bin_dir) != 0) {
    return 1;
  }

  FILE *exe = fopen(exe_path, "w");
  if (exe == NULL) {
    fprintf(stderr, "open %s: %s\n", exe_path, strerror(errno));
    return 1;
  }
  fprintf(exe, "#!%s/bin/bash\nprintf 'rpc build fixture executed\\n'\n", bash);
  if (fclose(exe) != 0) {
    fprintf(stderr, "close %s: %s\n", exe_path, strerror(errno));
    return 1;
  }
  if (chmod(exe_path, 0755) != 0) {
    fprintf(stderr, "chmod %s: %s\n", exe_path, strerror(errno));
    return 1;
  }

  return 0;
}
