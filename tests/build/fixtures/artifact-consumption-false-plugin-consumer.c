#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  if (strcmp(argv[1], "failed-exec") == 0) {
    char *const arguments[] = {argv[2], NULL};
    execv(argv[2], arguments);
    return fputs("helper-ok\n", stdout) < 0 ? 3 : 0;
  }
  if (strcmp(argv[1], "open-only") == 0) {
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0) return 4;
    if (close(fd) != 0) return 5;
    return fputs("data-ok\n", stdout) < 0 ? 6 : 0;
  }
  int flags = strcmp(argv[1], "failed-open") == 0 ? O_WRONLY | O_TRUNC : O_RDONLY;
  int fd = open(argv[2], flags);
  if (strcmp(argv[1], "failed-open") == 0) {
    if (fd >= 0) return 7;
  } else {
    if (fd < 0) return 8;
    char byte;
    if (read(fd, &byte, 1) != 1) return 9;
    if (close(fd) != 0) return 10;
  }
  return fputs("plugin-ok\n", stdout) < 0 ? 11 : 0;
}
