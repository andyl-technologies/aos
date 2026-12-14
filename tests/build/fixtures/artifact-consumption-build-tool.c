#include <ctype.h>
#include <stdio.h>

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  FILE *input = fopen(argv[1], "rb");
  if (input == NULL) return 3;
  int byte;
  while ((byte = fgetc(input)) != EOF) {
    if (fputc(toupper((unsigned char)byte), stdout) == EOF) return 4;
  }
  return fclose(input) == 0 ? 0 : 5;
}
