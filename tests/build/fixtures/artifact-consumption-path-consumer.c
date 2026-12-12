#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

// The multi-mode fixture retains every runtime provider in its own output.
// The audit separately proves that each exact path is actually consumed.
__attribute__((used)) static const char *const retained_provider_paths[] = {
  AOS_PLUGIN_PROVIDER_PATH,
  AOS_HELPER_PROVIDER_PATH,
  AOS_DATA_PROVIDER_PATH,
};

static int plugin(const char *path) {
  void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (handle == NULL) return 10;
  const char *(*value)(void) = dlsym(handle, "aos_plugin_value");
  if (value == NULL) return 11;
  fputs(value(), stdout);
  return dlclose(handle) == 0 ? 0 : 12;
}

static int helper(const char *path) {
  int pipefd[2];
  if (pipe(pipefd) != 0) return 20;
  pid_t child = fork();
  if (child < 0) return 21;
  if (child == 0) {
    close(pipefd[0]);
    if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(22);
    close(pipefd[1]);
    char *const arguments[] = {(char *)path, NULL};
    execv(path, arguments);
    _exit(23);
  }
  close(pipefd[1]);
  char buffer[128];
  ssize_t count;
  while ((count = read(pipefd[0], buffer, sizeof buffer)) > 0) {
    if (write(STDOUT_FILENO, buffer, (size_t)count) != count) return 24;
  }
  close(pipefd[0]);
  int status;
  return waitpid(child, &status, 0) == child && WIFEXITED(status)
    ? WEXITSTATUS(status) : 25;
}

static int data(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 30;
  char buffer[128];
  ssize_t count;
  while ((count = read(fd, buffer, sizeof buffer)) > 0) {
    if (write(STDOUT_FILENO, buffer, (size_t)count) != count) return 31;
  }
  return close(fd) == 0 ? 0 : 32;
}

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  if (strcmp(argv[1], "plugin") == 0) return plugin(argv[2]);
  if (strcmp(argv[1], "helper") == 0) return helper(argv[2]);
  if (strcmp(argv[1], "data") == 0) return data(argv[2]);
  return 3;
}
