#ifndef AOS_BAZEL_PTHREAD_SPAWN_H
#define AOS_BAZEL_PTHREAD_SPAWN_H
#include <spawn.h>
#include <sys/qos.h>

__BEGIN_DECLS
int posix_spawnattr_set_qos_class_np(posix_spawnattr_t *attr,
                                     qos_class_t qos_class);
__END_DECLS
#endif
