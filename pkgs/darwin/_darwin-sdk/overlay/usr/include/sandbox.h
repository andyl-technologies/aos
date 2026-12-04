#ifndef _SANDBOX_H_
#define _SANDBOX_H_

#include <stdint.h>
#include <sys/cdefs.h>

#define SANDBOX_NAMED 0x0001
#define SANDBOX_NAMED_EXTERNAL 0x0003

__BEGIN_DECLS
extern const char *const kSBXProfileNoInternet;
extern const char *const kSBXProfileNoNetwork;
extern const char *const kSBXProfileNoWrite;
extern const char *const kSBXProfileNoWriteExceptTemporary;
extern const char *const kSBXProfilePureComputation;

int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
void sandbox_free_error(char *errorbuf);
__END_DECLS

#endif
