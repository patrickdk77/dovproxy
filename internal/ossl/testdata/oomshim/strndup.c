/* A strndup that fails for the name oom.test, as when malloc fails, for
   TestHelloCallbackOutOfMemory. Every other call goes to libc's. */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>

char *strndup(const char *s, size_t n)
{
	static char *(*next)(const char *, size_t);

	if (n == 8 && memcmp(s, "oom.test", 8) == 0) {
		errno = ENOMEM;
		return NULL;
	}
	if (next == NULL)
		next = (char *(*)(const char *, size_t))dlsym(RTLD_NEXT, "strndup");
	return next(s, n);
}
