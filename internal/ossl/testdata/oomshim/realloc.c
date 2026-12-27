/* A realloc that fails for a buffer that starts with "771,", the start of a JA3
   string, as when the heap is exhausted, for TestJA3OutOfMemory. Every other call
   goes to libc's. */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>

void *realloc(void *p, size_t n)
{
	static void *(*next)(void *, size_t);

	if (p != NULL && memcmp(p, "771,", 4) == 0) {
		errno = ENOMEM;
		return NULL;
	}
	if (next == NULL)
		next = (void *(*)(void *, size_t))dlsym(RTLD_NEXT, "realloc");
	return next(p, n);
}
