#include "faults.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>

static const char *selected = "";
static size_t calls, probes;
static size_t allocations, descriptors, stat_calls;
void inspector_fault_mode(const char *mode)
{
    selected = mode == NULL ? "" : mode;
    calls = probes = allocations = descriptors = stat_calls = 0;
}
int inspector_fault_clean(void) { return allocations == 0 && descriptors == 0; }
static int mode(const char *name) { return strcmp(selected, name) == 0; }
void *test_malloc(size_t size)
{
    if (mode("malloc")) { errno = ENOMEM; return NULL; }
    void *pointer = malloc(size);
    if (pointer != NULL) ++allocations;
    return pointer;
}
void test_free(void *pointer) { if (pointer != NULL) --allocations; free(pointer); }
int test_open(const char *path, int flags, ...)
{
    int descriptor;
    if ((flags & O_CREAT) != 0) {
        va_list arguments; va_start(arguments, flags);
        mode_t permissions = (mode_t)va_arg(arguments, int); va_end(arguments);
        descriptor = open(path, flags, permissions);
    } else descriptor = open(path, flags);
    if (descriptor >= 0) ++descriptors;
    return descriptor;
}
int test_fstat(int descriptor, struct stat *metadata)
{
    ++stat_calls;
    if ((mode("stat") && stat_calls == 1) || (mode("restat") && stat_calls == 2)) {
        errno = EIO; return -1;
    }
    int status = fstat(descriptor, metadata);
    if (status == 0 && mode("changed") && stat_calls == 2) ++metadata->st_mtime;
    return status;
}
int test_close(int descriptor)
{
    int status = close(descriptor);
    if (status == 0) --descriptors;
    if (status == 0 && mode("close")) { errno = EIO; return -1; }
    return status;
}
ssize_t test_read(int descriptor, void *buffer, size_t count)
{
    ++calls;
    if (mode("eintr") && calls == 1) { errno = EINTR; return -1; }
    if (mode("short") && count > 3) count = 3;
    if (mode("partial_eio")) {
        if (calls == 1 && count > 7) count = 7;
        else if (calls == 2) { errno = EIO; return -1; }
    }
    if (mode("early_eof")) return 0;
    if (count == 1 && calls > 1) {
        ++probes;
        if (mode("probe_eintr") && probes == 1) { errno = EINTR; return -1; }
        if (mode("probe_eio") && probes == 1) { errno = EIO; return -1; }
        if (mode("growth") && probes == 1) { *(unsigned char *)buffer = 0x49; return 1; }
    }
    return read(descriptor, buffer, count);
}
