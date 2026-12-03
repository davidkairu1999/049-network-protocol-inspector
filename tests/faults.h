#ifndef P100_INSPECTOR_FAULTS_H
#define P100_INSPECTOR_FAULTS_H
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
void inspector_fault_mode(const char *mode);
int inspector_fault_clean(void);
void *test_malloc(size_t size);
void test_free(void *pointer);
int test_open(const char *path, int flags, ...);
int test_fstat(int descriptor, struct stat *metadata);
int test_close(int descriptor);
ssize_t test_read(int descriptor, void *buffer, size_t count);
#ifdef P100_FAULT_WRAP
#define malloc test_malloc
#define free test_free
#define open test_open
#define fstat test_fstat
#define close test_close
#define read test_read
#endif
#endif
