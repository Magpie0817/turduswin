#ifndef HFS_WIN_COMPAT_H
#define HFS_WIN_COMPAT_H
#include <sys/stat.h>
#include <stddef.h>
#include <sys/types.h>
#ifndef lstat
#define lstat stat
#endif
#ifndef S_ISLNK
#define S_ISLNK(m) 0
#endif
static inline long readlink(const char *path, char *buf, size_t bufsiz) { (void)path; (void)buf; (void)bufsiz; return -1; }
#endif
