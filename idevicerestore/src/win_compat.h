/* win_compat.h — Windows (mingw) 下的兼容垫片
 * posix_memalign: mingw 的 stdlib.h 没有它。这里的调用方都只请求 8 字节对齐，
 * 且之后都用 free() 释放，所以直接用 malloc（x64 下 16 字节对齐）满足。
 */
#ifndef IDR_WIN_COMPAT_H
#define IDR_WIN_COMPAT_H

#ifdef _WIN32
#include <stdlib.h>
#include <errno.h>
static __inline int posix_memalign(void **memptr, size_t alignment, size_t size)
{
    void *p;
    (void)alignment;
    p = malloc(size ? size : 1);
    *memptr = p;
    return p ? 0 : ENOMEM;
}
#endif

#endif
