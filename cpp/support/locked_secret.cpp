/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "support/locked_secret.h"

#include "support/cleanse.h"

#if defined(WIN32) || defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#if !defined(MAP_ANONYMOUS)
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif

namespace bsx {

void *lockedPageAlloc(size_t size)
{
    if (size == 0) {
        return nullptr;
    }
#if defined(WIN32) || defined(_WIN32)
    void *pages = VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pages) {
        return nullptr;
    }
    // The secret is kept either way, a refused lock only leaves it swappable
    VirtualLock(pages, size);
    return pages;
#else
    void *pages = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) {
        return nullptr;
    }
#if !defined(__EMSCRIPTEN__)
    // The secret is kept either way, a refused lock only leaves it swappable
    (void)mlock(pages, size);
#if defined(MADV_DONTDUMP)
    (void)madvise(pages, size, MADV_DONTDUMP);
#elif defined(MADV_NOCORE)
    (void)madvise(pages, size, MADV_NOCORE);
#endif
#endif
    return pages;
#endif
}

void lockedPageFree(void *ptr, size_t size)
{
    if (!ptr) {
        return;
    }
    memory_cleanse(ptr, size);
#if defined(WIN32) || defined(_WIN32)
    VirtualUnlock(ptr, size);
    VirtualFree(ptr, 0, MEM_RELEASE);
#else
#if !defined(__EMSCRIPTEN__)
    munlock(ptr, size);
#endif
    munmap(ptr, size);
#endif
}

} // namespace bsx
