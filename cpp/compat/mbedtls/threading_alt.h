/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

// Pulled in by mbedtls/threading.h under MBEDTLS_THREADING_ALT.  Both windows
// primitives are a single pointer, mirrored here so this header stays free of
// windows.h and the macros it leaks.  util/platform.cpp supplies the hooks.

#ifndef BSX_COMPAT_MBEDTLS_THREADING_ALT_H
#define BSX_COMPAT_MBEDTLS_THREADING_ALT_H

typedef struct bsx_platform_mutex {
    void *ptr;
} mbedtls_platform_mutex_t;

typedef struct bsx_platform_condition_variable {
    void *ptr;
} mbedtls_platform_condition_variable_t;

#endif
