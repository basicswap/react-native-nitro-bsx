// psa's key slots are process-wide and every TLS transport runs on its own thread.
#ifndef NITROBSX_PSA_USER_CONFIG_H
#define NITROBSX_PSA_USER_CONFIG_H

#define MBEDTLS_THREADING_C

// No pthreads on windows; the hooks in util/platform.cpp wrap srw locks and
// condition variables, and platform_init installs them before first use.
#if defined(_WIN32)
#define MBEDTLS_THREADING_ALT
#else
#define MBEDTLS_THREADING_PTHREAD
#endif

#endif
