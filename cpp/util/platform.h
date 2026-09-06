/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#ifndef BSX_UTIL_PLATFORM_H
#define BSX_UTIL_PLATFORM_H

namespace bsx {

// Once per process, before the first socket or tls call.  On windows this
// starts winsock and installs the mbedtls threading hooks; elsewhere it is a
// no-op.  Safe to call from any thread, any number of times.
void platform_init();

} // namespace bsx

#endif
