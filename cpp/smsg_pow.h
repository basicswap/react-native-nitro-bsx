/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/
#pragma once

#include <cstddef>
#include <cstdint>

namespace bsx::smsg {

enum class PowPath { AUTO, PLAIN, SSE2, AVX2, X86_SHA, NEON, ARM_SHA };

bool powPathAvailable(PowPath path);
PowPath bestPowPath();
// The hardware threads less one, at least one
int powThreads();

// msg[0:8] gets the lowest nonce meeting the target. 0 set, 1 bad input, 2 aborted, 3 none
int setPow(unsigned char *msg, size_t msg_len, uint32_t compact_target, const int *abort = nullptr,
           int threads = 0, PowPath path = PowPath::AUTO);

} // namespace bsx::smsg
