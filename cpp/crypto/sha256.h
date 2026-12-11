/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/
#pragma once

#include <cstddef>
#include <cstdint>

namespace bsx::sha256 {

// Runs n_blocks 64-byte blocks through the compression function, updating state in place
using TransformFn = void (*)(uint32_t *state, const unsigned char *blocks, size_t n_blocks);

void initialize(uint32_t *state);
void transformPlain(uint32_t *state, const unsigned char *blocks, size_t n_blocks);

class CpuFeatures {
  public:
    bool sse2{false};
    bool avx2{false};
    bool x86_sha{false};
    bool neon{false};
    bool arm_sha{false};
};

// Detected once, on first use
const CpuFeatures &cpuFeatures();
// The transform on the CPU's SHA instructions, nullptr without them
TransformFn hardwareTransform();

} // namespace bsx::sha256
