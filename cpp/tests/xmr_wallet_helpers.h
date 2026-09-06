/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include "munit.h"

#include "coins/xmr/xmr.h"
#include "wallet/xmr/reserve_proof.h"
#include "wallet/xmr/scanner.h"

#include "xmr_test_helpers.h"

#include <array>
#include <cstring>
#include <vector>

// An output as the scanner reads it, found the way its scan finds one
inline bsx::xmr::ScannedOutput ownedOutput(bsx::xmr::Interface &ci, const TestWallet &w,
                                           const bsx::xmr::Tx &tx)
{
    std::vector<bsx::xmr::OwnedOutput> owned;
    munit_assert_int(0, ==, ci.findOwnedOutputs(owned, tx, w.a, w.spend_pubkeys, 16));
    munit_assert_size(owned.size(), ==, 1);
    bsx::xmr::ScannedOutput o;
    o.m_key = tx.outputs[owned[0].index].key;
    o.m_output = owned[0];
    return o;
}

inline std::array<unsigned char, 32> keyImageOf(const bsx::secure_bytes &spend_key,
                                                const bsx::xmr::ScannedOutput &output)
{
    std::vector<std::vector<unsigned char>> images;
    munit_assert_int(0, ==, bsx::xmr::keyImages(images, spend_key, {output}));
    std::array<unsigned char, 32> image;
    memcpy(image.data(), images.at(0).data(), 32);
    return image;
}
