/*Copyright (c) 2025-2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#pragma once

#include <string>

namespace bsx {

/**
 * Rebuilds a certificate whose line breaks were lost, and refuses a non
 * certificate.
 *
 * A pem copied out of a web page, a chat message or a ticket routinely arrives
 * with its body joined into one line, which the parser rejects for want of the
 * two newlines it needs - so the failure reads as a bad certificate rather than
 * as bad formatting. Every block found is kept, so a chain survives.
 */
int normalisePem(const std::string &input, std::string &out, std::string &str_error);

} // namespace bsx
