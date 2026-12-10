/*Copyright (c) 2026 The Basicswap developers
  Distributed under the MIT software license, see the accompanying
  file LICENSE or http://www.opensource.org/licenses/mit-license.php.*/

#include "munit.h"

#include "BSXContext.h"
#include "bsx/swap.h"

#include <secp256k1.h>

#include "coins/btc_base/script.h"
#include "coins/firo/firo.h"
#include "coins/script.h"
#include "coins/types.h"
#include "crypto/util.h"
#include "util/str.h"

#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

// Encoded by the glue's basicswap.util.address.encodeAddress over pkh 01..14
static const char *MAINNET_P2PKH = "ZzonpsrzcFuTmz7dGh9gi4Tshjn9ZK3z91";
static const char *REGTEST_P2PKH = "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj";
static const char *REGTEST_P2SH = "2EdFhMJUemaPaHbVwcy8HG6bQ8AWhqkABF6";

MunitResult test_firo_addresses(const MunitParameter params[], void *data)
{
    bsx::firo::Interface regtest(nullptr, bsx::ChainParams::REGTEST);
    bsx::firo::Interface mainnet(nullptr, bsx::ChainParams::MAINNET);

    std::vector<unsigned char> pkh;
    for (unsigned char i = 1; i <= 20; i++) {
        pkh.push_back(i);
    }
    std::vector<unsigned char> p2pkh;
    munit_assert(0 == bsx::decode_hex(p2pkh, "76a914" + bsx::hex_str(pkh) + "88ac"));

    std::vector<unsigned char> script;
    munit_assert(0 == regtest.getScriptForAddress(script, REGTEST_P2PKH));
    munit_assert(script == p2pkh);
    munit_assert(0 == mainnet.getScriptForAddress(script, MAINNET_P2PKH));
    munit_assert(script == p2pkh);

    munit_assert(0 == regtest.getScriptForPubkeyHash(script, pkh));
    munit_assert(script == p2pkh);
    munit_assert(0 != regtest.getScriptForPubkeyHash(
                          script, std::vector<unsigned char>(pkh.begin(), pkh.end() - 1)));
    std::vector<unsigned char> pkh_out;
    munit_assert(0 == regtest.getPubkeyHashFromScript(pkh_out, p2pkh));
    munit_assert(pkh_out == pkh);

    munit_assert(0 != regtest.getScriptForAddress(script, MAINNET_P2PKH));
    munit_assert(0 != mainnet.getScriptForAddress(script, REGTEST_P2PKH));
    std::vector<unsigned char> p2sh;
    munit_assert(0 == bsx::decode_hex(p2sh, "a914" + bsx::hex_str(pkh) + "87"));
    munit_assert(0 == regtest.getScriptForAddress(script, REGTEST_P2SH));
    munit_assert(script == p2sh);
    munit_assert(0 != regtest.getPubkeyHashFromScript(pkh_out, p2sh));
    munit_assert(
        0 != regtest.getScriptForAddress(script, "rltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5l62ze4"));

    std::vector<unsigned char> p2wpkh(22, 0);
    p2wpkh[1] = 20;
    munit_assert(0 != regtest.getPubkeyHashFromScript(pkh_out, p2wpkh));

    munit_assert_int(regtest.coinType(), ==, bsx::Coins::FIRO);
    munit_assert_string_equal(regtest.coinTicker(), "FIRO");
    munit_assert_int(mainnet.mainnetSlip44(), ==, 136);
    munit_assert_int(regtest.witnessScaleFactor(), ==, 1);
    munit_assert_int64(regtest.MaxMoney(), ==, 21400000LL * 100000000LL);

    return MUNIT_OK;
}

// Mainnet, from electrumx.firo.org: 80 bytes plain, 180 MTP, 120 ProgPoW from 419264
static const std::vector<std::pair<int, const char *>> MAINNET_HEADERS = {
    {0, "0200000000000000000000000000000000000000000000000000000000000000000000008327a4aae5254fd5"
        "4eafc4b74b3b1e6b718539acabfdaec97013065da72a5d36dec55354f0ff0f1e382c0200"},
    {1, "020001003352693008ef0daf1e4e966abddc1675996d614b9422c243982c1b5bb8de8143707bf5f0dce00f8a"
        "0df40792db2fa4506d728e910958b4ce95a77fb1c5ecf7980d08eb57f0ff0f1ebc0c0000"},
    {172783,
     "001000200cce6037a710f5637e7543ac9ccca529262520822b1c697ec613ceefd929bf8d182d848b59ba6836"
     "5094b44822d289ebf2afd6af39af4936411623549ccfe34582db0b5deef3081b5b6dfc0800001000a53e383a"
     "3db65c8f321b8f27dfe49e2a2400bc268fd94b3755c000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "00000000"},
    {172784,
     "00100020109584b67b0d717a258bafad337acdf917a4e9123b09f3003f9c07f0cf8805b367d6b60ce5e273cf"
     "ca20e05adfc5dfe854ac98b1aad78b2d5446581be49966dcefdc0b5deef3081b16776912000010009e405da7"
     "96fe2d743c6410bd9ed3ce50ebcf03def5ce14538bc505000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "00000000"},
    {419263,
     "00100020c043cd17b38ded6a9c4d57c14a091c5b51aaea48b9e62bf90e93122fd43a9a52e8a204382d5267a9"
     "9a3036c388bbe9e10410e3deabd8704cebc73aad80ab0ab2cc987761c2ee2d1b7eeaa30500001000b07710f0"
     "4bec61b0dad38e14beb8a948d4c86c6bbc658eb330d028000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "00000000"},
    {419264,
     "00100020a19ce2405d1ab4151768c990f90e9abeb7d80857779fb394a214af2e77f223637d07c7b38b17c23a"
     "4b54a19d144759930bc31ced2a3aeeafccba55e3af772374069a7761cd74171bc06506005f8674ab9919f623"
     "cb8e1192ae30dbac442615973d5f40089f45a2849f3ef8a052c9c95e9343e810"},
    {419265,
     "00100020356d4143a6f7956346b22840d1fec7c613850f3a36ed0bca63c5a9566467d2817371f92fdf2f5558"
     "bdba4c596ab9a8d869c5903741655fd371f605d2c5732ab7159a7761cd74171bc16506006d6be265555559a2"
     "2c11beb09316069a84c7797e37eb721ca0e4d4124d90d7e316dd458789c05fe0"},
    {691133,
     "0010002071700a8a09ac5b80b948ef4ff03c8727c37e370f029dd7e8dc0438c991d5c16fc4adc45827ecf644"
     "d03a8d11a534312cae60bbebdb14a4e790d39378df4ec7aaa9d48164b8dd0d1bbd8b0a003fcbcc69c709dd1a"
     "8fd0a9d28ba7c5d4df5d29c32e3876d0af4dad67764150fb996e5e11628a944a"},
    {691134,
     "00100020061b337e44b478e6b3bc743cda75dafe666b173bf69d68d410ef219b06f38b5dc8a9b2d21a24b460"
     "c4422e35a5d4d87191d395f2969e405125571f4faf23929f74d78164b8dd0d1bbe8b0a006b53d6624c2e656e"
     "f60a7fa5d206d01dbcdf248f3b050a83f9ba47b01c36664b9682c8fd0ab56348"},
};

// Regtest, from the rig: plain 80 bytes although past mainnet's ProgPoW time
static const char *REGTEST_HEADER_0 =
    "010000000000000000000000000000000000000000000000000000000000000000000000b8b7f5efce3af62564cb"
    "2b1035c711d9add9f59b38721e316ba6c70bd661b325dec55354ffff7f201ba4ae18";
static const char *REGTEST_HEADER_1 =
    "000000205b88ee36b68031f3d28e7405c29b62c427228adbd9b5df8a6e91c24cf0982ba4dbf6edfb19b1976296"
    "59bd09430c8eeb5513315f4e8ec4c7c4553e7f3cbe2ff2b0f6b36affff7f2001000000";

static std::shared_ptr<bsx::BlockHeader> parse_header(const bsx::firo::Interface &ci,
                                                      const char *hex, int expect_size)
{
    std::vector<unsigned char> data;
    munit_assert(0 == bsx::decode_hex(data, hex));
    munit_assert_size(data.size(), ==, (size_t)expect_size);
    auto header = ci.getBlockHeader();
    munit_assert_int(header->from_bytes(data.data(), data.size()), ==, expect_size);
    munit_assert_int(header->get_bytes_size(), ==, expect_size);
    std::vector<unsigned char> out;
    munit_assert_int(header->to_bytes(out), ==, expect_size);
    munit_assert(out == data);
    return header;
}

static bool links(const std::shared_ptr<bsx::BlockHeader> &parent,
                  const std::shared_ptr<bsx::BlockHeader> &child)
{
    return 0 == memcmp(parent->getHash().data(), child->getPrevHash(), 32);
}

MunitResult test_firo_headers(const MunitParameter params[], void *data)
{
    bsx::firo::Interface mainnet(nullptr, bsx::ChainParams::MAINNET);
    bsx::firo::Interface regtest(nullptr, bsx::ChainParams::REGTEST);

    std::map<int, std::shared_ptr<bsx::BlockHeader>> headers;
    for (const auto &[height, hex] : MAINNET_HEADERS) {
        const int size = height >= 419264 ? 120 : (height >= 172783 ? 180 : 80);
        headers[height] = parse_header(mainnet, hex, size);
    }
    const std::string mainnet_genesis = headers[0]->getHash().ToString();
    munit_assert_string_equal(mainnet_genesis.c_str(),
                              "4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233");
    for (int height : {0, 172783, 419263, 419264, 691133}) {
        munit_assert(links(headers[height], headers[height + 1]));
    }

    std::vector<unsigned char> batch;
    for (int height : {419263, 419264, 419265}) {
        headers[height]->to_bytes(batch, /* append */ true);
    }
    size_t o{0};
    std::shared_ptr<bsx::BlockHeader> prev;
    for (int expect_size : {180, 120, 120}) {
        auto header = mainnet.getBlockHeader();
        munit_assert_int(header->from_bytes(batch.data() + o, batch.size() - o), ==, expect_size);
        o += expect_size;
        munit_assert(!prev || links(prev, header));
        prev = header;
    }
    munit_assert_size(o, ==, batch.size());

    std::vector<unsigned char> cut;
    headers[419264]->to_bytes(cut);
    munit_assert(0 > mainnet.getBlockHeader()->from_bytes(cut.data(), 80));

    auto regtest_0 = parse_header(regtest, REGTEST_HEADER_0, 80);
    auto regtest_1 = parse_header(regtest, REGTEST_HEADER_1, 80);
    const std::string regtest_genesis = regtest_0->getHash().ToString();
    munit_assert_string_equal(regtest_genesis.c_str(),
                              "a42b98f04cc2916e8adfb5d9db8a2227c4629bc205748ed2f33180b636ee885b");
    munit_assert(links(regtest_0, regtest_1));
    std::vector<unsigned char> regtest_data;
    munit_assert(0 == bsx::decode_hex(regtest_data, REGTEST_HEADER_1));
    munit_assert(0 >
                 mainnet.getBlockHeader()->from_bytes(regtest_data.data(), regtest_data.size()));

    return MUNIT_OK;
}

// Mainnet, from electrumx.firo.org: a coinbase (type 5), a quorum commitment (type 6), a spend
struct TxVector {
    const char *txid;
    const char *hex;
    size_t n_in, n_out, payload;
};
static const TxVector MAINNET_TXS[] = {
    {"2a043d0e77223566817498c8d792c2ee0691d1322609e62bf93090e6f1e43574",
     "03000500010000000000000000000000000000000000000000000000000000000000000000ffffffff250370"
     "161504c157b36a0400000000162f576f6f6c79506f6f6c792052552d6669726f2d312fffffffff04f0829605"
     "000000001976a91447d60f128a0b1e9af86cc57e80e972c259ac773e88aca0acb903000000001976a9149e67"
     "78ee1011af76f6f800873032ea8e15ada4ca88ac60b8131a000000001976a91403a810519bf67cc2f7c413e7"
     "7eff240ac525f75488ac50d6dc01000000001976a9148ce509fc8fc2b152f017f1dad6971b27542585c588ac"
     "00000000460200701615005b498c5ef7733989e96431446152fa4b1600b3cda35e3df8b37c457ff6a5f8afef"
     "e89b07a90b00be732784059bff6b4134e05fb78c18256688f9776d473da250",
     1, 4, 70},
    {"349a80148180489df34d484bac83efa57b5865688a26d8c3f402513767f6f484",
     "03000600000000000000fd49010100701615000100018e60b6413cf6de15b420fbf98bee33304ccfe6f53152"
     "defe1dd17d60772d641332000000000000003200000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "00000000000000000000000000000000000000000000000000000000000000000000",
     0, 0, 329},
    {"27d5ed3f415fad7303ef967c093567a6decef2c198eb64d65bc8fcdea7590ecc",
     "0100000002ac5ffd90e20859f71a260c73affa775d6c2b451351edddd251095b7d43602af1010000006a4730"
     "44022054dd53480857bb1a786f2919e41f1e30c61dddd4b41ad4a90ba4099bb121ee460220465e5830c6bba8"
     "6edce69a4cfb6d694a6d984bc026c85852cae601effaa32cd80121037df4ac6591fd2c402030f0b8e30c5d49"
     "33275a1a9182d63b13304a4504f41a6efeffffff7d0477617d3d0e5ecb834c834438c2f7f16682bc3bba419d"
     "bde4b9d922764264010000006a4730440220735de1288a79aed07f7be0ed0febfefef722aed0f9d9529aa828"
     "b53602093d1002201780041dd203f537f4e908f40fc27a839080fa29f2b21a8586dc0f7f3f18f92801210314"
     "f6be841191372c216d4cc4cb14ea3d82fdcf07e1b8038f31f6a90f3ad08903feffffff0280ada90000000000"
     "1976a9144572b0eb2a9ac171f69250b058c7489e66e15ddd88acbc3f1400000000001976a91442ed16ae366b"
     "cf9ea97d6787daf150c8a07337dc88ac70161500",
     2, 2, 0},
};

MunitResult test_firo_transactions(const MunitParameter params[], void *data)
{
    bsx::firo::Interface mainnet(nullptr, bsx::ChainParams::MAINNET);
    for (const auto &v : MAINNET_TXS) {
        std::vector<unsigned char> raw;
        munit_assert(0 == bsx::decode_hex(raw, v.hex));
        auto tx = mainnet.getTransaction();
        munit_assert_int(tx->from_bytes(raw.data(), raw.size()), ==, (int)raw.size());
        munit_assert_size(tx->m_vin.size(), ==, v.n_in);
        munit_assert_size(tx->m_vout.size(), ==, v.n_out);
        auto *firo_tx = dynamic_cast<bsx::firo::Transaction *>(tx.get());
        munit_assert_not_null(firo_tx);
        munit_assert_size(firo_tx->m_extra_payload.size(), ==, v.payload);
        for (bool with_witness : {true, false}) {
            std::vector<unsigned char> out;
            munit_assert_int(tx->to_bytes(out, false, with_witness), ==, (int)raw.size());
            munit_assert(out == raw);
            munit_assert_int(tx->get_bytes_size(with_witness), ==, (int)raw.size());
        }
        std::vector<unsigned char> txid(32);
        munit_assert(0 == tx->getTxid(txid.data()));
        const std::string txid_hex = bsx::hex_str(txid);
        munit_assert_string_equal(txid_hex.c_str(), v.txid);

        raw.pop_back();
        munit_assert(0 > mainnet.getTransaction()->from_bytes(raw.data(), raw.size()));
    }

    std::vector<unsigned char> typed_v1;
    munit_assert(0 == bsx::decode_hex(typed_v1, MAINNET_TXS[2].hex));
    typed_v1[2] = 0x05;
    auto tx = mainnet.getTransaction();
    munit_assert_int(tx->from_bytes(typed_v1.data(), typed_v1.size()), ==, (int)typed_v1.size());
    munit_assert_int(tx->version(), ==, 0x00050001);
    std::vector<unsigned char> out;
    munit_assert_int(tx->to_bytes(out), ==, (int)typed_v1.size());
    munit_assert(out == typed_v1);

    std::vector<unsigned char> no_inputs;
    munit_assert(0 == bsx::decode_hex(no_inputs,
                                      "010000000001e80300000000000019"
                                      "76a914000000000000000000000000000000000000000088ac"
                                      "00000000"));
    tx = mainnet.getTransaction();
    munit_assert_int(tx->from_bytes(no_inputs.data(), no_inputs.size()), ==, (int)no_inputs.size());
    munit_assert_size(tx->m_vin.size(), ==, 0);
    munit_assert_size(tx->m_vout.size(), ==, 1);

    return MUNIT_OK;
}

MunitResult test_firo_sighash(const MunitParameter params[], void *data)
{
    bsx::firo::Interface mainnet(nullptr, bsx::ChainParams::MAINNET);
    std::vector<unsigned char> raw;
    munit_assert(0 == bsx::decode_hex(raw, MAINNET_TXS[2].hex));
    auto tx = mainnet.getTransaction();
    munit_assert_int(tx->from_bytes(raw.data(), raw.size()), ==, (int)raw.size());

    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    std::vector<std::vector<unsigned char>> sighashes;
    std::vector<secp256k1_ecdsa_signature> sigs;
    std::vector<secp256k1_pubkey> pubkeys;
    for (size_t i = 0; i < tx->m_vin.size(); i++) {
        const auto *txin = dynamic_cast<const bsx::btc_base::Input *>(tx->m_vin[i].get());
        munit_assert_not_null(txin);
        const auto &script_sig = txin->m_script;
        const size_t sig_len = script_sig[0];
        const size_t pubkey_len = script_sig[1 + sig_len];
        munit_assert_size(pubkey_len, ==, 33);
        munit_assert_int(script_sig[sig_len], ==, bsx::btc_base::SIGHASH_ALL);
        secp256k1_ecdsa_signature sig;
        munit_assert(
            secp256k1_ecdsa_signature_parse_der(ctx, &sig, script_sig.data() + 1, sig_len - 1));
        secp256k1_pubkey pubkey;
        const unsigned char *pubkey_data = script_sig.data() + 2 + sig_len;
        munit_assert(secp256k1_ec_pubkey_parse(ctx, &pubkey, pubkey_data, pubkey_len));

        std::vector<unsigned char> pkh(20);
        munit_assert(0 == bsx::get_pubkeyid(pkh.data(), pubkey_data));
        std::vector<unsigned char> script_code;
        munit_assert(0 == mainnet.getScriptForPubkeyHash(script_code, pkh));

        std::vector<unsigned char> sighash(32);
        bsx::SignatureHashes hashes;
        munit_assert(0 == mainnet.getSignatureHash(sighash.data(), script_code, tx.get(), i,
                                                   bsx::btc_base::SIGHASH_ALL, 0, hashes));
        munit_assert(secp256k1_ecdsa_verify(ctx, &sig, sighash.data(), &pubkey));
        munit_assert(0 != mainnet.getSignatureHash(sighash.data(), script_code, tx.get(), i,
                                                   bsx::btc_base::SIGHASH_ALL | 0x80, 0, hashes));
        sighashes.push_back(sighash);
        sigs.push_back(sig);
        pubkeys.push_back(pubkey);
    }
    munit_assert_size(sighashes.size(), ==, 2);
    munit_assert(!secp256k1_ecdsa_verify(ctx, &sigs[0], sighashes[1].data(), &pubkeys[0]));
    secp256k1_context_destroy(ctx);

    return MUNIT_OK;
}

MunitResult test_firo_lock_b_spend(const MunitParameter params[], void *data)
{
    bsx::BSXContext context;
    bsx::firo::Interface regtest(&context, bsx::ChainParams::REGTEST);

    std::vector<unsigned char> k1(32, 0x11), k2(32, 0x22), kbs(32), Kbs, pkh(20);
    munit_assert(0 == context.sumKeys(kbs.data(), k1.data(), k2.data()));
    munit_assert(0 == context.getPubkey(Kbs, kbs));
    munit_assert(0 == bsx::get_pubkeyid(pkh.data(), Kbs.data()));

    bsx::SwapTx lock_b;
    lock_b.m_txid.assign(32, 0xab);
    lock_b.m_txout_n = 1;
    lock_b.m_txout_value = 100000000;
    munit_assert(0 == regtest.getScriptForPubkeyHash(lock_b.m_txout_script, pkh));

    bsx::SwapInfo swap_info;
    swap_info.m_swap_id.assign(28, 0x01);
    swap_info.m_fee_rate_to = 1000;
    std::vector<unsigned char> dest_pkh(20, 0x05);
    munit_assert(0 == regtest.getScriptForPubkeyHash(swap_info.m_script_to, dest_pkh));

    bsx::SwapTx spend;
    std::string str_error;
    const std::vector<std::span<const unsigned char>> vkeys = {k1, k2};
    munit_assert(0 == regtest.createBLockSpendTx(spend, swap_info, lock_b, vkeys, str_error));

    const auto &raw = spend.m_tx_data;
    munit_assert_int(raw[4], ==, 1);
    auto tx = regtest.getTransaction();
    munit_assert_int(tx->from_bytes(raw.data(), raw.size()), ==, (int)raw.size());
    munit_assert_size(tx->m_vin.size(), ==, 1);
    munit_assert_size(tx->m_vout.size(), ==, 1);

    const auto *txin = dynamic_cast<const bsx::btc_base::Input *>(tx->m_vin[0].get());
    munit_assert_not_null(txin);
    munit_assert(txin->m_script_witness.empty());
    const auto &script_sig = txin->m_script;
    const size_t sig_len = script_sig[0];
    munit_assert_size(script_sig.size(), ==, 1 + sig_len + 1 + 33);
    munit_assert_int(script_sig[1 + sig_len], ==, 33);
    const std::vector<unsigned char> sig(script_sig.begin() + 1, script_sig.begin() + 1 + sig_len);
    munit_assert(std::equal(Kbs.begin(), Kbs.end(), script_sig.begin() + 2 + sig_len));
    munit_assert(0 == regtest.verifyTxSignature(raw, sig, Kbs.data(), 0, lock_b.m_txout_script,
                                                lock_b.m_txout_value));

    std::vector<unsigned char> txid(32);
    munit_assert(0 == tx->getTxid(txid.data()));
    munit_assert(txid == spend.m_txid);

    munit_assert(*tx->m_vout[0]->script() == swap_info.m_script_to);
    const int64_t fee = lock_b.m_txout_value - tx->m_vout[0]->value();
    munit_assert_int64(fee, >=, (int64_t)raw.size() * swap_info.m_fee_rate_to / 1000);
    munit_assert_size(raw.size(), <=, regtest.estLockBSpendTxVSize());

    std::vector<bsx::SwapFeeOutput> fee_outputs(2);
    for (size_t i = 0; i < fee_outputs.size(); i++) {
        munit_assert(0 == regtest.getScriptForPubkeyHash(fee_outputs[i].m_script,
                                                         std::vector<unsigned char>(20, 0x06 + i)));
        fee_outputs[i].m_value = 250000 + (int64_t)i;
    }
    bsx::SwapTx charged;
    munit_assert(0 == regtest.createBLockSpendTx(charged, swap_info, lock_b, vkeys, str_error,
                                                 false, fee_outputs));
    auto charged_tx = regtest.getTransaction();
    munit_assert_int(charged_tx->from_bytes(charged.m_tx_data.data(), charged.m_tx_data.size()), ==,
                     (int)charged.m_tx_data.size());
    munit_assert_size(charged_tx->m_vout.size(), ==, 3);
    for (size_t i = 0; i < fee_outputs.size(); i++) {
        munit_assert(*charged_tx->m_vout[i + 1]->script() == fee_outputs[i].m_script);
        munit_assert_int64(charged_tx->m_vout[i + 1]->value(), ==, fee_outputs[i].m_value);
    }
    const int64_t payout = charged_tx->m_vout[0]->value();
    const int64_t charged_fee = lock_b.m_txout_value - payout - 500001;
    munit_assert_int64(charged_fee, >, fee);
    munit_assert_int64(charged_fee, >=,
                       (int64_t)charged.m_tx_data.size() * swap_info.m_fee_rate_to / 1000);
    munit_assert_int(charged.m_txout_n, ==, 0);
    munit_assert_int64(charged.m_txout_value, ==, payout);
    munit_assert(charged.m_txout_script == swap_info.m_script_to);
    const auto *charged_in = dynamic_cast<const bsx::btc_base::Input *>(charged_tx->m_vin[0].get());
    munit_assert_not_null(charged_in);
    const auto &charged_script_sig = charged_in->m_script;
    const std::vector<unsigned char> charged_sig(
        charged_script_sig.begin() + 1, charged_script_sig.begin() + 1 + charged_script_sig[0]);
    munit_assert(0 == regtest.verifyTxSignature(charged.m_tx_data, charged_sig, Kbs.data(), 0,
                                                lock_b.m_txout_script, lock_b.m_txout_value));

    return MUNIT_OK;
}

static MunitTest tests[] = {
    {(char *)"firo_addresses", test_firo_addresses, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"firo_headers", test_firo_headers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"firo_transactions", test_firo_transactions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"firo_sighash", test_firo_sighash, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {(char *)"firo_lock_b_spend", test_firo_lock_b_spend, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

extern "C" const MunitTest *get_firo_tests() { return tests; }
