# The suite funds and derives from LTC throughout, so it is the one coin it
# cannot be built without.
if(NOT BSX_COIN_LTC)
    message(STATUS "BSX_COIN_LTC is off: skipping test_mbsx")
    return()
endif()

set(test_source_files
    munit.c
    no_fsync.cpp
    test_mbsx.cpp
    test_crypto.cpp
    test_chacha20.cpp
    test_sha512.cpp
    test_extkey.cpp
    test_mnemonic.cpp
    test_encrypted_seed.cpp
    test_schema.cpp
    test_resume.cpp
    test_recovery.cpp
    test_confirm.cpp
    test_wallet.cpp
    test_electrum.cpp
    test_node_client.cpp
    test_tls.cpp
    test_socks5.cpp
    test_tor.cpp
    test_websocket.cpp
    test_nostr.cpp
    test_other.cpp
    test_smsg.cpp
    test_smsg_pow.cpp
    test_litecoin.cpp
    test_primitives.cpp
    test_coins_interface.cpp
    test_verify_sc_lock_tx.cpp
    test_module.cpp
    test_fees.cpp
    test_npb.cpp)

if(BSX_COIN_PART)
    list(APPEND test_source_files test_particl.cpp)
endif()
if(BSX_COIN_FIRO)
    list(APPEND test_source_files test_firo.cpp)
endif()
if(BSX_COIN_XMR)
    list(APPEND test_source_files test_xmr.cpp)
    set_source_files_properties(test_xmr.cpp PROPERTIES INCLUDE_DIRECTORIES "${monero_include_dirs}")
endif()
if(BSX_WALLET_XMR)
    list(APPEND test_source_files test_xmr_chain.cpp test_xmr_daemon.cpp test_xmr_module.cpp test_xmr_scanner.cpp test_xmr_rig.cpp test_xmr_spend.cpp)
    set_source_files_properties(test_xmr_chain.cpp test_xmr_module.cpp test_xmr_scanner.cpp test_xmr_rig.cpp test_xmr_spend.cpp PROPERTIES INCLUDE_DIRECTORIES "${monero_include_dirs}")
endif()

add_executable(test_mbsx ${test_source_files})

target_link_libraries(test_mbsx mbsx)
target_compile_definitions(test_mbsx PRIVATE BSX_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
add_test(mbsx test_mbsx)
