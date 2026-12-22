cmake_minimum_required(VERSION 3.13)

project(NitroBSX VERSION 0.2.55)

set(NitroBSX_VERSION "${NitroBSX_VERSION_MAJOR}.${NitroBSX_VERSION_MINOR}.${NitroBSX_VERSION_PATCH}")

set(MBSX_VERSION_ARGS
    -DSRC_DIR=${CMAKE_CURRENT_SOURCE_DIR}
    -DOUT=${CMAKE_CURRENT_BINARY_DIR}/version.h
    -DNitroBSX_VERSION=${NitroBSX_VERSION}
    -DNitroBSX_VERSION_MAJOR=${NitroBSX_VERSION_MAJOR}
    -DNitroBSX_VERSION_MINOR=${NitroBSX_VERSION_MINOR}
    -DNitroBSX_VERSION_PATCH=${NitroBSX_VERSION_PATCH}
    -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/GenVersion.cmake)

# Once now so version.h exists for the first configure, and again on every build
# so a commit made after configuring is not reported as the previous one.
execute_process(COMMAND ${CMAKE_COMMAND} ${MBSX_VERSION_ARGS})
add_custom_target(mbsx_version ALL
                  COMMAND ${CMAKE_COMMAND} ${MBSX_VERSION_ARGS}
                  BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/version.h
                  COMMENT "Generating version.h")

option(BUILD_STANDALONE "Build standalone target" OFF)
option(BUILD_XMR_ENGINE "Build the Monero engine library basicswap loads" OFF)
option(BSX_SECP256K1_TESTS "Build secp256k1's own tests" OFF)
# Compiled out when off, not disabled: a release build must not contain it.
option(BSX_DEBUG_RPC "Build the debug rpc listener" OFF)
option(BUILD_WASM "Build for webassembly" OFF)
option(BSX_WASM_THREADS "pthreads build (needs COOP/COEP on the page)" ON)

option(BSX_COIN_BTC "Build the Bitcoin interface" ON)
option(BSX_COIN_LTC "Build the Litecoin interface" ON)
option(BSX_COIN_PART "Build the Particl interface" ON)
option(BSX_COIN_FIRO "Build the Firo interface" ON)
option(BSX_COIN_XMR "Build the Monero interface" ON)
option(BSX_WALLET_XMR "Build the module's own Monero wallet" ON)
if(NOT (BSX_COIN_BTC OR BSX_COIN_LTC OR BSX_COIN_PART))
    message(FATAL_ERROR "At least one coin must be built")
endif()
if(BSX_WALLET_XMR AND NOT BSX_COIN_XMR)
    message(FATAL_ERROR "BSX_WALLET_XMR needs BSX_COIN_XMR")
endif()
configure_file(coin_config.h.in ${CMAKE_CURRENT_BINARY_DIR}/coin_config.h)

set(CMAKE_VERBOSE_MAKEFILE on)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_EXTENSIONS OFF)

set(c_source_files
    crypto/ctaes/ctaes.c
    contrib/sqlite3mc_amalgamation.c)

# DQS=0 makes a double-quoted token an identifier, as standard SQL has it,
# rather than falling back to a string literal when no column matches.
set_source_files_properties(contrib/sqlite3mc_amalgamation.c PROPERTIES COMPILE_DEFINITIONS
    "SQLITE_DQS=0;SQLITE_TEMP_STORE=3;SQLITE_THREADSAFE=1;SQLITE_OMIT_LOAD_EXTENSION;SQLITE_OMIT_UTF16;SQLITE_OMIT_DEPRECATED;SQLITE_OMIT_SHARED_CACHE;HAVE_CIPHER_AES_128_CBC=0;HAVE_CIPHER_AES_256_CBC=0;HAVE_CIPHER_SQLCIPHER=0;HAVE_CIPHER_RC4=0;HAVE_CIPHER_ASCON128=0;HAVE_CIPHER_AEGIS=0")
# Sanitizer builds compile with -Werror, and the amalgamation leaves variables and functions unused
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    set_property(SOURCE contrib/sqlite3mc_amalgamation.c APPEND PROPERTY COMPILE_OPTIONS
        -Wno-unused-variable -Wno-unused-but-set-variable -Wno-unused-function)
endif()

# The standalone exists to be driven by the rpc suite, so it always has it.
if(BUILD_STANDALONE)
    set(BSX_DEBUG_RPC ON)
endif()
if(BSX_DEBUG_RPC)
    add_compile_definitions(BSX_DEBUG_RPC)
endif()
if(BUILD_WASM)
    if(NOT EMSCRIPTEN)
        message(FATAL_ERROR "Configure BUILD_WASM with emcmake")
    endif()
    if(BUILD_STANDALONE)
        message(FATAL_ERROR "BUILD_WASM builds the browser library, not the standalone")
    endif()
    # Unoptimised sqlite and startup frames are large enough that starting on
    # Safari's worker stack throws "Maximum call stack size exceeded"; Chrome
    # and Firefox have a deeper stack and get through the same build. A
    # release build optimises everything and needs none of this.
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        set_source_files_properties(contrib/sqlite3mc_amalgamation.c PROPERTIES COMPILE_OPTIONS "-O2")
        set_source_files_properties(BSXModule.cpp schema.cpp PROPERTIES COMPILE_OPTIONS "-O1")
    endif()
endif()

set(cpp_source_files
    BSXContext.cpp
    BSXModule.cpp
    arith_uint256.cpp
    bsx_db.cpp
    fees.cpp
    bsx/types.cpp
    bsx/event.cpp
    coins/block_index.cpp
    coins/chainparams.cpp
    coins/btc_base/interface.cpp
    coins/btc_base/primitives.cpp
    coins/btc_base/psbt.cpp
    coins/btc_base/script.cpp
    coins/interface.cpp
    coins/registry.cpp
    coins/types.cpp
    contrib/unilib/uninorms.cpp
    contrib/unilib/utf8.cpp
    crypto/aes.cpp
    crypto/chacha20.cpp
    crypto/chacha20poly1305.cpp
    crypto/extkey.cpp
    crypto/hmac_sha512.cpp
    crypto/merkle.cpp
    crypto/poly1305.cpp
    crypto/ripemd160.cpp
    crypto/scrypt.cpp
    crypto/sealed_key.cpp
    crypto/sha256.cpp
    crypto/sha512.cpp
    crypto/util.cpp
    electrum.cpp
    height_search.cpp
    messages_npb.cpp
    mnemonic/mnemonic.cpp
    network/bridge.cpp
    network/ca_roots.cpp
    network/http_client.cpp
    network/http_digest.cpp
    network/nostr_event.cpp
    network/nostr_relay.cpp
    network/nostr_transport.cpp
    network/pem.cpp
    network/socks5.cpp
    network/tls_transport.cpp
    network/transport.cpp
    network/url.cpp
    network/websocket.cpp
    network/ws_transport.cpp
    node_client.cpp
    schema.cpp
    smsg.cpp
    smsg_pow.cpp
    support/cleanse.cpp
    support/locked_secret.cpp
    support/lockedpool.cpp
    uint256.cpp
    util/base58.cpp
    util/bech32.cpp
    util/debug.cpp
    util/rpc.cpp
    util/int.cpp
    util/platform.cpp
    util/random.cpp
    util/str.cpp
    util/thread.cpp
    util/time.cpp
    wallet/account_wallet.cpp
    wallet/base_wallet.cpp
    wallet/debug_wallet.cpp
    wallet/native_wallet.cpp
    wallet/encrypted_seed.cpp
    wallet/host_wallet.cpp)

if(BSX_COIN_BTC)
    list(APPEND cpp_source_files coins/btc/chainparams.cpp)
endif()
if(BSX_COIN_LTC)
    list(APPEND cpp_source_files
        coins/ltc/ltc.cpp
        coins/ltc/chainparams.cpp
        coins/ltc/primitives.cpp)
endif()
if(BSX_COIN_FIRO)
    list(APPEND cpp_source_files
        coins/firo/firo.cpp
        coins/firo/chainparams.cpp
        coins/firo/primitives.cpp)
endif()
if(BSX_COIN_PART)
    list(APPEND cpp_source_files
        coins/part/part.cpp
        coins/part/stake.cpp
        coins/part/chainparams.cpp
        coins/part/primitives.cpp)
endif()
if(BSX_COIN_XMR)
    set(monero_dir ${CMAKE_CURRENT_SOURCE_DIR}/contrib/monero)
    set(monero_include_dirs ${monero_dir}/bsx ${monero_dir}/src ${monero_dir}/contrib/epee/include)
    set(monero_c_files
        contrib/monero/contrib/epee/src/memwipe.c
        contrib/monero/src/crypto/crypto-ops-data.c
        contrib/monero/src/crypto/crypto-ops.c
        contrib/monero/src/crypto/hash.c
        contrib/monero/src/crypto/keccak.c
        contrib/monero/src/crypto/tree-hash.c
        contrib/monero/src/ringct/rctCryptoOps.c)
    set(monero_cpp_files
        contrib/monero/bsx/random.cpp
        contrib/monero/contrib/epee/src/mlocker.cpp
        contrib/monero/src/common/base58.cpp
        contrib/monero/src/crypto/crypto.cpp
        contrib/monero/src/ringct/rctOps.cpp
        contrib/monero/src/ringct/rctTypes.cpp)
    if(BSX_WALLET_XMR)
        list(APPEND monero_c_files contrib/monero/src/common/aligned.c)
        list(APPEND monero_cpp_files
            contrib/monero/src/device/device.cpp
            contrib/monero/src/device/device_default.cpp
            contrib/monero/src/ringct/bulletproofs.cc
            contrib/monero/src/ringct/bulletproofs_plus.cc
            contrib/monero/src/ringct/multiexp.cc
            contrib/monero/src/ringct/rctSigs.cpp)
    endif()
    set_source_files_properties(${monero_c_files} ${monero_cpp_files}
        PROPERTIES INCLUDE_DIRECTORIES "${monero_include_dirs}")
    set(xmr_cpp_files
        coins/xmr/chainparams.cpp
        coins/xmr/tx.cpp
        coins/xmr/xmr.cpp)
    set_source_files_properties(${xmr_cpp_files} PROPERTIES INCLUDE_DIRECTORIES "${monero_include_dirs}")
    list(APPEND c_source_files ${monero_c_files})
    list(APPEND cpp_source_files ${monero_cpp_files} ${xmr_cpp_files})
    if(BSX_WALLET_XMR)
        list(APPEND cpp_source_files wallet/xmr/account_wallet.cpp
             wallet/xmr/daemon.cpp wallet/xmr/epee.cpp wallet/xmr/pool.cpp wallet/xmr/scanner.cpp)
        set(xmr_wallet_monero_files wallet/xmr/builder.cpp wallet/xmr/chain.cpp wallet/xmr/decoys.cpp wallet/xmr/fee.cpp wallet/xmr/reserve_proof.cpp)
        set_source_files_properties(${xmr_wallet_monero_files} PROPERTIES INCLUDE_DIRECTORIES "${monero_include_dirs}")
        list(APPEND cpp_source_files ${xmr_wallet_monero_files})
    endif()
endif()

set(SECP256K1_EXPERIMENTAL ON CACHE BOOL "" FORCE)
# The package leaves out secp256k1's benchmarks, and its tests unless CI asks for them
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS ${BSX_SECP256K1_TESTS} CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS ${BSX_SECP256K1_TESTS} CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
if(BUILD_XMR_ENGINE)
    # secp256k1's static library links into the engine's shared one
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()
add_subdirectory(contrib/secp256k1)

# The browser build keeps mbedtls: the core does its own TLS inside the proxy's
# tunnel, so pinning works as in the native apps.
set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
if(BUILD_WASM)
    set(LINK_WITH_PTHREAD ${BSX_WASM_THREADS} CACHE BOOL "" FORCE)
else()
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    if(WIN32)
        # psa_user_config.h selects MBEDTLS_THREADING_ALT here, and mbedtls
        # includes threading_alt.h from this directory.
        set(LINK_WITH_PTHREAD OFF CACHE BOOL "" FORCE)
        include_directories(compat/mbedtls)
    else()
        set(LINK_WITH_PTHREAD ON CACHE BOOL "" FORCE)
    endif()
endif()
set(DISABLE_PACKAGE_CONFIG_AND_INSTALL OFF CACHE BOOL "" FORCE)
set(TF_PSA_CRYPTO_USER_CONFIG_FILE "${CMAKE_CURRENT_SOURCE_DIR}/network/psa_user_config.h" CACHE FILEPATH "" FORCE)
add_subdirectory(contrib/mbedtls)
include_directories(contrib/mbedtls)
include_directories(contrib/mbedtls/include)

if(WIN32)
    add_compile_definitions(_WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
    set(platform_libs ws2_32 bcrypt)
else()
    set(platform_libs)
endif()

add_compile_options(-Wall)

if(NOT EMSCRIPTEN)
    add_compile_options(-fstack-protector-strong)
    # Fortify needs optimisation, glibc warns without it
    add_compile_options($<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>)
    add_compile_options($<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>)
    add_compile_definitions(_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST _GLIBCXX_ASSERTIONS)
endif()

set(debug_options
    -Werror
    -g)

# dev options
#add_compile_options(${debug_options} -Wno-unused-variable -Wno-unused-but-set-variable)

if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    add_compile_options(-Wthread-safety)
else()
    message(WARNING "Not using clang")
endif()

if(BUILD_WASM)
    # The browser module that wraps this library is built by its host page.
    list(APPEND cpp_source_files util/log.cpp)
    if(BSX_DEBUG_RPC)
        list(APPEND cpp_source_files debug_rpc.cpp)
    endif()
    list(APPEND cpp_source_files support/coop.cpp)
    add_library(mbsx_core STATIC ${c_source_files} ${cpp_source_files})
    add_dependencies(mbsx_core mbsx_version)
    target_include_directories(mbsx_core PUBLIC . "${PROJECT_BINARY_DIR}"
        contrib/mbedtls contrib/mbedtls/include)
    target_compile_options(mbsx_core PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-fexceptions -frtti>
    )
    target_link_libraries(mbsx_core PUBLIC secp256k1 mbedtls)
    if(BSX_DEBUG_RPC)
        target_compile_definitions(mbsx_core PUBLIC BSX_DEBUG_RPC)
    endif()

    if(BSX_WASM_THREADS)
        target_compile_options(mbsx_core PUBLIC -pthread)
        target_compile_options(secp256k1 PRIVATE -pthread)
        foreach(t mbedtls mbedx509 tfpsacrypto builtin everest p256m)
            if(TARGET ${t})
                target_compile_options(${t} PRIVATE -pthread)
            endif()
        endforeach()
    endif()
elseif(BUILD_STANDALONE)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -stdlib=libc++")
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -stdlib=libc++")
        set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -stdlib=libc++")

        # libc++ only annotates std::mutex/std::scoped_lock when it was built with
        # _LIBCPP_HAS_THREAD_SAFETY_ANNOTATIONS.  Assuming it did makes every lock
        # invisible to the analysis, so every guarded access becomes a false positive.
        include(CheckCXXSourceCompiles)
        set(CMAKE_REQUIRED_FLAGS "${CMAKE_CXX_FLAGS} -Werror=thread-safety-attributes")
        check_cxx_source_compiles("
            #include <mutex>
            struct S { std::mutex m; int v __attribute__((guarded_by(m))); };
            int main() { return 0; }"
            STD_MUTEX_HAS_CAPABILITY_ATTR)
        unset(CMAKE_REQUIRED_FLAGS)
        if(STD_MUTEX_HAS_CAPABILITY_ATTR)
            add_compile_definitions(HAVE_CAPABILITY_ATTR)
        endif()
    endif()

    set(CMAKE_BUILD_TYPE "Debug")
    list(APPEND cpp_source_files
        util/log.cpp
    )
    if(BSX_DEBUG_RPC)
        list(APPEND cpp_source_files debug_rpc.cpp)
    endif()
    add_library(mbsx STATIC ${c_source_files} ${cpp_source_files})
    add_executable(BSXStandalone main.cpp)
    add_dependencies(mbsx mbsx_version)

    if(WITH_ASAN)
        message("Compiling with address sanitizer")

        target_compile_options(mbsx PRIVATE ${debug_options} -fsanitize=undefined -fsanitize=address)
        target_link_options(mbsx BEFORE PUBLIC -fsanitize=undefined -fsanitize=address PUBLIC PRIVATE)
    endif(WITH_ASAN)

    if(WITH_LSAN)
        message("Compiling with leak sanitizer")

        target_compile_options(mbsx PRIVATE ${debug_options} -fsanitize=undefined -fsanitize=leak)
        target_link_options(mbsx BEFORE PUBLIC -fsanitize=undefined PUBLIC PRIVATE -fsanitize=leak)
    endif(WITH_LSAN)

    if(WITH_TSAN)
        message("Compiling with thread sanitizer")

        target_compile_options(mbsx PRIVATE ${debug_options} -fsanitize=undefined -fsanitize=thread)
        target_link_options(mbsx BEFORE PUBLIC -fsanitize=undefined -fsanitize=thread PUBLIC PRIVATE)
    endif(WITH_TSAN)

    # WITH_FUZZ needs clang's libFuzzer; WITH_FUZZ_REPLAY builds the same targets
    # around a main() that replays inputs, and takes WITH_ASAN for its sanitizers.
    if(WITH_FUZZ)
        message("Compiling the fuzz targets with libFuzzer")

        target_compile_options(mbsx PRIVATE -fsanitize=fuzzer-no-link,address,undefined)
        target_link_options(mbsx PUBLIC -fsanitize=address,undefined)
    endif(WITH_FUZZ)
    if(WITH_FUZZ OR WITH_FUZZ_REPLAY)
        add_subdirectory(tests/fuzz)
    endif()

    target_link_libraries(mbsx secp256k1 mbedtls ${platform_libs})
    target_link_libraries(BSXStandalone mbsx)

    include_directories(contrib/darc-rpc)
    target_include_directories(mbsx PUBLIC .)
    target_include_directories(mbsx PUBLIC "${PROJECT_BINARY_DIR}")
    target_include_directories(BSXStandalone PUBLIC .)

    enable_testing()
    add_subdirectory(tests)
elseif(BUILD_XMR_ENGINE)
    if(NOT BSX_WALLET_XMR)
        message(FATAL_ERROR "BUILD_XMR_ENGINE needs BSX_WALLET_XMR")
    endif()
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE "Release")
    endif()
    list(APPEND cpp_source_files
        util/log.cpp
        engine/xmr_engine.cpp
        engine/xmr_engine_c.cpp
    )
    add_library(mbsx_xmr_engine SHARED ${c_source_files} ${cpp_source_files})
    add_dependencies(mbsx_xmr_engine mbsx_version)
    set_target_properties(mbsx_xmr_engine PROPERTIES
        C_VISIBILITY_PRESET hidden CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
    target_include_directories(mbsx_xmr_engine PRIVATE . "${PROJECT_BINARY_DIR}")
    target_link_libraries(mbsx_xmr_engine PRIVATE secp256k1 mbedtls ${platform_libs})
    # Python may load another secp256k1 (coincurve's), so the bundled libraries' symbols stay inside
    if(APPLE)
        target_link_options(mbsx_xmr_engine PRIVATE -Wl,-exported_symbol,_xe_*)
    else()
        target_link_options(mbsx_xmr_engine PRIVATE -Wl,--exclude-libs,ALL)
    endif()
    install(TARGETS mbsx_xmr_engine LIBRARY DESTINATION mbsx_engine COMPONENT engine)
elseif(CMAKE_SYSTEM_NAME STREQUAL "iOS")
    # HybridNitroBSX.cpp needs React's headers, so the pod compiles it and links this
    list(APPEND cpp_source_files util/log.cpp)
    add_library(mbsx_core STATIC ${c_source_files} ${cpp_source_files})
    add_dependencies(mbsx_core mbsx_version)
    target_include_directories(mbsx_core PUBLIC . "${PROJECT_BINARY_DIR}")
    target_compile_options(mbsx_core PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-fexceptions -frtti>
    )
    target_link_libraries(mbsx_core secp256k1 mbedtls ${platform_libs})
else()
    add_compile_options(-fexceptions)
    list(APPEND cpp_source_files
        HybridNitroBSX.cpp
    )
    if(BSX_DEBUG_RPC)
        list(APPEND cpp_source_files debug_rpc.cpp)
    endif()

    # Shared, not static: nitro loads this by name via System.loadLibrary, using
    # the androidCxxLibName declared in nitro.json.
    add_library(NitroBSX SHARED ${c_source_files} ${cpp_source_files})
    add_dependencies(NitroBSX mbsx_version)

    # Add headers search paths
    target_include_directories(NitroBSX PUBLIC .)
    target_include_directories(NitroBSX PUBLIC "${PROJECT_BINARY_DIR}")

    # Set C++ specific compile options
    set(CXX_COMPILE_OPTIONS -fexceptions -frtti -std=c++20)
    # Apply C++ compile options only to C++ files
    target_compile_options(NitroBSX PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:${CXX_COMPILE_OPTIONS}>
    )

    find_library(
        log-lib
        log
    )
    # The react-native and nitro links are added by the generated
    # NitroBSX+autolinking.cmake, which android/CMakeLists.txt includes.
    target_link_libraries(NitroBSX secp256k1 mbedtls ${log-lib})
    target_link_options(NitroBSX PRIVATE
        "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/android_exports.map")
    set_property(TARGET NitroBSX APPEND PROPERTY LINK_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/android_exports.map")
endif()

