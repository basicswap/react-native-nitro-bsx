set(fuzz_targets messages smsg decode tx module)

foreach(name ${fuzz_targets})
    add_executable(fuzz_${name} fuzz_${name}.cpp)
    target_link_libraries(fuzz_${name} mbsx)
    if(WITH_FUZZ)
        target_compile_options(fuzz_${name} PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer,address,undefined)
    else()
        target_sources(fuzz_${name} PRIVATE replay_main.cpp)
    endif()
endforeach()

target_compile_definitions(fuzz_tx PRIVATE
    $<$<BOOL:${BSX_COIN_LTC}>:FUZZ_LTC>
    $<$<BOOL:${BSX_COIN_PART}>:FUZZ_PART>
    $<$<BOOL:${BSX_COIN_FIRO}>:FUZZ_FIRO>)
target_sources(fuzz_module PRIVATE ../no_fsync.cpp)
