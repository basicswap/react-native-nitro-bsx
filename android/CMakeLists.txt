cmake_minimum_required(VERSION 3.13)
project(NitroBSX)

set(CMAKE_VERBOSE_MAKEFILE ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_EXTENSIONS OFF)

# Builds the core as the NitroBSX target, the name nitro.json declares as
# androidCxxLibName and the name the generated cmake below appends to.
add_subdirectory(../cpp NitroBSX_build)

# Adds the nitrogen sources, include paths and react-native/nitro links.
# Relative to this file rather than CMAKE_SOURCE_DIR, which differs between a
# standalone configure and the one gradle drives.
include(${CMAKE_CURRENT_SOURCE_DIR}/../nitrogen/generated/android/NitroBSX+autolinking.cmake)

# The generated file sets its include paths and its build flag with
# add_definitions/include_directories, which apply to this directory. NitroBSX is
# created in ../cpp by the add_subdirectory above, so it never sees them - the
# generated sources then fail to find their own headers. Re-apply to the target.
target_include_directories(NitroBSX PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/../nitrogen/generated/shared/c++
  ${CMAKE_CURRENT_SOURCE_DIR}/../nitrogen/generated/android
)
target_compile_definitions(NitroBSX PRIVATE BUILDING_NITROBSX_WITH_GENERATED_CMAKE_PROJECT)

# Nitrogen emits registerAllNatives() but leaves the JNI entry point to us.
target_sources(NitroBSX PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/main/cpp/cpp-adapter.cpp)
