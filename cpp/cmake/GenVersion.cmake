# Regenerates version.h with the current commit, run at build time as well as at
# configure time so the hash cannot describe an earlier commit than the code it
# was compiled beside.
#
# Expects SRC_DIR, OUT and the NitroBSX_VERSION* variables on the command line, and
# takes MBSX_GIT_COMMIT from it for a source tree with no .git, as an archive is.

set(MBSX_GIT_TAG "")
if(NOT DEFINED MBSX_GIT_COMMIT)
  set(MBSX_GIT_COMMIT "")
endif()
set(MBSX_GIT_DIRTY "")

find_package(Git QUIET)
# Absent when the module is consumed as a published package rather than a
# checkout, which is not an error: the release is then the tagged version.
if(GIT_FOUND AND EXISTS "${SRC_DIR}/../.git")
  execute_process(
    COMMAND ${GIT_EXECUTABLE} describe --exact-match --tags HEAD
    WORKING_DIRECTORY ${SRC_DIR}
    OUTPUT_VARIABLE MBSX_GIT_TAG
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
  execute_process(
    COMMAND ${GIT_EXECUTABLE} rev-parse --short=12 HEAD
    WORKING_DIRECTORY ${SRC_DIR}
    OUTPUT_VARIABLE MBSX_GIT_COMMIT
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET)
  execute_process(
    COMMAND ${GIT_EXECUTABLE} diff-index --quiet HEAD --
    WORKING_DIRECTORY ${SRC_DIR}
    RESULT_VARIABLE MBSX_GIT_CHANGED
    ERROR_QUIET)
  if(NOT MBSX_GIT_CHANGED EQUAL 0)
    set(MBSX_GIT_DIRTY "-dirty")
  endif()
endif()

if(MBSX_GIT_TAG)
  set(NitroBSX_VERSION_FULL "${NitroBSX_VERSION}${MBSX_GIT_DIRTY}")
elseif(MBSX_GIT_COMMIT)
  set(NitroBSX_VERSION_FULL "${NitroBSX_VERSION}-${MBSX_GIT_COMMIT}${MBSX_GIT_DIRTY}")
else()
  set(NitroBSX_VERSION_FULL "${NitroBSX_VERSION}")
endif()

configure_file(${SRC_DIR}/version.h.in ${OUT}.tmp @ONLY)
# Only replaced when it changed, or every build would rebuild everything that
# includes it.
execute_process(COMMAND ${CMAKE_COMMAND} -E copy_if_different ${OUT}.tmp ${OUT})
execute_process(COMMAND ${CMAKE_COMMAND} -E rm -f ${OUT}.tmp)
