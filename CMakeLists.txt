cmake_minimum_required(VERSION 3.25)
project(ws-server LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# Strict warnings, as required by the project-structure ticket.
# Applied to this project's own targets only, never to third-party code
# (uSockets/uWebSockets do not build warning-clean under -Werror).
set(WS_STRICT_WARNINGS -Wall -Wextra -Werror -Wpedantic)

# ---------------------------------------------------------------------------
# Dependencies
#
# uWebSockets is header-only for the C++ layer, but it needs the uSockets C
# library. When the project is set up with vcpkg (see vcpkg.json) the
# dependency is provided by the toolchain; until then we fall back to a local
# checkout so the tree stays buildable.
# ---------------------------------------------------------------------------
option(WS_USE_VCPKG "Resolve dependencies through vcpkg" OFF)

if(WS_USE_VCPKG AND DEFINED VCPKG_TARGET_TRIPLET)
  find_path(UWS_INCLUDE_DIR Loop.h REQUIRED)
  find_library(UWS_LIBRARY usockets REQUIRED)
else()
  set(UWS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/uWebSockets"
      CACHE PATH "Path to a local uWebSockets checkout")

  if(NOT EXISTS "${UWS_ROOT}/src/Loop.h")
    message(FATAL_ERROR
      "uWebSockets not found at ${UWS_ROOT}. "
      "Configure with -DWS_USE_VCPKG=ON (vcpkg toolchain) or place a checkout there.")
  endif()

  find_path(UWS_INCLUDE_DIR Loop.h
    PATHS "${UWS_ROOT}/src" NO_DEFAULT_PATH REQUIRED)

  # Build the uSockets C library from source, mirroring the upstream Makefile
  # (src/*.c src/eventing/*.c src/crypto/*.c).
  file(GLOB USOCKETS_SOURCES
    "${UWS_ROOT}/uSockets/src/*.c"
    "${UWS_ROOT}/uSockets/src/eventing/*.c"
    "${UWS_ROOT}/uSockets/src/crypto/*.c"
    "${UWS_ROOT}/uSockets/src/crypto/*.cpp"
  )
  if(NOT USOCKETS_SOURCES)
    message(FATAL_ERROR "No uSockets sources found under ${UWS_ROOT}/uSockets/src")
  endif()

  add_library(usockets STATIC ${USOCKETS_SOURCES})
  target_include_directories(usockets PUBLIC "${UWS_ROOT}/uSockets/src")
  # _GNU_SOURCE for the POSIX APIs uSockets uses; LIBUS_USE_OPENSSL selects the
  # OpenSSL-backed SSL implementation in src/crypto/openssl.c.
  target_compile_definitions(usockets PRIVATE _GNU_SOURCE LIBUS_USE_OPENSSL)
  target_link_libraries(usockets PUBLIC ssl crypto)
  set(UWS_LIBRARY usockets)
endif()

# ---------------------------------------------------------------------------
# zlib
#
# uWebSockets' PerMessageDeflate.h includes <zlib.h>, so the zlib headers are
# required even for projects that do not use compression themselves.
# ---------------------------------------------------------------------------
find_package(ZLIB QUIET)
if(NOT ZLIB_FOUND)
  # Fall back to a zlib installed into a local user prefix.
  set(ZLIB_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib" CACHE PATH
      "Path to a local zlib installation")
  find_package(ZLIB REQUIRED PATHS "${ZLIB_ROOT}" NO_DEFAULT_PATH)
endif()

# ---------------------------------------------------------------------------
# Server library
# ---------------------------------------------------------------------------
add_library(ws_server STATIC
  src/server/LoopDispatcher.cpp
)

target_include_directories(ws_server PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${UWS_INCLUDE_DIR}"
)

target_link_libraries(ws_server PUBLIC ${UWS_LIBRARY} ZLIB::ZLIB)
target_compile_options(ws_server PRIVATE ${WS_STRICT_WARNINGS})

# ---------------------------------------------------------------------------
# Tests (Catch2)
# ---------------------------------------------------------------------------
include(CTest)

option(WS_BUILD_TESTS "Build the test suite" ON)

if(WS_BUILD_TESTS AND BUILD_TESTING)
  set(CATCH2_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/Catch2"
      CACHE PATH "Path to a local Catch2 checkout")

  if(NOT EXISTS "${CATCH2_ROOT}/CMakeLists.txt")
    message(FATAL_ERROR
      "Catch2 not found at ${CATCH2_ROOT}. "
      "Configure with -DWS_USE_VCPKG=ON (vcpkg toolchain) or place a checkout there.")
  endif()

  # Catch2 v3 is a CMake project; add it as a subdirectory so the test target
  # can link Catch2WithMain.
  set(CATCH_INSTALL_DOCS OFF CACHE BOOL "" FORCE)
  set(CATCH_INSTALL_EXTRAS OFF CACHE BOOL "" FORCE)
  add_subdirectory("${CATCH2_ROOT}" EXCLUDE_FROM_ALL)

  add_executable(test_loop_dispatcher tests/test_loop_dispatcher.cpp)
  target_link_libraries(test_loop_dispatcher PRIVATE
    ws_server
    Catch2::Catch2WithMain
  )
  target_compile_options(test_loop_dispatcher PRIVATE ${WS_STRICT_WARNINGS})

  include(Catch)
  catch_discover_tests(test_loop_dispatcher)
endif()
