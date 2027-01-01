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
# Primary path: vcpkg manifest mode. When VCPKG_ROOT is set (or the
# vcpkg toolchain is passed explicitly via -DCMAKE_TOOLCHAIN_FILE), CMake
# picks the toolchain up and vcpkg.json drives the dependency install.
#
# Fallback path: local checkouts under third_party/, so the tree stays
# buildable without a vcpkg installation.
# ---------------------------------------------------------------------------
if(DEFINED ENV{VCPKG_ROOT} AND NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  include(ExternalProject)
  set(WS_VCPKG_TOOLCHAIN "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake")
  if(EXISTS "${WS_VCPKG_TOOLCHAIN}")
    set(CMAKE_TOOLCHAIN_FILE "${WS_VCPKG_TOOLCHAIN}"
        CACHE FILEPATH "vcpkg toolchain file" FORCE)
    message(STATUS "ws-server: using vcpkg toolchain from VCPKG_ROOT=${ENV{VCPKG_ROOT}}")
  endif()
endif()

option(WS_USE_VCPKG "Resolve dependencies through vcpkg" ON)
option(WS_BUILD_TESTS "Build the test suite" ON)

if(WS_USE_VCPKG)
  # Manifest mode: vcpkg installs the dependencies listed in vcpkg.json into
  # the build tree's vcpkg_installed directory.
  #
  # The uWebSockets port is header-only and ships an INTERFACE target; uSockets
  # is the compiled C library it links against. Both are found through the
  # "unofficial-*" config packages.
  find_package(unofficial-uwebsockets CONFIG REQUIRED)
  find_package(unofficial-usockets CONFIG REQUIRED)
  find_package(nlohmann_json CONFIG REQUIRED)
  find_package(spdlog CONFIG REQUIRED)
  find_package(OpenSSL CONFIG REQUIRED)
  find_package(ZLIB CONFIG REQUIRED)

  # The port installs the uWS headers under <prefix>/include/uwebsockets and
  # libusockets.h next to them, so the include root is <prefix>/include.
  set(UWS_INCLUDE_DIR "${unofficial-usockets_DIR}/../../../include")
  get_filename_component(UWS_INCLUDE_DIR "${UWS_INCLUDE_DIR}" ABSOLUTE)
  set(UWS_LIBRARY unofficial::usockets::usockets)
  set(UWS_INTERFACE_TARGET unofficial::uwebsockets::uwebsockets)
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
# JSON and logging
# ---------------------------------------------------------------------------
find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
  find_path(NLOHMANN_JSON_INCLUDE_DIR nlohmann/json.hpp REQUIRED)
  add_library(nlohmann_json INTERFACE)
  target_include_directories(nlohmann_json INTERFACE "${NLOHMANN_JSON_INCLUDE_DIR}")
  add_library(nlohmann_json::nlohmann_json ALIAS nlohmann_json)
endif()

find_package(spdlog QUIET)
if(NOT spdlog_FOUND)
  find_path(SPDLOG_INCLUDE_DIR spdlog/spdlog.h REQUIRED)
  add_library(spdlog INTERFACE)
  target_include_directories(spdlog INTERFACE "${SPDLOG_INCLUDE_DIR}")
  add_library(spdlog::spdlog ALIAS spdlog)
endif()

find_package(OpenSSL REQUIRED)

# ---------------------------------------------------------------------------
# Server library
# ---------------------------------------------------------------------------
add_library(ws_server STATIC
  src/server/LoopDispatcher.cpp
  src/server/WorkerPool.cpp
  src/server/WsServer.cpp
  src/protocol/FrameCodec.cpp
  src/protocol/JsonEnvelope.cpp
  src/protocol/MessageRouter.cpp
  src/security/RateLimiter.cpp
  src/security/AuthVerifier.cpp
  src/security/JwksClient.cpp
  src/handlers/ChannelRegistry.cpp
  src/handlers/DeliveryRegistry.cpp
  src/handlers/EchoAndPubSub.cpp
  src/config/ConfigLoader.cpp
)

target_include_directories(ws_server PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(ws_server PUBLIC
  ${UWS_LIBRARY}
  ZLIB::ZLIB
  nlohmann_json::nlohmann_json
  spdlog::spdlog
  OpenSSL::SSL
  OpenSSL::Crypto
)

if(WS_USE_VCPKG)
  target_link_libraries(ws_server PUBLIC ${UWS_INTERFACE_TARGET})
else()
  target_include_directories(ws_server PUBLIC "${UWS_INCLUDE_DIR}")
endif()

target_compile_options(ws_server PRIVATE ${WS_STRICT_WARNINGS})

# ---------------------------------------------------------------------------
# Server executable
# ---------------------------------------------------------------------------
add_executable(ws-server src/main.cpp)
target_link_libraries(ws-server PRIVATE ws_server)
target_compile_options(ws-server PRIVATE ${WS_STRICT_WARNINGS})

install(TARGETS ws-server RUNTIME DESTINATION bin)

# ---------------------------------------------------------------------------
# Tests (Catch2)
# ---------------------------------------------------------------------------
include(CTest)

if(WS_BUILD_TESTS AND BUILD_TESTING)
  find_package(Catch2 3 QUIET)

  if(NOT Catch2_FOUND)
    set(CATCH2_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/Catch2"
        CACHE PATH "Path to a local Catch2 checkout")

    if(NOT EXISTS "${CATCH2_ROOT}/CMakeLists.txt")
      message(FATAL_ERROR
        "Catch2 not found. Configure with the vcpkg toolchain (vcpkg.json lists "
        "catch2 as a host dependency) or place a checkout in third_party/Catch2.")
    endif()

    # Catch2 v3 is a CMake project; add it as a subdirectory so the test target
    # can link Catch2WithMain.
    set(CATCH_INSTALL_DOCS OFF CACHE BOOL "" FORCE)
    set(CATCH_INSTALL_EXTRAS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${CATCH2_ROOT}" EXCLUDE_FROM_ALL)
  endif()

  # The full unit-test suite, built as the ws-server-tests target.
  add_executable(ws-server-tests
    tests/integration_test.cpp
  )
  target_link_libraries(ws-server-tests PRIVATE
    ws_server
    Catch2::Catch2WithMain
  )
  target_compile_options(ws-server-tests PRIVATE ${WS_STRICT_WARNINGS})

  # The pre-existing LoopDispatcher test, kept so the original coverage stays.
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_loop_dispatcher.cpp")
    add_executable(test_loop_dispatcher tests/test_loop_dispatcher.cpp)
    target_link_libraries(test_loop_dispatcher PRIVATE
      ws_server
      Catch2::Catch2WithMain
    )
    target_compile_options(test_loop_dispatcher PRIVATE ${WS_STRICT_WARNINGS})
  endif()

  include(Catch)
  catch_discover_tests(ws-server-tests)
  if(TARGET test_loop_dispatcher)
    catch_discover_tests(test_loop_dispatcher)
  endif()
endif()
