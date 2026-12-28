cmake_minimum_required(VERSION 3.16)
project(MLDatabase CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_library(ndb STATIC
  src/crypto.cpp src/simd.cpp src/text.cpp src/platform.cpp src/net.cpp
  src/cells.cpp src/archive.cpp src/query.cpp)
target_include_directories(ndb PUBLIC src)

if(WIN32)
  # every Windows compiler, not only MSVC: BCryptGenRandom and CommandLineToArgvW
  target_link_libraries(ndb PUBLIC bcrypt shell32)
endif()
if(MINGW)
  # older mingw-w64 headers hide the Windows 7 level declarations that platform.cpp uses
  target_compile_definitions(ndb PUBLIC _WIN32_WINNT=0x0601)
endif()
if(MSVC)
  target_compile_options(ndb PUBLIC /W4 /permissive- /utf-8)
else()
  target_compile_options(ndb PUBLIC -Wall -Wextra -Wpedantic)
  find_package(Threads REQUIRED)
  target_link_libraries(ndb PUBLIC Threads::Threads)
endif()

add_executable(ml-database src/main.cpp)
target_link_libraries(ml-database PRIVATE ndb)

# The command-line program with the fault-injection entry (environment variable NDB_FAULT)
# compiled in. Used by tests/cli_test.sh only; never ship it.
add_executable(ml-database-hooks src/main.cpp)
target_compile_definitions(ml-database-hooks PRIVATE NDB_TEST_HOOKS)
target_link_libraries(ml-database-hooks PRIVATE ndb)

add_executable(ndb_tests tests/ndb_tests.cpp)
target_link_libraries(ndb_tests PRIVATE ndb)

enable_testing()
# run from the source directory: the test reads the reference files in tests/vectors
add_test(NAME ndb_tests COMMAND ndb_tests ${CMAKE_BINARY_DIR}/test-work --vectors ${CMAKE_SOURCE_DIR}/tests/vectors)
