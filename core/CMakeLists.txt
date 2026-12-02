cmake_minimum_required(VERSION 3.20)
project(agentwatch CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/../VERSION AW_VERSION)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/version.h.in ${CMAKE_CURRENT_BINARY_DIR}/version.h @ONLY)

option(AGENTWATCH_BUILD_KERNEL "Build the Linux eBPF sensor" ON)
option(AGENTWATCH_BUILD_FUZZ "Build libFuzzer targets (clang only)" OFF)

if(AGENTWATCH_BUILD_KERNEL)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(STATUS "kernel sensor: Linux only — building without sensor")
    set(AGENTWATCH_BUILD_KERNEL OFF)
  else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
      pkg_check_modules(LIBBPF IMPORTED_TARGET libbpf>=1.0)
    endif()
    if(NOT LIBBPF_FOUND)
      message(WARNING "libbpf >= 1.0 not found — building without kernel sensor")
      set(AGENTWATCH_BUILD_KERNEL OFF)
    endif()
  endif()
endif()

add_library(awcore STATIC
  src/audit.cpp
  src/cli.cpp
  src/engine.cpp
  src/event.cpp
  src/parser.cpp
  src/dsl/ast.cpp
  src/dsl/eval.cpp
  src/dsl/lexer.cpp
  src/dsl/parse.cpp
  src/dsl/parse_expr.cpp
  src/dsl/validate.cpp
  src/dsl/watch_port.cpp
  src/report.cpp
  src/score.cpp
  src/telemetry.cpp
  src/sensor/enforce.cpp
  src/sensor/proctree.cpp
  vendor/sha256.cpp
)

target_include_directories(awcore PUBLIC src ${CMAKE_CURRENT_BINARY_DIR})
target_include_directories(awcore SYSTEM PUBLIC vendor)
target_compile_options(awcore PRIVATE
  -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -fno-rtti)

if(AGENTWATCH_BUILD_KERNEL)
  target_sources(awcore PRIVATE
    src/sensor/sensor.cpp
    src/sensor/raw_to_event.cpp
  )
  target_link_libraries(awcore PUBLIC PkgConfig::LIBBPF)
  target_compile_definitions(awcore PUBLIC AW_HAVE_KERNEL=1)
else()
  target_sources(awcore PRIVATE src/sensor/kernel_stub.cpp)
endif()

add_executable(aw src/main.cpp)
target_link_libraries(aw PRIVATE awcore)

enable_testing()
add_executable(aw_tests
  tests/main.cpp
  tests/audit_test.cpp
  tests/cli_test.cpp
  tests/engine_test.cpp
  tests/eval_test.cpp
  tests/event_test.cpp
  tests/parser_test.cpp
  tests/raw_to_event_test.cpp
  tests/lexer_test.cpp
  tests/parse_test.cpp
  tests/contract_test.cpp
  tests/rules_test.cpp
  tests/score_test.cpp
  tests/enforce_test.cpp
  tests/proctree_test.cpp
  tests/watch_port_test.cpp
  tests/sha256_test.cpp
  tests/telemetry_test.cpp
)
target_include_directories(aw_tests PRIVATE tests ${CMAKE_SOURCE_DIR} ..)
target_link_libraries(aw_tests PRIVATE awcore)
add_test(NAME unit COMMAND aw_tests WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/..)

if(AGENTWATCH_BUILD_FUZZ)
  foreach(TARGET_NAME fuzz_parser fuzz_dsl fuzz_wire)
    add_executable(${TARGET_NAME} fuzz/${TARGET_NAME}.cpp)
    target_link_libraries(${TARGET_NAME} PRIVATE awcore)
    target_compile_options(${TARGET_NAME} PRIVATE -fsanitize=fuzzer)
    target_link_options(${TARGET_NAME} PRIVATE -fsanitize=fuzzer)
    add_test(NAME ${TARGET_NAME} COMMAND ${TARGET_NAME} -max_total_time=10 -print_final_stats=1)
  endforeach()
endif()


if(AGENTWATCH_BUILD_KERNEL)
  enable_language(C)
  add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../kernel kernel-build)
endif()
