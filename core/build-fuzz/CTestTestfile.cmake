# CMake generated Testfile for 
# Source directory: /home/adeel/agentwatch/core
# Build directory: /home/adeel/agentwatch/core/build-fuzz
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[unit]=] "/home/adeel/agentwatch/core/build-fuzz/aw_tests")
set_tests_properties([=[unit]=] PROPERTIES  WORKING_DIRECTORY "/home/adeel/agentwatch/core/.." _BACKTRACE_TRIPLES "/home/adeel/agentwatch/core/CMakeLists.txt;84;add_test;/home/adeel/agentwatch/core/CMakeLists.txt;0;")
add_test([=[fuzz_parser]=] "/home/adeel/agentwatch/core/build-fuzz/fuzz_parser" "-max_total_time=10" "-print_final_stats=1")
set_tests_properties([=[fuzz_parser]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/adeel/agentwatch/core/CMakeLists.txt;92;add_test;/home/adeel/agentwatch/core/CMakeLists.txt;0;")
add_test([=[fuzz_dsl]=] "/home/adeel/agentwatch/core/build-fuzz/fuzz_dsl" "-max_total_time=10" "-print_final_stats=1")
set_tests_properties([=[fuzz_dsl]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/adeel/agentwatch/core/CMakeLists.txt;92;add_test;/home/adeel/agentwatch/core/CMakeLists.txt;0;")
add_test([=[fuzz_wire]=] "/home/adeel/agentwatch/core/build-fuzz/fuzz_wire" "-max_total_time=10" "-print_final_stats=1")
set_tests_properties([=[fuzz_wire]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/adeel/agentwatch/core/CMakeLists.txt;92;add_test;/home/adeel/agentwatch/core/CMakeLists.txt;0;")
subdirs("kernel-build")
