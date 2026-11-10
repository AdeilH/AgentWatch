# Compiles kernel/sensor.bpf.c with clang -target bpf (build-time only).
find_program(BPFTOOL_EXE NAMES bpftool REQUIRED)
find_program(CLANG_BPF NAMES clang-18 clang REQUIRED)

set(VMLINUX_H ${CMAKE_CURRENT_BINARY_DIR}/vmlinux.h)
add_custom_command(
  OUTPUT ${VMLINUX_H}
  COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}
  COMMAND bash -c "${BPFTOOL_EXE} btf dump file /sys/kernel/btf/vmlinux format c > ${VMLINUX_H}"
  DEPENDS /sys/kernel/btf/vmlinux
  VERBATIM
)

set(BPF_OBJ ${CMAKE_CURRENT_BINARY_DIR}/sensor.bpf.o)
add_custom_command(
  OUTPUT ${BPF_OBJ}
  COMMAND ${CLANG_BPF} -target bpf -O2 -g -Wall -Werror -D__TARGET_ARCH_x86
          -I${CMAKE_CURRENT_BINARY_DIR} -I${CMAKE_CURRENT_SOURCE_DIR} -I${CMAKE_SOURCE_DIR}/src/sensor
          -c ${CMAKE_CURRENT_SOURCE_DIR}/sensor.bpf.c -o ${BPF_OBJ}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/sensor.bpf.c ${VMLINUX_H}
  VERBATIM
)
add_custom_target(bpf_object ALL DEPENDS ${BPF_OBJ})

if(TARGET aw)
  add_custom_command(TARGET bpf_object POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${BPF_OBJ} $<TARGET_FILE_DIR:aw>/sensor.bpf.o)
endif()
