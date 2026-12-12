cmake_minimum_required(VERSION 3.20)
project(coaptic_observe C)

# Reuse the pinned unprotected stock library and Windows portability shim.
set(BENCH_ENABLE_SECURITY OFF CACHE BOOL "" FORCE)
add_subdirectory("../../../tools/benchmark/peers/libcoap" native EXCLUDE_FROM_ALL)
add_executable(observe-libcoap ../observe-libcoap.c)
target_link_libraries(observe-libcoap PRIVATE coap-3)
if(WIN32)
  target_link_libraries(observe-libcoap PRIVATE ws2_32 bcrypt)
endif()
