cmake_minimum_required(VERSION 3.20)
project(coaptic_native_oscore_kat C)

# Build the pinned stock library with OSCORE enabled. The KAT uses test-only
# access to its context, so compile against this build's own generated headers.
set(BENCH_ENABLE_SECURITY ON CACHE BOOL "" FORCE)
add_subdirectory("../../../tools/benchmark/peers/libcoap" native EXCLUDE_FROM_ALL)
add_executable(kat-libcoap ../kat-libcoap.c)
target_link_libraries(kat-libcoap PRIVATE coap-3)
if(WIN32)
  target_link_libraries(kat-libcoap PRIVATE ws2_32 bcrypt)
endif()
