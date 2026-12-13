cmake_minimum_required(VERSION 3.20)
project(discovery_client C)
# bootstrap_limit.verify checks the stock source, generated headers and lib.
if(NOT MSVC OR NOT DEFINED LIBCOAP_STAGE)
  message(FATAL_ERROR "Expected MSVC and a verified bootstrap_limit stage")
endif()
set(base "${LIBCOAP_STAGE}/native/libcoap")
add_executable(discovery-libcoap discovery-libcoap.c)
target_include_directories(discovery-libcoap PRIVATE
  "${base}" "${base}/include" "${LIBCOAP_STAGE}/stock/include")
target_link_libraries(discovery-libcoap PRIVATE
  "${base}/Release/coap-3.lib" ws2_32 bcrypt)
