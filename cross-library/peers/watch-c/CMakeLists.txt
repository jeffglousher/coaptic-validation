cmake_minimum_required(VERSION 3.20)
project(observe_client C)
if(NOT MSVC OR NOT IS_ABSOLUTE "${CLEAN_STAGE}")
  message(FATAL_ERROR "Expected verified Windows archive and headers")
endif()
set(base "${CLEAN_STAGE}/cbuild/libcoap")
add_library(stock STATIC IMPORTED)
set_target_properties(stock PROPERTIES
  IMPORTED_LOCATION "${base}/Release/coap-3.lib"
  INTERFACE_INCLUDE_DIRECTORIES "${base};${base}/include;${CLEAN_STAGE}/libcoap/include")
add_executable(watch-libcoap watch.c)
target_link_libraries(watch-libcoap PRIVATE stock ws2_32 bcrypt)
