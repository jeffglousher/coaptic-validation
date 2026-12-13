cmake_minimum_required(VERSION 3.20)
project(coaptic_limit_client C)

# A clean build uses the common stock-library preparation. The retained MSVC
# lane can instead link its exact unprotected upload archive without rebuilding.
if(LIBCOAP_UPLOAD_BUILD)
  if(NOT MSVC OR NOT LIBCOAP_SOURCE)
    message(FATAL_ERROR "The retained upload archive needs MSVC and LIBCOAP_SOURCE")
  endif()
  find_package(Git REQUIRED)
  execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD
    WORKING_DIRECTORY "${LIBCOAP_SOURCE}" OUTPUT_VARIABLE revision
    OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
  if(NOT revision STREQUAL "851533c3cf63d16984d370ce39d586ecb3694971")
    message(FATAL_ERROR "Wrong libcoap headers")
  endif()
  execute_process(COMMAND "${GIT_EXECUTABLE}" diff --exit-code HEAD
    WORKING_DIRECTORY "${LIBCOAP_SOURCE}" COMMAND_ERROR_IS_FATAL ANY)
  set(base "${LIBCOAP_UPLOAD_BUILD}/native/libcoap")
  set(archive "${base}/Release/coap-3.lib")
  file(SHA256 "${archive}" digest)
  if(NOT digest STREQUAL "24a5a1e4a8bb7a3c5d4e1605d16316606868a03edbb93abcb8dce525ab40b5e8")
    message(FATAL_ERROR "Unrecognized upload archive")
  endif()
  message(STATUS "Reusing stock libcoap ${revision}, archive SHA256 ${digest}")
  add_library(coap-3 STATIC IMPORTED)
  set_target_properties(coap-3 PROPERTIES IMPORTED_LOCATION "${archive}"
    INTERFACE_INCLUDE_DIRECTORIES "${base};${base}/include;${LIBCOAP_SOURCE}/include")
else()
  set(BENCH_ENABLE_SECURITY OFF CACHE BOOL "" FORCE)
  add_subdirectory("../../../tools/benchmark/peers/libcoap" native EXCLUDE_FROM_ALL)
endif()

add_executable(limit-libcoap limit-libcoap.c)
target_link_libraries(limit-libcoap PRIVATE coap-3)
if(WIN32)
  target_link_libraries(limit-libcoap PRIVATE ws2_32 bcrypt)
endif()
