cmake_minimum_required(VERSION 3.20)
project(coap_clean_roles C)
if(NOT MSVC OR NOT IS_ABSOLUTE "${CLEAN_STAGE}")
  message(FATAL_ERROR "Expected the verified Windows static build")
endif()
set(base "${CLEAN_STAGE}/cbuild/libcoap")
set(peers "${CLEAN_STAGE}/suite/cross-library/peers")

# The launcher checks sources, config headers and archive before and after
# the build. Use the exact unprotected archive for all role programs.
add_library(stock STATIC IMPORTED)
set_target_properties(stock PROPERTIES
  IMPORTED_LOCATION "${base}/Release/coap-3.lib"
  INTERFACE_INCLUDE_DIRECTORIES "${base};${base}/include;${CLEAN_STAGE}/libcoap/include")

function(role name file)
  add_executable("${name}" "${peers}/${file}")
  target_link_libraries("${name}" PRIVATE stock ws2_32 bcrypt)
endfunction()

role(upload-libcoap upload-libcoap.c)
role(tag-libcoap tag-c/tag-libcoap.c)
role(limit-libcoap limit-c/limit-libcoap.c)
role(soak-libcoap soak-c/soak-libcoap.c)
role(observe-libcoap observe-libcoap.c)
role(extended-libcoap extended-libcoap.c)
role(discovery-libcoap discovery-c/discovery-libcoap.c)
role(non-observe observe-non/observe.c)
