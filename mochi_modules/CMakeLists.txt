cmake_minimum_required(VERSION 3.16)
project(mb_mochiossil C)
# ENGINE_INC: directory holding mbjs.h + mbjs_runtime.h (no absolute host paths).
set(ENGINE_INC "${ENGINE_INC}" CACHE PATH "engine native headers dir")
if(NOT ENGINE_INC)
  set(ENGINE_INC "${CMAKE_CURRENT_SOURCE_DIR}/../../libmochiberry/native")
endif()
add_library(mb_mochiossil SHARED src/mochiossil.c)
# OPENSSL_DIR: a MinGW OpenSSL dev tree with include/openssl/ + lib/libcrypto.a.
# The module is compiled and STATICALLY linked against it, so the resulting DLL
# needs no libcrypto at load time (libcrypto-3-x64.dll only has to be present
# when the host ships the shared build instead).
set(OPENSSL_DIR "${OPENSSL_DIR}" CACHE PATH "OpenSSL dev tree (include/openssl + lib/libcrypto.a)")
if(NOT OPENSSL_DIR)
  set(OPENSSL_DIR "$ENV{OPENSSL_DIR}")
endif()
target_include_directories(mb_mochiossil PRIVATE "${ENGINE_INC}" "${CMAKE_CURRENT_SOURCE_DIR}/include")
if(OPENSSL_DIR)
  target_include_directories(mb_mochiossil PRIVATE "${OPENSSL_DIR}/include")
endif()
if(WIN32)
  if(OPENSSL_DIR)
    target_link_directories(mb_mochiossil PRIVATE "${OPENSSL_DIR}/lib")
  endif()
  # ws2_32/crypt32 are pulled in by the bss_* / winstore_* objects inside libcrypto.a
  target_link_libraries(mb_mochiossil PRIVATE "${OPENSSL_DIR}/lib/libcrypto.a" ws2_32 crypt32)
endif()
set_target_properties(mb_mochiossil PROPERTIES PREFIX "" OUTPUT_NAME "mochiossil_x86_64"
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/lib")
