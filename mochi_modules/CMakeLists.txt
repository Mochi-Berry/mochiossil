cmake_minimum_required(VERSION 3.16)
project(mb_mochiossil C)
# ENGINE_INC: directory holding mbjs.h + mbjs_runtime.h (no absolute host paths).
set(ENGINE_INC "${ENGINE_INC}" CACHE PATH "engine native headers dir")
if(NOT ENGINE_INC)
  set(ENGINE_INC "${CMAKE_CURRENT_SOURCE_DIR}/../../libmochiberry/native")
endif()
add_library(mb_mochiossil SHARED src/mochiossil.c)
target_include_directories(mb_mochiossil PRIVATE "${ENGINE_INC}" "${CMAKE_CURRENT_SOURCE_DIR}/include")
if(WIN32 AND NOT "${ENGINE_INC}" STREQUAL "")
  target_link_libraries(mb_mochiossil PRIVATE bcrypt winhttp)
endif()
set_target_properties(mb_mochiossil PROPERTIES PREFIX "" OUTPUT_NAME "mochiossil_x86_64"
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/lib")
