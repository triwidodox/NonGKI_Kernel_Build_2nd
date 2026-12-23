cmake_minimum_required(VERSION 3.18)
project(kelerhook C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_library(xhook STATIC
    xhook/xhook.c
    xhook/xh_core.c
    xhook/xh_elf.c
    xhook/xh_log.c
    xhook/xh_util.c
    xhook/xh_version.c
)
target_include_directories(xhook PUBLIC xhook)
target_compile_options(xhook PRIVATE -fvisibility=hidden)
target_link_libraries(xhook log)

add_library(kelerhook SHARED native_hook.cpp)
target_link_libraries(kelerhook xhook log)
