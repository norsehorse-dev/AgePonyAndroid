cmake_minimum_required(VERSION 3.22.1)

project(agepony_scrypt C)

add_library(agepony_scrypt SHARED scrypt_romix.c scrypt_jni.c)

target_compile_options(agepony_scrypt PRIVATE -O2 -Wall -Wextra -Werror)

# 16 KB pages, which Android 15 and later devices can use and Google Play asks for.
target_link_options(agepony_scrypt PRIVATE "-Wl,-z,max-page-size=16384")
