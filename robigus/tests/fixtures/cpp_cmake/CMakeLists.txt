cmake_minimum_required(VERSION 3.20)
project(cpp_cmake_demo VERSION 1.3.0 LANGUAGES C)

find_package(PkgConfig REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)
pkg_check_modules(ZLIB REQUIRED IMPORTED_TARGET zlib>=1.2.11)

add_library(cmake_internal STATIC src/internal.c)
add_executable(cmake_app src/main.c)
target_link_libraries(
    cmake_app
    PRIVATE
    cmake_internal
    PkgConfig::ZLIB
    OpenSSL::SSL
    m
)
