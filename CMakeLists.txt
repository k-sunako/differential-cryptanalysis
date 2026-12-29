cmake_minimum_required(VERSION 3.25)

project(differential_cryptanalysis
    VERSION 0.1.0
    DESCRIPTION "Educational toy examples for differential cryptanalysis"
    LANGUAGES CXX
)

# Use the newest C++ language mode supported by the installed Clang in this
# environment. Clang 23.1.7 accepts -std=c++26. Feature availability still
# depends on the accompanying standard library.
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(dc_core
    src/sbox.cpp
    src/toy_cipher.cpp
    src/differential_attack.cpp
)

target_include_directories(dc_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

function(dc_enable_warnings target)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
        )
    endif()
endfunction()

dc_enable_warnings(dc_core)

add_executable(differential_lab src/main.cpp)
target_link_libraries(differential_lab PRIVATE dc_core)
dc_enable_warnings(differential_lab)

include(CTest)
if(BUILD_TESTING)
    add_executable(differential_tests tests/test_main.cpp)
    target_link_libraries(differential_tests PRIVATE dc_core)
    dc_enable_warnings(differential_tests)

    add_test(NAME differential_tests COMMAND differential_tests)
endif()
