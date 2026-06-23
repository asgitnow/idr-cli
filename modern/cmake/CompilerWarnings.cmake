# CompilerWarnings.cmake — C++17 and warning flags for idr-modern targets.
#
# Usage:
#   include(cmake/CompilerWarnings.cmake)
#   idr_apply_default_compile_options()          # project-wide (no targets yet)
#   idr_apply_target_compile_options(my_target)  # per-target (T-004+)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(idr_apply_default_compile_options)
    if(MSVC)
        add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN)
        add_compile_options(/W4 /permissive- /utf-8)
        message(STATUS "IDR compile: C++${CMAKE_CXX_STANDARD}, MSVC /W4")
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_compile_options(-Wall -Wextra -Wpedantic)
        message(STATUS "IDR compile: C++${CMAKE_CXX_STANDARD}, ${CMAKE_CXX_COMPILER_ID} -Wall -Wextra -Wpedantic")
    else()
        message(STATUS "IDR compile: C++${CMAKE_CXX_STANDARD}, compiler ${CMAKE_CXX_COMPILER_ID} (no extra warnings)")
    endif()
endfunction()

function(idr_apply_target_compile_options target)
    if(NOT TARGET ${target})
        message(FATAL_ERROR "idr_apply_target_compile_options: unknown target '${target}'")
    endif()

    target_compile_features(${target} PUBLIC cxx_std_17)

    if(MSVC)
        target_compile_definitions(${target} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()
