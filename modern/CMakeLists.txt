cmake_minimum_required(VERSION 3.16)

project(idr-modern
    VERSION 0.1.0
    DESCRIPTION "IDR modern C++ core (VCL-free)"
    LANGUAGES CXX
)

# idr_bridge 是 SHARED，静态库/依赖需带 -fPIC（Linux/macOS 链接）
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(cmake/CompilerWarnings.cmake)
idr_apply_default_compile_options()

include(FetchContent)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src)

set(IDR_DISASM_BACKEND_VALUES win32 zydis)
if(NOT IDR_DISASM_BACKEND)
    set(IDR_DISASM_BACKEND zydis)
endif()
if(NOT IDR_DISASM_BACKEND IN_LIST IDR_DISASM_BACKEND_VALUES)
    message(FATAL_ERROR "IDR_DISASM_BACKEND must be 'win32' or 'zydis' (got '${IDR_DISASM_BACKEND}')")
endif()
message(STATUS "IDR disasm backend: ${IDR_DISASM_BACKEND}")

add_library(idr_disasm STATIC src/disasm/disasm_common.cpp)
idr_apply_target_compile_options(idr_disasm)
target_include_directories(idr_disasm PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_disasm PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

if(IDR_DISASM_BACKEND STREQUAL "win32")
    target_sources(idr_disasm PRIVATE src/disasm/disasm_win32.cpp)
    target_compile_definitions(idr_disasm PUBLIC IDR_DISASM_BACKEND_WIN32=1)
else()
    set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    find_package(Zydis 4 QUIET)
    if(Zydis_FOUND)
        message(STATUS "Using system Zydis ${Zydis_VERSION}")
        find_package(Zycore REQUIRED)
        if(TARGET Zydis::Zydis AND TARGET Zycore::Zycore)
            set_target_properties(Zydis::Zydis PROPERTIES INTERFACE_LINK_LIBRARIES Zycore::Zycore)
        endif()
    else()
        message(STATUS "System Zydis not found; fetching v4.1.1 via FetchContent")
        FetchContent_Declare(
            zydis
            GIT_REPOSITORY https://github.com/zyantific/zydis.git
            GIT_TAG v4.1.1
            GIT_SHALLOW TRUE
            GIT_SUBMODULES_RECURSE TRUE
        )
        FetchContent_MakeAvailable(zydis)
    endif()
    target_sources(idr_disasm PRIVATE src/disasm/disasm_zydis.cpp)
    if(TARGET Zydis::Zydis)
        target_link_libraries(idr_disasm PUBLIC Zydis::Zydis)
        if(TARGET Zycore::Zycore)
            target_link_libraries(idr_disasm PUBLIC Zycore::Zycore)
        endif()
    else()
        target_link_libraries(idr_disasm PUBLIC Zydis)
    endif()
    target_compile_definitions(idr_disasm PUBLIC IDR_DISASM_BACKEND_ZYDIS=1)
endif()

add_library(idr_kb STATIC
    src/kb/knowledge_base.cpp
    src/kb/kb_util.cpp
    src/kb/match_code.cpp
)
idr_apply_target_compile_options(idr_kb)
target_include_directories(idr_kb PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_kb PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_library(idr_info STATIC
    src/info/info_proc.cpp
    src/info/info_rec.cpp
    src/core/address.cpp
)
idr_apply_target_compile_options(idr_info)
target_include_directories(idr_info PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_info PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(idr_info PUBLIC idr_kb)

add_library(idr_pe STATIC
    src/pe/pe_loader.cpp
    src/pe/pe_delphi.cpp
)
idr_apply_target_compile_options(idr_pe)
target_include_directories(idr_pe PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_pe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(idr_pe PUBLIC idr_kb)
target_sources(idr_pe PRIVATE src/core/address.cpp)

add_library(idr_analyze STATIC
    src/analyze/analyze_context.cpp
    src/analyze/analyze_pipeline.cpp
    src/analyze/analyze_strap.cpp
    src/analyze/analyze_proc0.cpp
    src/analyze/analyze_proc1.cpp
    src/analyze/analyze_proc2.cpp
    src/analyze/analyze_steps_early.cpp
    src/analyze/analyze_steps_late.cpp
    src/analyze/analyze_vmt.cpp
    src/analyze/analyze_util.cpp
    src/analyze/vmt_consts.cpp
)
idr_apply_target_compile_options(idr_analyze)
target_include_directories(idr_analyze PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_analyze PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(idr_analyze PUBLIC idr_pe idr_info idr_disasm)

add_library(idr_decompile STATIC
    src/decompile/decompile_bridge.cpp
    src/decompile/decompile_env.cpp
    src/decompile/decompile_engine_core.cpp
    src/decompile/decompile_engine_loop.cpp
    src/decompile/decompile_engine_simulate.cpp
    src/decompile/decompile_bjl.cpp
    src/decompile/decompile_control.cpp
    src/decompile/decompile_misc.cpp
    src/decompile/decompile_misc_type.cpp
    src/decompile/decompile_namer.cpp
    src/decompile/decompile_session.cpp
)
idr_apply_target_compile_options(idr_decompile)
target_include_directories(idr_decompile PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_decompile PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(idr_decompile PUBLIC idr_analyze)

add_library(idr_export STATIC
    src/export/export_util.cpp
    src/export/lst_writer.cpp
    src/export/idc_bridge.cpp
    src/export/idc_writer.cpp
    src/export/idc_writer_header.cpp
    src/export/idc_writer_body.cpp
    src/export/pas_writer.cpp
    src/export/idp_serialize.cpp
    src/export/idp_writer.cpp
    src/export/idp_reader.cpp
)
idr_apply_target_compile_options(idr_export)
target_include_directories(idr_export PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_export PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(idr_export PUBLIC idr_analyze)

add_executable(idr-cli
    src/cli/main.cpp
    src/cli/cli_shared.cpp
    src/cli/cli_analyze.cpp
    src/cli/cli_info.cpp
    src/cli/cli_export.cpp
    src/core/log.cpp
)
idr_apply_target_compile_options(idr-cli)
target_compile_definitions(idr-cli PRIVATE IDR_VERSION="${PROJECT_VERSION}" IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
target_link_libraries(idr-cli PRIVATE idr_analyze idr_export)

add_library(idr_bridge SHARED
    src/bridge/idr_bridge.cpp
    src/core/log.cpp
)
idr_apply_target_compile_options(idr_bridge)
target_compile_definitions(idr_bridge PRIVATE IDR_BRIDGE_BUILD IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
set_target_properties(idr_bridge PROPERTIES
    OUTPUT_NAME idr_modern
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(idr_bridge PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(idr_bridge PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(idr_bridge PRIVATE idr_analyze idr_export)

enable_testing()
add_subdirectory(tests)

message(STATUS "IDR modern scaffold ${PROJECT_VERSION}")
