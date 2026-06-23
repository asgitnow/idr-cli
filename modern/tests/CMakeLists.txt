add_executable(idr_smoke_test smoke_test.cpp)
idr_apply_target_compile_options(idr_smoke_test)

add_executable(idr_types_compile_test types_compile_test.cpp)
idr_apply_target_compile_options(idr_types_compile_test)

add_executable(idr_platform_compile_test platform_compile_test.cpp)
idr_apply_target_compile_options(idr_platform_compile_test)

add_executable(idr_flags_test flags_test.cpp)
idr_apply_target_compile_options(idr_flags_test)

add_executable(idr_address_test address_test.cpp ../src/core/address.cpp)
idr_apply_target_compile_options(idr_address_test)

add_executable(idr_log_test log_test.cpp ../src/core/log.cpp)
idr_apply_target_compile_options(idr_log_test)

add_executable(idr_disasm_compile_test disasm_compile_test.cpp)
idr_apply_target_compile_options(idr_disasm_compile_test)

add_executable(idr_disasm_test disasm_test.cpp)
target_link_libraries(idr_disasm_test PRIVATE idr_disasm)
idr_apply_target_compile_options(idr_disasm_test)

add_executable(idr_disasm_idr_probe_test disasm_idr_probe_test.cpp)
target_link_libraries(idr_disasm_idr_probe_test PRIVATE idr_disasm idr_pe)
idr_apply_target_compile_options(idr_disasm_idr_probe_test)

add_executable(idr_kb_compile_test kb_compile_test.cpp)
target_link_libraries(idr_kb_compile_test PRIVATE idr_kb)
idr_apply_target_compile_options(idr_kb_compile_test)

add_executable(idr_kb_test kb_test.cpp)
target_link_libraries(idr_kb_test PRIVATE idr_kb)
target_compile_definitions(idr_kb_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_kb_test)

add_executable(idr_info_compile_test info_compile_test.cpp)
target_link_libraries(idr_info_compile_test PRIVATE idr_info)
idr_apply_target_compile_options(idr_info_compile_test)

add_executable(idr_info_test info_test.cpp)
target_link_libraries(idr_info_test PRIVATE idr_info)
idr_apply_target_compile_options(idr_info_test)

add_executable(idr_pe_compile_test pe_compile_test.cpp)
target_link_libraries(idr_pe_compile_test PRIVATE idr_pe)
idr_apply_target_compile_options(idr_pe_compile_test)

add_executable(idr_pe_test pe_test.cpp)
target_link_libraries(idr_pe_test PRIVATE idr_pe)
target_compile_definitions(idr_pe_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_pe_test)

add_executable(idr_analyze_compile_test analyze_compile_test.cpp)
target_link_libraries(idr_analyze_compile_test PRIVATE idr_analyze)
idr_apply_target_compile_options(idr_analyze_compile_test)

add_executable(idr_analyze_test analyze_test.cpp)
target_link_libraries(idr_analyze_test PRIVATE idr_analyze)
target_compile_definitions(idr_analyze_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_analyze_test)

add_test(NAME smoke COMMAND idr_smoke_test)
add_test(NAME types_compile COMMAND idr_types_compile_test)
add_test(NAME platform_compile COMMAND idr_platform_compile_test)
add_test(NAME flags COMMAND idr_flags_test)
add_test(NAME address COMMAND idr_address_test)
add_test(NAME log COMMAND idr_log_test)
add_test(NAME disasm_compile COMMAND idr_disasm_compile_test)
add_test(NAME disasm COMMAND idr_disasm_test)
set_tests_properties(disasm PROPERTIES SKIP_RETURN_CODE 77)
add_test(NAME kb_compile COMMAND idr_kb_compile_test)
add_test(NAME kb COMMAND idr_kb_test)
set_tests_properties(kb PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")
add_test(NAME info_compile COMMAND idr_info_compile_test)
add_test(NAME info COMMAND idr_info_test)
add_test(NAME pe_compile COMMAND idr_pe_compile_test)
add_test(NAME pe COMMAND idr_pe_test)
set_tests_properties(pe PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")
add_test(NAME analyze_compile COMMAND idr_analyze_compile_test)
add_test(NAME analyze COMMAND idr_analyze_test)
set_tests_properties(analyze PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_decompile_compile_test decompile_compile_test.cpp)
target_link_libraries(idr_decompile_compile_test PRIVATE idr_decompile)
idr_apply_target_compile_options(idr_decompile_compile_test)

add_executable(idr_decompile_test decompile_test.cpp)
target_link_libraries(idr_decompile_test PRIVATE idr_decompile)
idr_apply_target_compile_options(idr_decompile_test)

add_test(NAME decompile_compile COMMAND idr_decompile_compile_test)
add_test(NAME decompile COMMAND idr_decompile_test)

add_executable(idr_decompile_proc_test decompile_proc_test.cpp)
target_link_libraries(idr_decompile_proc_test PRIVATE idr_decompile)
target_compile_definitions(idr_decompile_proc_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_decompile_proc_test)

add_test(NAME decompile_proc COMMAND idr_decompile_proc_test)
set_tests_properties(decompile_proc PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_decompile_fixture_gen decompile_fixture_gen.cpp)
target_link_libraries(idr_decompile_fixture_gen PRIVATE idr_decompile)
target_compile_definitions(idr_decompile_fixture_gen PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_decompile_fixture_gen)

add_executable(idr_decompile_fixture_test decompile_fixture_test.cpp)
target_link_libraries(idr_decompile_fixture_test PRIVATE idr_decompile)
target_compile_definitions(idr_decompile_fixture_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_decompile_fixture_test)

add_test(NAME decompile_fixture COMMAND idr_decompile_fixture_test)
set_tests_properties(decompile_fixture PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_test(NAME cli_help COMMAND idr-cli --help)
add_test(NAME cli_analyze_help COMMAND idr-cli help analyze)
add_test(NAME cli_info_quick COMMAND idr-cli info ${CMAKE_SOURCE_DIR}/../bin/Idr.exe --quick --kb-dir ${CMAKE_SOURCE_DIR}/..)
set_tests_properties(cli_info_quick PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_export_compile_test export_compile_test.cpp)
target_link_libraries(idr_export_compile_test PRIVATE idr_export)
idr_apply_target_compile_options(idr_export_compile_test)

add_executable(idr_export_lst_test export_lst_test.cpp)
target_link_libraries(idr_export_lst_test PRIVATE idr_export)
target_compile_definitions(idr_export_lst_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_export_lst_test)

add_test(NAME export_compile COMMAND idr_export_compile_test)
add_test(NAME export_lst COMMAND idr_export_lst_test)
set_tests_properties(export_lst PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_export_idc_test export_idc_test.cpp)
target_link_libraries(idr_export_idc_test PRIVATE idr_export)
target_compile_definitions(idr_export_idc_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_export_idc_test)

add_test(NAME export_idc COMMAND idr_export_idc_test)
set_tests_properties(export_idc PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_export_pas_test export_pas_test.cpp)
target_link_libraries(idr_export_pas_test PRIVATE idr_export)
target_compile_definitions(idr_export_pas_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_export_pas_test)

add_test(NAME export_pas COMMAND idr_export_pas_test)
set_tests_properties(export_pas PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_export_idp_test export_idp_test.cpp)
target_link_libraries(idr_export_idp_test PRIVATE idr_export)
target_compile_definitions(idr_export_idp_test PRIVATE IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/..")
idr_apply_target_compile_options(idr_export_idp_test)

add_test(NAME export_idp COMMAND idr_export_idp_test)
set_tests_properties(export_idp PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_test(NAME cli_export_e2e
    COMMAND idr-cli export ${CMAKE_SOURCE_DIR}/../bin/Idr.exe --format lst --out ${CMAKE_BINARY_DIR}/cli_e2e_out --kb-dir ${CMAKE_SOURCE_DIR}/.. --version 7)
set_tests_properties(cli_export_e2e PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_test(NAME cli_analyze_json
    COMMAND sh -c "${CMAKE_BINARY_DIR}/idr-cli analyze ${CMAKE_SOURCE_DIR}/../bin/Idr.exe --kb-dir ${CMAKE_SOURCE_DIR}/.. --version 7 2>/dev/null | grep '\"status\": \"ok\"'")
set_tests_properties(cli_analyze_json PROPERTIES ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..")

add_executable(idr_bridge_test bridge_test.cpp)
add_dependencies(idr_bridge_test idr_bridge)
idr_apply_target_compile_options(idr_bridge_test)
target_compile_definitions(idr_bridge_test PRIVATE
    IDR_REPO_ROOT="${CMAKE_SOURCE_DIR}/.."
    IDR_BRIDGE_E2E_OUT="${CMAKE_BINARY_DIR}/bridge_e2e_out"
)
if(WIN32)
    target_compile_definitions(idr_bridge_test PRIVATE IDR_BRIDGE_LIB_NAME="idr_modern.dll")
elseif(APPLE)
    target_compile_definitions(idr_bridge_test PRIVATE IDR_BRIDGE_LIB_NAME="libidr_modern.dylib")
else()
    target_compile_definitions(idr_bridge_test PRIVATE IDR_BRIDGE_LIB_NAME="libidr_modern.so")
endif()

add_test(NAME bridge COMMAND idr_bridge_test)
set_tests_properties(bridge PROPERTIES
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    ENVIRONMENT "IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/.."
)
