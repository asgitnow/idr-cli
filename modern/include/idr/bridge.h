#pragma once

// C ABI bridge for legacy GUI / BCB6 (T-102).
// MSVC-built idr_modern.dll is loaded via LoadLibrary; Borland cannot link modern .lib directly.

#include <stddef.h>

#ifdef _WIN32
#  ifdef IDR_BRIDGE_BUILD
#    define IDR_BRIDGE_API __declspec(dllexport)
#  else
#    define IDR_BRIDGE_API __declspec(dllimport)
#  endif
#else
#  if defined(__GNUC__) && __GNUC__ >= 4
#    define IDR_BRIDGE_API __attribute__((visibility("default")))
#  else
#    define IDR_BRIDGE_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*idr_bridge_progress_fn)(void* user, int step, int total, const char* label, const char* detail);

#define IDR_BRIDGE_EXPORT_LST 0x01u
#define IDR_BRIDGE_EXPORT_IDC 0x02u
#define IDR_BRIDGE_EXPORT_PAS 0x04u
#define IDR_BRIDGE_EXPORT_IDP 0x08u

// Static string; valid until next bridge call on same thread.
IDR_BRIDGE_API const char* idr_bridge_version(void);

// Analyze + optional export (lst/idc/pas). out_dir may be NULL/empty (defaults beside input).
// Writes JSON summary into out_json (includes "exports" when export_flags != 0).
// Returns bytes written (excluding NUL), or -1 on error (message in out_json if space permits).
IDR_BRIDGE_API int idr_bridge_run(
    const char* pe_path,
    int delphi_version,
    const char* kb_dir,
    const char* out_dir,
    unsigned export_flags,
    int from_step,
    int to_step,
    char* out_json,
    int out_json_size,
    idr_bridge_progress_fn progress,
    void* progress_user);

// Analyze only (same as idr_bridge_run with export_flags=0).
IDR_BRIDGE_API int idr_bridge_analyze(
    const char* pe_path,
    int delphi_version,
    const char* kb_dir,
    int from_step,
    int to_step,
    char* out_json,
    int out_json_size,
    idr_bridge_progress_fn progress,
    void* progress_user);

#ifdef __cplusplus
}
#endif
